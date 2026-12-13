# FM4 security issues

Branch: `fm4`
Last updated: 2026-11-24
Scope: FM4, Lightway over SRT, using `srt-tokio` 0.4.4 from crates.io through the
`xv-srt-carrier` crate.

This note records every known security issue on the branch: the ones we have
mitigated, and the ones still open. For each mitigated issue it says what a fork
of `srt-rs` (the repository behind `srt-tokio` and `srt-protocol`) would let us
do better. The fork candidate is https://github.com/rosalyntg/srt-rs, which is
identical to upstream https://github.com/russelltg/srt-rs today.

## Branch state when written

| Change                                                        | State                             |
|---------------------------------------------------------------|-----------------------------------|
| Kernel handshake filter                                       | committed, `0e2dd293`             |
| Admission control and failure lockout                         | written and tested, not committed |
| Step 7 docs (AGENTS.md, public-repo name list, earthly skill) | written, not committed            |
| Five `fixup!` commits                                         | waiting for an autosquash rebase  |

## Summary

| #   | Issue                                                    | Severity | State                                 | Fork helps                        |
|-----|----------------------------------------------------------|----------|---------------------------------------|-----------------------------------|
| S1  | One crafted packet crashes the server listener           | High     | Mitigated on Linux by a BPF filter    | Fix at the source, every platform |
| S2  | Key derivation before authentication burns listener CPU  | Medium   | Mitigated by admission control        | Move derivation off the listener  |
| S3  | Passphrase guessing                                      | Medium   | Mitigated by a per-IP failure lockout | Lockout no longer spoofable       |
| S4  | Encrypted client crashes an unencrypted server           | High     | Mitigated by the same BPF filter      | Fix at the source                 |
| O1  | SYN cookie can be forged for any address                 | High     | Open                                  | Yes, this is the root fix         |
| O2  | Spoofed failures lock a victim out on its next reconnect | Medium   | Open                                  | Yes, through O1                   |
| O3  | Admitted sessions that never carry traffic live 24 hours | Medium   | Open                                  | Not needed                        |
| O4  | Unencrypted mode shows Lightway's header in plain text   | Medium   | Open, policy                          | No                                |
| O5  | The passphrase is shared, not access control             | Medium   | Open, accepted                        | No                                |
| O6  | FM4 can be fingerprinted                                 | Medium   | Open                                  | Partly                            |
| O7  | Admission refusals count against bystanders              | Low      | Open, design choice                   | No                                |
| O8  | Clients behind one NAT address share one lockout         | Low      | Open, accepted                        | No                                |
| O9  | Non-Linux servers run without the filter                 | Low      | Open                                  | Yes, through S1                   |
| O10 | A malformed NAK can end its own connection               | Low      | Open                                  | Yes                               |
| O11 | The filter is tied to srt-protocol 0.4.4                 | Low      | Open                                  | Yes                               |
| O12 | The passphrase appears in client debug logs              | Low      | Open, pre-existing pattern            | No                                |

Severity follows the root `THREAT_MODEL.md` targets: "Crash lightway process",
"Deadloop in server process causing VPN unusable", "Block Lightway traffic", and
the scenario "Spam server resources by triggering actions before authentication
(Incomplete)".

---

## Mitigated issues

### S1. One crafted packet crashes the server listener

**Problem.** `srt-protocol` 0.4.4 parses every datagram the server socket gets on
its single listener task. It answers some malformed or unexpected input with
`unimplemented!()` or an unchecked read instead of an error. One panic ends the
listener task: no client can connect, and once open connections drain,
`SrtServerIo` reports the error that stops lightway-server. Each case takes one
datagram, most need no SYN cookie, and none needs the passphrase.

| Packet                                                       | Panic site in srt-protocol 0.4.4                                                                            |
|--------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------|
| Handshake extension of type 0, 6, 7 or 8                     | `packet/control/mod.rs`, `unimplemented!("Implement other kinds")`, or `get_u8` on an empty group extension |
| Empty stream-id extension followed by more data              | `le_bytes_to_string` reads a word from an empty buffer                                                      |
| Key-material request with a key size other than the server's | `protocol/pending_connection/hsv5.rs` line 72, `unimplemented!("Key size mismatch")`                        |
| Key-material response sent to an encrypted server            | `hsv5.rs` line 88, `unimplemented!("Expected kmreq")`                                                       |
| `0x7FFF` control packet other than key refresh               | `get_u8` on an empty group packet, or the string read above                                                 |

The key-size check runs before key derivation, so an AES-128 handshake takes down
an AES-256 server without the passphrase. Confirmed by tests.

**Mitigation (committed).** `xv-srt-carrier/src/filter.rs` attaches a classic BPF
program with `SO_ATTACH_FILTER` to the server's UDP socket before it is bound.
It runs in the kernel, so srt-rs keeps the socket and the real client addresses.
It inspects only handshakes and `0x7FFF` control packets, and drops exactly the
shapes above, plus unknown extension types and more than 8 extensions.

**Verification.** 28 unit tests run the program through a small BPF interpreter.
6 integration tests send each attack to a real server and require a legitimate
client to connect afterwards. With the filter removed, all 6 fail.

**What a fork does better.**
- Replace each panic with an error or a handshake rejection where it happens.
  About ten lines in `hsv5.rs` and the parser. It works on every platform, not
  only Linux (see O9).
- No second parser to keep in step. The BPF program re-implements part of the
  0.4.4 handshake format, so any srt-protocol change can open a gap (see O11).
- Covers the panics the filter can't reach without state, such as O10.
- Fixes it for every srt-rs user, if sent upstream as well.

### S2. Key derivation before authentication burns listener CPU

**Problem.** An encrypted SRT handshake costs one PBKDF2-HMAC-SHA1 derivation of
2048 rounds before the server knows whether the client has the passphrase. The
salt is chosen by the client, so nothing can be cached or checked first.

| Measure                               | Value                  |
|---------------------------------------|------------------------|
| One derivation, measured with OpenSSL | about 0.44 ms          |
| Derivations one core can do           | about 2,300 per second |

All of it runs on srt-rs's single listener task, and that task also forwards
every packet of every connected client. About 2,000 forged handshakes a second
would stall traffic for everyone already connected, not only new clients.

**Mitigation (uncommitted).** `xv-srt-carrier/src/admission.rs`. srt-rs pauses
each handshake for our access-control decision before it derives any key, and a
rejection costs no derivation. The accept loop applies:

| Limit                | Default                       |
|----------------------|-------------------------------|
| Handshakes in flight | 256                           |
| Whole server         | 200 at once, then 50 a second |

A refused handshake gets an "overloaded" rejection within milliseconds. At 50 a
second, derivation takes about 2% of the listener task's time, and a burst of 200
is about 90 ms of it. After a restart, 2,000 reconnecting clients take about 36
seconds to all get back in. Under a flood, new legitimate clients compete for the
budget and retry. Established
tunnels keep working. Refusals are logged in one summary line every 10 seconds.

**Verification.** Unit tests on the token bucket, and integration tests for the
global budget and the in-flight cap through the real stack. With admission
switched off, they fail.

**What a fork does better.**
- Run key derivation off the listener task, for example on a blocking thread,
  so even admitted handshakes can't delay other clients' packets.
- Give the listener a per-connection or sharded receive path, so one busy task
  is not the data path for every client.
- With the keyed cookie from O1, per-IP limits become meaningful against floods,
  not only against careless clients.

### S3. Passphrase guessing

**Problem.** Each wrong-passphrase handshake costs the server a key derivation
and tells the client the guess was wrong.

**Mitigation (uncommitted).** Also in `admission.rs`. A client IP with 20 failed
attempts within a sliding 60-second window is refused until enough of them age
out. A failed attempt is:
- a handshake we admitted that srt-rs then failed, such as a wrong passphrase.
  srt-rs drops the pending connection and our `accept()` returns an error;
- a refusal by the global budget or the in-flight cap.

A refusal caused by the IP's own lockout does not count, so a client that keeps
retrying is let back in once its failures age out. A locked-out IP gets the same
"overloaded" code, so it is not told it has been singled out. Up to 65,536 IPs
are tracked, about 20 MB at most, and expired ones are forgotten first.

**Verification.** 11 unit tests on the window and lockout. Integration tests show
wrong-passphrase attempts lock the IP out even with the right passphrase, a client
from another address still gets in, and the lockout lifts after the window. With
failed accepts not counted, the lockout tests fail. They passed 5 repeat runs.

**What a fork does better.** With the keyed cookie from O1, a failure can only be
recorded against an address the sender really holds. That removes O2, the main
weakness of keying a lockout on the source IP.

### S4. Encrypted client crashes an unencrypted server

**Problem.** `fm_input` is optional, and without it the server runs SRT
unencrypted. Any handshake carrying key material then hits `hsv5.rs` line 94,
`unimplemented!("expected no secrets")`. A client left with a stale passphrase is
enough. Confirmed by a test.

**Mitigation (committed).** The S1 filter drops any key material sent to an
unencrypted server. An integration test covers it.

**What a fork does better.** Reject with "unsecure" instead of panicking, so the
client gets a clear answer instead of a silent drop, on every platform.

---

## Open issues

### O1. The SYN cookie can be forged for any address

**Problem.** `srt-protocol/src/protocol/pending_connection/cookie.rs` builds the
cookie by hashing the client address and the time with `DefaultHasher::new()`.
That hasher uses fixed keys, so anyone can compute the cookie for any address
without seeing the server's reply. The time is multiplied by 60 where it should
be divided, so the cookie also changes every second instead of every minute.

**Impact.**
- Handshakes can be forged from spoofed source addresses with no return path.
- Per-IP limits and the S3 lockout can be spread over fake sources.
- A victim can be locked out in its own name (O2).
- On an unencrypted server, spoofed handshakes become sessions (O3).

**Fix.** Fork only. Key the cookie with a random secret per process, for example
an HMAC, and fix the time granularity. Clients need no change.

### O2. Spoofed failures lock a victim out on its next reconnect

**Problem.** Because of O1, an attacker can forge about 20 failing handshakes a
minute in a real client's name, at almost no cost to itself. Each one costs the
server a key derivation.

**What it can't do.** Cut an established connection. srt-rs keys each session on
the client's address and port, and once a session is open every packet from that
address goes straight to the connection, never through admission. A forged packet
on the exact address and port is dropped by the connection, because it lacks the
server's socket id for that session: random, 32 bits, and only sent to the client.

**What it can do.** Refuse the victim's next handshake from the same IP:
- NAT rebinding, where the router gives the client a new port after idle time;
- a Lightway reconnect after a keepalive timeout or a dropped link;
- a server restart or deploy, when every client reconnects.

**Fix without a fork.** Exempt addresses that have proved a working connection.
A spoofing attacker never learns the server's socket id, so it can never deliver
a frame on a session. An IP whose link delivered at least one Lightway frame in
the last few minutes is therefore real. Exempt those IPs from the failure lockout
and keep them under the global budget. Trade-off: a guessing user on the same IP,
for example behind the same NAT, is exempt for that window too.

**Root fix.** The fork's keyed cookie (O1).

### O3. Admitted sessions that never carry traffic live 24 hours

**Problem.** The carrier sets the SRT peer idle timeout to 24 hours, the same as
FM3. A session that completes the SRT handshake and then never sends anything
keeps its tasks, channels and SRT buffers on the server until then. Ways to get
such sessions:
- on an unencrypted server, forged handshakes from spoofed addresses (O1), with
  no secret and no return path needed;
- on an encrypted server, anyone holding the shared passphrase (O5).

Admission caps how fast sessions are created, but not how many accumulate.

**Fix without a fork.** Close an SRT link if it carries no Lightway frame within
a short window after the handshake. A real client sends its first DTLS frame
right away, so idle and spoofed sessions go within seconds. Optionally add a cap
on concurrent sessions.

### O4. Unencrypted mode shows Lightway's header in plain text

**Problem.** Every Lightway frame starts with a fixed header, written by
`append_to_wire` in lightway-core:

| Bytes   | Content                                              |
|---------|------------------------------------------------------|
| 0 to 1  | `H` `e`, a fixed magic value                         |
| 2 to 3  | protocol version                                     |
| 4 to 7  | flags and two zero bytes                             |
| 8 to 15 | session id, the same for every frame of a connection |

Without SRT encryption, every SRT payload starts with these bytes. A censor can
tell FM4 from a real SRT stream with one byte comparison. The unencrypted mode
also has no gate at all on session creation (O3).

**Fix.** Policy: the backend always sends a passphrase in production. Keep the
unencrypted mode for tests and the `run-ls-lc-udp-fm4-no-passphrase-test` target,
and document it as not for deployment.

### O5. The passphrase is shared, not access control

**Problem.** Every client receives the same passphrase in `fm_input`. Anyone who
extracts it from one client can complete SRT handshakes, confirm FM4 servers by
active probing, and create sessions (O3). The passphrase only keeps out probers
who don't have it. Lightway's own DTLS and authentication remain the security
boundary.

**Fix.** Accepted for now. Options: rotate passphrases per server or per region
from the backend, so one leak exposes less.

### O6. FM4 can be fingerprinted

**Problem.** Even encrypted, FM4 differs from real SRT in ways a censor can see:
- the handshake announces zero latency, while real SRT streams normally use about
  120 ms;
- the traffic is busy in both directions, while a live SRT stream is mostly one
  way, with acknowledgements going back;
- srt-rs may differ from libsrt, the reference implementation, in handshake
  fields, extension order and timing.

There is no fingerprint test yet. The PRD plans one for a later milestone, like
`xv-fingerprint/tests/fm3_ja4.rs` for FM3.

**What a fork does better.** We can make srt-rs send handshake fields and
extensions the way libsrt does, which the crates.io release doesn't let us
change. Latency and traffic shape stay our own choice.

### O7. Admission refusals count against bystanders

**Problem.** As chosen, refusals by the global budget and the in-flight cap count
as failed attempts. A flood that uses up the global budget pushes the legitimate
clients it crowds out toward their own 20-failure lockout. That can last up to 60
seconds after the flood stops.

**Fix.** Design choice. Revisit if it hurts during load tests or incidents. The
alternative is to count only handshakes that srt-rs itself failed.

### O8. Clients behind one NAT address share one lockout

**Problem.** Users behind carrier-grade NAT share one public IP. One user who
guesses, or one client with a stale passphrase, can lock out everyone behind that
address for up to a minute.

**Fix.** Accepted. The O2 exemption for proven addresses reduces it for clients
that were already connected.

### O9. Non-Linux servers run without the filter

**Problem.** `SO_ATTACH_FILTER` is Linux-only. A server on another platform is
exposed to S1 and S4 and logs a warning at startup. Production servers run Linux.

**Fix.** The fork's source-level fix (S1).

### O10. A malformed NAK can end its own connection

**Problem.** An unterminated loss list in a NAK panics in
`packet/control/loss_compression.rs` while it is decompressed. That runs on the
connection's own task, not the listener, and the packet only reaches a connection
whose address and socket id it carries. In practice only the peer itself can
send it, and it only ends that one connection.

**Fix.** Fork: return an error instead. The BPF filter can't check it, because
the loss list has a variable length.

### O11. The filter is tied to srt-protocol 0.4.4

**Problem.** The filter re-implements part of the 0.4.4 handshake format, and its
safety argument depends on the 0.4.4 parser. The workspace has
`srt-tokio = "0.4.4"`, which lets `cargo update` move to a later 0.4 release
without anyone re-checking the filter.

**Fix.** Pin `srt-tokio = "=0.4.4"` until the fork lands. Any upgrade then has to
be deliberate and include a fresh review of the filter.

### O12. The passphrase appears in client debug logs

**Problem.** The client logs `"Servers provided: {:?}"` at debug level, which
prints `fm_input`, and so the SRT passphrase. FM1 and FM2 inputs are already
logged the same way. The carrier's own `Passphrase` type hides its value in
`Debug`.

**Fix.** Redact `fm_input` in the `Debug` output of the client's server config.

---

## Not security issues

- `cargo deny check advisories` flags no new advisory from this branch.
  srt-protocol pulls in `url` 2.5.8 (RUSTSEC-2026-0592), but other crates already
  depend on it and nothing here calls `Url::origin`.
- `srt-protocol/src/listener/session.rs` has an `unreachable!` for an access
  response on an open session. It is an internal state check, not reachable from
  the network.
- The one `unsafe` block in the carrier, the PMTU `setsockopt` call, has a SAFETY
  comment. The BPF filter is attached through socket2 with no new `unsafe`.
- The threat-model control "(Done) Lightway plugins must be declared statically"
  still holds, because the carrier is compiled in.

---

## What forking srt-rs would solve

One fork, pinned as a git dependency, would address these together:

| Change in the fork                                                   | Solves                                          | Size   |
|----------------------------------------------------------------------|-------------------------------------------------|--------|
| Replace the handshake and parser panics with errors or rejections    | S1, S4, O9, O10, O11                            | small  |
| Key the SYN cookie with a random secret and fix its time granularity | O1, O2, and makes S2 and S3 per-IP limits sound | small  |
| Run key derivation off the listener task                             | S2 at its root                                  | medium |
| Send handshake fields like libsrt                                    | part of O6                                      | medium |

The cost of the fork:
- back to a git dependency, with `deny.toml` `allow-git` and the license
  inventory pointing at the fork;
- we own the merges from upstream;
- the BPF filter and admission control can stay as defence in depth, or the
  filter can be retired once the source fix is in and tested.

The first two rows are worth sending upstream to russelltg/srt-rs as well.

## Suggested order

1. Commit admission control and the failure lockout.
2. Pin `srt-tokio = "=0.4.4"` (O11).
3. Close idle links early (O3) and exempt proven addresses (O2). Both are in our
   code.
4. Fork srt-rs for the panics and the keyed cookie. Then re-run the S1 and S4
   integration tests against an unfiltered server to prove the source fix.
5. Make "always send a passphrase" a backend policy (O4).
6. Add the FM4 fingerprint test (O6).
