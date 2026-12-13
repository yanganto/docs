# PRD: FM4, Lightway over SRT

Status: draft
Owner: Antonio Yang
Date: 2026-11-23

## 1. Problem

Censors fingerprint and block the outside shapes Lightway can present today: raw
Lightway (FM0), xenon-transformed packets (FM1), fake TLS records over TCP (FM2) and
QUIC (FM3). Each new shape buys time. FM4 adds a shape that is common on the
internet, is UDP-based like FM3, and that nobody associates with VPNs: an encrypted
SRT (Secure Reliable Transport) live stream, the protocol broadcasters use to move
video between studios, cloud encoders and CDNs.

## 2. Goal

Carry every Lightway wire frame inside one SRT message so that, on the wire, a VPN
session is indistinguishable from an SRT stream protected with a passphrase. The
backend turns it on with `fm_version: 4` and gives both ends the passphrase in
`fm_input`. Nothing else in the client or server config changes.

## 3. Non-goals

- Replacing or changing FM1, FM2 or FM3.
- Using SRT's reliability. Lightway already copes with loss; SRT retransmission would
  add latency for nothing.
- Connection migration across address changes. SRT has no such feature.
- Mobile (UniFFI) support in the first milestone.
- A fingerprint test suite for the SRT handshake in the first milestone.

## 4. Users and scenario

An ExpressVPN user on a network where FM0 to FM3 are blocked. The backend selects
`fm_version: 4` for a server that runs FM4 and hands the client the passphrase. The
client connects with UDP, the SRT handshake completes, DTLS runs inside, and the
tunnel comes up. If the user changes network, the tunnel reconnects.

## 5. Requirements

### 5.1 Functional

| ID  | Requirement                                                                                                                                                                                            |
|-----|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| F1  | `fm_version: 4` selects FM4 on the CLI client and on the server.                                                                                                                                       |
| F2  | `fm_input` is the SRT passphrase. It must be 10 to 79 characters, as SRT requires. A bad length fails at startup on both ends with a clear error.                                                      |
| F3  | FM4 requires `mode: udp`. Any other mode fails at startup. On the client an HTTPS proxy with FM4 also fails, because the proxy path is TCP.                                                            |
| F4  | One Lightway wire frame per SRT message, in both directions.                                                                                                                                           |
| F5  | SRT encryption on, AES-256, keyed from the passphrase. A client with the wrong passphrase never reaches the DTLS handshake.                                                                            |
| F6  | SRT latency 0 ms, no retransmission, too-late packet drop on. The carrier behaves like UDP with SRT headers.                                                                                           |
| F7  | The carrier reports its frame budget to Lightway. Lightway caps its outside MTU to it and disables its own path MTU discovery. A frame larger than the budget is an error, not a silent fragmentation. |
| F8  | A dead SRT connection surfaces to Lightway as an error from the carrier, so Lightway tears the tunnel down and reconnects instead of waiting for its own keepalive timeout.                            |
| F9  | The server accepts many clients on one UDP port, one SRT connection each, keyed by the client's address.                                                                                               |
| F10 | FM4 cannot be combined with the `lwt` tunnel driver, a pre-bound outside socket, or `ip_map`, for the same reasons FM3 cannot. The server rejects those combinations at startup.                       |

### 5.2 Non-functional

| ID | Requirement                                                                                                                                                                      |
|----|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| N1 | Pure Rust. No new C library. Cross-compiles wherever the client does today, including Mac Catalyst, which FM3 cannot target.                                                     |
| N2 | The dependency is `srt-tokio` from the fork `https://github.com/rosalyntg/srt-rs`, pinned to a commit. Apache-2.0. Allowed in `deny.toml` and recorded in the license inventory. |
| N3 | Per-packet overhead is constant: 16 bytes SRT header plus AES-CTR in place. Usable payload per 1500-byte path is 1456 bytes.                                                     |
| N4 | No secrets in logs. The passphrase never appears in `Debug` output or tracing.                                                                                                   |
| N5 | The names FM4, `fm_version` and `fm_input` stay out of the public lightway repository, per `lightway-context/AGENTS.md`.                                                         |

## 6. Design summary

FM4 is an outside carrier, the same seam FM3 uses. It is not a `Plugin`.

- New crate `xv-srt-carrier`, modelled on `xv-quic-carrier`, with `client` and `server`
  cargo features so each binary links only its half.
- Client: `SrtCarrier` implements `lightway_client::io::outside::OutsideIO` and is
  supplied through `ClientConnectionMode::DatagramIoConnector`, so the dial happens
  inside Lightway's connect race, exactly like `quic_mode` in
  `xv-lightway-client/src/cli/app.rs`.
- Server: `SrtServerIo` implements `lightway_server::OutsideIO` and is supplied through
  `ServerConnectionMode::DatagramIo`, like `QuicServerIo` in `xv-lightway-server/src/main.rs`.
- Both halves share one option set so client and server can never disagree: latency 0,
  drop delay 0, too-late drop on, payload 1456, segment 1500, idle timeout 24 h (the
  carrier must outlive Lightway's own keepalive horizon, as FM3 does), AES-256,
  passphrase from `fm_input`.
- `SrtSocket` in `srt-tokio` is a `Stream + Sink` that needs `&mut` for both
  directions, and Lightway calls `poll`, `recv_buf` and `send` from different tasks.
  Each SRT socket therefore gets one pump task that owns it and talks to the carrier
  through bounded channels. This is the one structural difference from the QUIC
  carrier, where quiche is driven inline under a mutex.
- Socket options Lightway normally sets itself (buffer sizes, firewall mark, PMTU
  discovery off) are applied by the carrier before the socket is handed to SRT, which
  hides it afterwards. A duplicate file descriptor is kept for the buffer size getters
  and setters.

### 6.1 Wire and MTU

| Layer                                    | Bytes |
|------------------------------------------|-------|
| IPv4 + UDP headers                       | 28    |
| SRT data packet header                   | 16    |
| Max SRT payload, one Lightway wire frame | 1456  |
| Outside MTU reported to Lightway         | 1484  |

Lightway reads `outside_mtu` as a whole IP packet and subtracts the 28 header bytes
itself, so the carrier reports payload plus 28, the same arithmetic as
`xv_quic_carrier::lightway_outside_mtu`.

### 6.2 Keepalive and failure detection

SRT sends a control keepalive every second on its own. Lightway's ping/pong rides
inside SRT data packets. With latency at 0 ms neither adds delay to the other. A peer
that goes silent is detected first by Lightway's keepalive timeout, since the SRT idle
timeout is set well above it. A closed SRT socket is reported to Lightway at once.

### 6.3 What FM4 does not copy from FM3

- No TLS, no Chrome JA4 mimicry, no SNI header. The disguise is "encrypted SRT".
- No connection ID rotation and no socket replacement on network change.
- No floating-IP end-to-end test.

## 7. Configuration

Client, direct UDP only:

```yaml
servers:
  - server: 203.0.113.10:27690
    mode: udp
    fm_version: 4
    fm_input: "a-passphrase-of-10-to-79-chars"
```

Server:

```yaml
mode: udp
bind_address: 0.0.0.0:27690
```

with `--fm-version 4 --fm-input <same passphrase>`.

## 8. Rollout and milestones

1. Carrier crate with unit and loopback tunnel tests. CLI client and server wiring.
   End-to-end Earthly targets (aes256, chacha20, pqc, bitripple) under `TEST_FM4`.
   Docs and license inventory. Threat-model review with security.
2. Mobile: `ObfuscationType::FluffyMuffins4 { passphrase }` and the
   `OutsideIoBuilder` arm, with the outside MTU override as FM3 does.
3. SRT handshake fingerprint test in `xv-fingerprint`, and released-client compat
   tests once the wire format is frozen.

## 9. Risks and open questions

| Risk                                                                                                                                                                   | Mitigation                                                                                 |
|------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------|
| SRT's handshake is unencrypted and names SRT explicitly. A censor could block all SRT.                                                                                 | Accepted. The bet is that SRT is too widely used by broadcasters to block wholesale.       |
| PBKDF2 passphrase derivation is weak against offline guessing if the passphrase is short.                                                                              | Backend generates long random passphrases. DTLS inside remains the real security boundary. |
| `empty_first_key_share` is inherited from FM3 to keep the first ClientHello small, at the cost of one extra round trip. The SRT budget is 28 bytes larger than QUIC's.   | Keep FM3's choice for the first milestone, measure, then revisit.                          |
| Client address changes kill the SRT connection.                                                                                                                        | Lightway reconnects. Same user experience as FM1/FM2 over UDP today.                       |

## 10. Success criteria

- All `TEST_FM4` end-to-end targets pass in CI on both TLS backends.
- A packet capture of an FM4 session parses as SRT in Wireshark, with every data
  packet flagged encrypted.
- Throughput and latency within a few percent of FM3 on the same path.
