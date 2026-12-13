# srt-rs project status

Date: 2026-11-23
Branch: `main` at `d4c08ac` (cargo fmt), clean working tree
Version: 0.4.4
Remote: `git@github.com:rosalyntg/srt-rs.git` (fork of russelltg/srt-rs)

## Summary

The repo builds and its own test suite passes. The only failures are the
interop tests, which need the reference `srt-live-transmit` binary and it is
not installed on this machine. The README still says "NOT PRODUCTION READY".

## Toolchain

- No `flake.nix` or `shell.nix` in the repo.
- Built with nixpkgs cargo/rustc via `nix-shell -p cargo rustc clippy rustfmt`.
- cargo 1.99.0.

## Build and lint

| Command                      | Result                 |
|------------------------------|------------------------|
| `cargo check --all-targets`  | OK, warnings only      |
| `cargo clippy --all-targets` | 0 errors, ~60 warnings |

Main clippy warning groups:

- 21x `mismatched_lifetime_syntaxes` (elided lifetime in `Cow<str>` etc.)
- deprecated `std::u32::MAX` / `std::u32::MIN` / `std::intrinsics`
- `map_or` simplification, manual `div_ceil`, needless `as_bytes`
- dead code: `SrtUri` never constructed, `QueryPairs` unused, `variance` never read
- large `Err` variant (3x)

## Tests

| Crate / binary                                                                              | Result              |
|---------------------------------------------------------------------------------------------|---------------------|
| protocol unit tests                                                                         | 137 passed          |
| protocol integration (connect, lossy_deterministic, not_enough_latency, timestamp_rollover) | 7 passed            |
| srt-tokio unit tests                                                                        | 6 passed            |
| srt-tokio integration (13 binaries, excluding interop)                                      | 16 passed           |
| transmit unit + integration                                                                 | 30 passed           |
| srt-c unit tests                                                                            | 0 tests             |
| srt-tokio `stransmit_interop`                                                               | 8 failed, 1 ignored |

Full `cargo test` takes roughly 2 minutes. `high_bandwidth` runs 60 s and
`no_timeout` runs 30 s by design.

### Interop tests

`srt-tokio/tests/stransmit_interop.rs` spawns the reference C++ tool
`srt-live-transmit` from Haivision's libsrt. It fails with "not found" when the
binary is absent.

- To skip: `SRT_ALLOW_NO_INTEROP_TESTS=1 cargo test`
- To run for real on Nix: `nix-shell -p srt cargo rustc --run "cargo test -p srt-tokio --test stransmit_interop"`

## Workspace layout

| Crate             | Purpose                                                                   |
|-------------------|---------------------------------------------------------------------------|
| `srt-protocol`    | Pure state machines, no tokio. Expect breaking changes.                   |
| `srt-tokio`       | Async `SrtSocket` / `SrtListener` on tokio. Stable API.                   |
| `srt-transmit`    | Rust replacement for `srt-live-transmit`.                                 |
| `srt-c`           | Experimental C ABI matching libsrt.                                       |
| `srt-c-unittests` | libsrt's unit tests run against `srt-c`. Not a default member. Many fail. |

## API notes (srt-tokio)

- Entry point: `SrtSocket::builder()`, finished by `listen_on(addr)`,
  `call(remote, stream_id: Option<&str>)`, or `rendezvous(remote)`.
  The `.await` returns only after the SRT handshake completes.
- Builder options: `latency`, `receive_latency`, `send_latency`,
  `encryption(key_size, passphrase)` (16/24/32, passphrase 10..79 chars),
  `local` / `local_port` / `local_ip`, `bandwidth`, `socket(UdpSocket)`,
  `set(|opts| ...)` for raw `SocketOptions`.
- Socket is `Sink<(Instant, Bytes)>` and `Stream<Item = (Instant, Bytes)>`.
  Full duplex. Use `split()` (futures) or `split_mut()` to use both directions.
- `close()` shuts the connection; `close_and_finish()` also waits for the
  background task. No half-close.
- `SrtListener::builder()` yields `SrtIncoming`, a stream of
  `ConnectionRequest` with `accept()` / `reject(RejectReason)`.
  Access control helpers live in `srt_tokio::access`.
- Packet sizing: `session.max_segment_size` default 1500 (max 1500),
  `sender.max_payload_size` default 1316. Larger messages are split and
  reassembled automatically. No path MTU discovery.

## Open items

- Clippy warnings above are all mechanical fixes.
- `SrtUri` parsing in `srt-protocol/src/options/uri.rs` is dead code.
- `srt-c-unittests` is excluded from default members and was not run.
- Interop tests not verified on this machine.
