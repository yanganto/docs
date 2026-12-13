# FM2 Chrome ClientHello (JA4) PRD

**Date:** 2026-11-25
**Status:** Implemented on `main` (uncommitted), pending a Chrome 156 TCP capture for the pin
**Branch:** main
**Related:** `xv-quic-carrier/src/chrome.rs` (FM3/QUIC, commit bf3db188), `xv-fingerprint/tests/fm3_ja4.rs`

## Problem

FM2 opens a decoy TLS 1.3 handshake to a random Chinese-looking domain through the DSS
server, then overwrites the stream with its own fake TLS records. The decoy ClientHello is
produced by `lightway_core::tls` — WolfSSL in every shipping build — so the one part of FM2
a censor can read in plaintext says "WolfSSL", not "Chrome".

FM3 already solved the same problem for QUIC: `chrome.rs` shapes the BoringSSL hello and
`xv-fingerprint/tests/fm3_ja4.rs` pins the result to Chrome 156's JA4. FM2 has no equivalent.

## Measured gap (2026-11-25, default wolfssl build)

Captured by driving FM2's exact cover-session config (`TlsClientV1_3`,
`with_cipher_list(Cipher::default().as_cipher_list(Stream))`, random SNI, verify none)
through a capture IO and running `ja4::parse_ja4(.., is_quic = false)`.

```
FM2 today:     t13d010700_ee47968ec53b_906387e692f7   (1437 bytes, 1 TCP segment)
Chrome (TCP):  t13d1516h2_8daaf6152771_<ja4c>
```

| Dimension | FM2 today | Chrome | Severity |
|---|---|---|---|
| Cipher suites | **1** (`1302` only) | 15 + GREASE | fatal |
| Extensions | **7** | 16 | fatal |
| ALPN | **absent** (`00`) | `h2` | fatal |
| GREASE | none anywhere | ciphers, groups, extensions, both ends | fatal |
| `session_id` | **byte-identical to `client_random`** | 32 random bytes | fatal, unique to WolfSSL |
| `supported_groups` | 24 entries incl. `0015` secp224r1, Kyber drafts `023a/023c/023d`, `2f39`-`2fb6` | 4 + GREASE (`11ec,001d,0017,0018`) | fatal |
| `encrypt_then_mac` (`0016`) | sent on a TLS1.3-only hello | never sent | fatal |
| `psk_key_exchange_modes` (`002d`) | **absent** | always | high |
| `session_ticket`, `status_request`, `SCT`, `EMS`, `compress_certificate`, `ALPS`, `ECH` | all absent | all present | high |
| Record-layer version | `0x0303` | `0x0301` on the first record | medium |
| Extension order | fixed | permuted per connection | medium |

Extensions FM2 sends today, in wire order:
`0033, 002b, 000d, 000a, 0016, 0000, ff01`.

Two of these are a *unique* signature, not merely an unusual one: `session_id == client_random`
and the 24-group list. Either one alone identifies the stack with no false positives, so the
JA4 string understates how cheap FM2 is to block.

## Why `chrome.rs` cannot be called as-is

`mimic_chrome_ja4(&mut boring::ssl::SslRef)` needs a BoringSSL `SSL`. The FM2 cover handshake
runs on `lightway_core::tls`, which is WolfSSL in every shipping build, and
`lightway-boring`'s `SessionConfig`/`ContextBuilder` expose no escape hatch to the underlying
`Ssl` or `SslContextBuilder`. So reuse needs one of:

- **A. FM2's cover handshake moves to `boring` directly.** The cover session is throwaway —
  its keys are never used; `Fm2PluginFactoryBuilder::build` drops the session once
  `is_init_finished()` and returns the raw `TcpStream` plus the ChaCha20 plugin. Nothing
  forces it to share the tunnel's TLS backend.
- **B. Add a hook upstream** (`SessionConfig::with_ssl_customizer`, cert-compression on
  `ContextBuilder`) in `lightway-boring`, and shape FM2 only under `--features boringssl`.
  Blocked on an upstream PR + rev bump; leaves wolfssl builds unshaped.

A is implementable today and is the recommendation.

## BoringSSL is already linked almost everywhere

| Build | `quic` feature (⇒ boring) | FM2 used |
|---|---|---|
| Linux/desktop release, arm64, Android, iOS, tvOS, macOS | yes | yes |
| Mac Catalyst (`*-apple-ios-macabi`) | no — boring-sys has no CMake for macabi | yes |
| Aircove (musl), riscv64 | no | yes |

So A costs new binary size only on Catalyst, Aircove and riscv.

## Design

1. **New crate `xv-chrome-tls`** (boring only, no quiche). Move `chrome.rs` into it and split:
   - `quic::shape(ssl)` — today's `mimic_chrome_ja4` (ALPN `h3`, ALPS, trust anchors, ECH grease).
   - `tcp::context()` / `tcp::shape(ssl)` — the TCP variant below.
   - `brotli::install(builder)` — shared.
   `xv-quic-carrier` depends on it; behaviour of FM3 is unchanged.
2. **TCP shaping** (measured values, see below): Chrome's 12 TLS1.2 suites via
   `set_cipher_list` (TLS1.3's three are fixed by BoringSSL and already match),
   `set_grease_enabled(true)`, `set_permute_extensions(true)`, ALPN `h2,http/1.1`,
   ALPS `h2`, OCSP stapling, SCT, brotli cert decompression, ECH grease,
   Chrome's 8 signature algorithms, groups `X25519MLKEM768,x25519,secp256r1,secp384r1`.
3. **FM2 uses it.** `Fm2PluginFactoryBuilder::{build, build_with_proxy}` drive a
   `boring::ssl::SslStream` over the existing channel-bridge IO instead of
   `lightway_core::tls`. Feature-gated (`chrome-ja4`, on wherever `quic` is on) so Catalyst,
   Aircove and riscv keep today's path rather than gaining BoringSSL.
4. **Pin it.** `xv-fingerprint/tests/fm2_ja4.rs`, mirroring `fm3_ja4.rs`: assert the JA4,
   the SNI, the ALPN, and stability across 8 connections.

## Measured result (as built)

```
FM2 before:  t13d010700_ee47968ec53b_906387e692f7   (1437 bytes, 1 TCP segment)
FM2 after:   t13d1516h2_8daaf6152771_d8a2da3f94cd   (~1750 bytes, 2 TCP segments)
```

Ciphers on the wire: `2a2a(GREASE),1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035`
— Chrome's list exactly. Extensions: `ff01,0033,002d,0000,44cd,fe0d,0012,000a,001b,0005,002b,000b,0010,000d,0017,0023`
plus GREASE at both ends, permuted per connection (JA4 sorts, so the hash holds).

`t13d1516h2_8daaf6152771_` is byte-for-byte Chrome's published JA4 prefix: the protocol,
version, SNI flag, cipher count, extension count, ALPN and the **cipher hash** all match.
Only the third hash (extensions + signature algorithms) is still open, because it moves with
the Chrome version — classic Chrome is `e5627efa2ab1`, and ours differs by sending ECH grease
(`fe0d`) and the new ALPS codepoint (`44cd`) where classic Chrome sent padding (`0015`) and
`4469`.

Note: `SSL_set1_requested_trust_anchors` (used by `chrome.rs` for QUIC) emits nothing on the
TCP path — the hello is identical with and without it.

## What was built

- `xv-chrome-tls` — new crate, `quic::shape` (moved from `xv-quic-carrier/src/chrome.rs`,
  unchanged) and `tcp::{context, client_ssl}`, sharing the brotli decompressor.
- `xv-quic-carrier` — uses it; FM3's fingerprint is unchanged, guarded by `fm3_ja4.rs`.
- `xv-obfuscation-plugins` — `fm2/cover.rs` holds the cover handshake behind one small
  interface with two implementations, selected by the `chrome-ja4` feature; `fm2.rs`'s two
  handshake loops are otherwise untouched. `Fm2Io` gained `std::io::Read`/`Write` for
  BoringSSL. `fm2_cover_client_hello` exports the first flight for the pin.
- `xv-fingerprint` — `tests/fm2_ja4.rs` pins it; `tests/hello/mod.rs` is now shared with
  `fm3_ja4.rs`.
- `Earthfile`, `Makefile.toml` — `chrome-ja4` added everywhere `quic` already is.

## Open questions

1. **Reference capture.** The pin must come from a real Chrome 156 TCP ClientHello, the same
   source `CHROME_JA4 = q13d0312h3_55b375c5d22e_178839b6cec1` came from. Without it we can
   match Chrome's shape but not prove the third hash.
2. **DSS server and a fragmented hello.** FM2's hello grows 1437 → ~1730 bytes and stops
   fitting one TCP segment. The DSS server sniffs SNI to pick the origin; if it parses one
   `read()` it will break. Must be tested against the real DSS image before rollout.
3. **Per-platform divergence.** With the feature gate, Catalyst/Aircove/riscv keep the
   WolfSSL hello. Two FM2 fingerprints in the wild is itself a signal, and the unshaped one
   stays trivially blockable.
4. **Post-handshake tells are out of scope.** JA4 covers the ClientHello only. FM2 claims
   `h2` and then emits ChaCha20 blobs in `0x17 0x0303` records; record sizes and timing are
   unchanged by this work.

## Test plan

- `xv-fingerprint/tests/fm2_ja4.rs`: JA4 pin, SNI present, ALPN `h2`, stable across 8 runs.
- Keep `fm3_ja4.rs` green after `chrome.rs` moves (regression guard on the refactor).
- E2E `run-ls-lc-tcp-aes256-fm2-test` against the real `dss-server` image — this is what
  catches open question 2.
- Catalyst/Aircove: `cargo check` without the feature; FM2 must still connect.
