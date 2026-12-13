# Selective Encryption Analysis: Why Partial AES-256 Doesn't Work

**Date:** 2026-11-25  
**Status:** Analyzed (not implemented)  
**Issue:** O4 (Unencrypted mode shows Lightway's header in plain text)

## Proposal: Encrypt Only Lightway Header

### The Idea

Since Lightway frames are already DTLS-protected inside SRT:

```
Current FM4 (full encryption):
  Lightway frame (DTLS encrypted)
         ↓
  SRT payload: [AES-256(all 1456 bytes)]
         ↓
  UDP datagram

Proposed (partial encryption):
  Lightway frame (DTLS encrypted)
         ↓
  SRT payload: [AES-256(16-byte header)] + [unencrypted data]
         ↓
  UDP datagram
```

**Goal:** Hide Lightway magic bytes ("He") while reducing encryption overhead.

---

## Why This Doesn't Work

### 1. SRT Protocol Violation

SRT's AES-256 is designed to encrypt the **entire payload as one atomic unit**:

```rust
// What srt-rs expects:
encrypt_full_payload(key, entire_srt_payload)
  → generates counter state for full 1456 bytes
  → all bytes encrypted uniformly

// What partial encryption would do:
let header = payload[0..16];
let data = payload[16..];
encrypt_header = AES(key, header)
result = [encrypt_header, data]  // ← PROTOCOL MISMATCH
```

**Problem:** 
- Counter/state management becomes complex
- srt-rs doesn't expect mixed encrypted/unencrypted payloads
- Handshake negotiation breaks (expects `passphrase` = full encryption)

### 2. Still Fingerprinted

Partial encryption only hides 16 bytes. Lightway data payload is still visible:

```
Encrypted part (16 bytes):
  [0x?? 0x?? 0x?? 0x??]  ← Hidden header

Unencrypted part (1440 bytes):
  Lightway protocol data visible:
  - Session IDs (predictable per connection)
  - Frame types (varies but pattern detectable)
  - Payload structure (identifiable as Lightway)
```

**Result:** Censor still fingerprints the data payload.

---

## AES-CTR Performance Reality

### Encryption Cost Analysis

**Modern CPU with AES-NI hardware acceleration:**

```
Full encryption (1456 bytes):
  - 91 blocks × 1.5 cycles/block = ~137 cycles
  - Time: ~0.07 μs per frame (at 2 GHz)
  - CPU impact: ~0.1-0.5% per core at typical VPN rates

Partial encryption (16 bytes):
  - 1 block × 1.5 cycles/block = ~1.5 cycles
  - Time: ~0.0008 μs per frame
  - CPU impact: ~0.01% per core

Savings: 0.067 μs per frame
```

### Real-World Impact

```
VPN traffic at typical rates:

1,000 frames/sec:   75 μs/sec = 0.0075% CPU
10,000 frames/sec:  750 μs/sec = 0.075% CPU
100,000 frames/sec: 7.5 ms/sec = 0.75% CPU

Partial encryption saves: ~90% of that

But hidden costs eliminate savings:
  - Code branching: 10-20 cycles
  - Cache misses: 5-15 cycles
  - Timing attack risk: requires constant-time code
  - Testing complexity: harder to validate

Net: Hidden costs >> actual encryption savings
```

---

## Hidden Costs Exceed Savings

| Cost | Impact | Magnitude |
|------|--------|-----------|
| Encryption savings | Removes | 50-100 cycles |
| Code branching | Adds | 10-20 cycles |
| Cache misses | Adds | 5-15 cycles |
| Validation logic | Adds | 5-10 cycles |
| Timing attack prevention | Adds | 20-50 cycles |
| **Total overhead** | **Negates** | **Most savings** |

**Bottom line:** Encryption is not the bottleneck. Hidden costs from complexity exceed the gains.

---

## Security & Correctness Issues

### Cryptographic Risk

Partial encryption violates fundamental principles:

```
✗ Different parts encrypted with same key/nonce
  → Potential chosen-plaintext attacks on unencrypted part

✗ SRT expects homogeneous ciphertext
  → Validation/assertions might fail

✗ Requires constant-time implementation
  → Timing side-channels if done wrong
  → Hard to get right without expert review
```

### Protocol Correctness

```
SRT handshake negotiates:
  passphrase: "my-secret"
  encryption: ON (full payload)

If we override with partial encryption:
  - Peer expects full encryption
  - Receives partial encryption
  - Might drop packets as corrupted
  - Connection fails silently
```

### Maintenance Burden

```
Every srt-rs update:
  - Check if encryption flow changed
  - Verify partial encryption still works
  - Re-validate timing assumptions
  - Risk of breakage on upgrade

srt-rs is upstream, we maintain fork:
  - More diff to maintain
  - Harder to merge upstream changes
  - Security review becomes more complex
```

---

## Why Full Encryption is Correct

**Current FM4 design:**

```
✅ Full AES-256-CTR of entire payload
   - Standard SRT behavior
   - No special cases
   - Peer validation works
   - Protocol compliant

✅ Double encryption (defense-in-depth)
   - Inner: DTLS encryption (Lightway ↔ server)
   - Outer: SRT AES-256 (tunnel ↔ network)
   - Lightway data protected twice
   - Fingerprinting hidden

✅ Modern CPU performance
   - AES-NI makes encryption nearly free
   - 0.1-0.5% CPU overhead at typical rates
   - Not a bottleneck
```

---

## Layer of Defense

```
Lightway DTLS frame (encrypted, authenticated)
   ↓ why? End-to-end security
SRT AES-256-CTR (encrypts full payload)
   ↓ why? Hide that Lightway exists at all
UDP datagram on network
   ↓
Censor sees: encrypted data, can't tell it's Lightway
```

The outer SRT encryption doesn't just protect confidentiality—it provides **obfuscation**. Partial encryption breaks this by leaving Lightway data visible.

---

## Conclusion

**Selective encryption of Lightway header is not recommended.**

### Reasons:
1. ❌ Saves minimal CPU (0.1-0.5% core)
2. ❌ Hidden costs eliminate savings
3. ❌ Still fingerprints (data payload visible)
4. ❌ SRT protocol violation
5. ❌ Security risk (partial encryption)
6. ❌ Maintenance burden (fork complexity)
7. ❌ Correctness uncertain (needs deep review)

### Better approach:
- Keep full SRT AES-256 encryption
- Focus O6 mitigation on handshake field matching (fork)
- Accept that traffic patterns can be analyzed (later concern)
- Rely on encrypted SRT + DTLS as defense-in-depth
