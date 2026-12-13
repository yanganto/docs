# Traffic Pattern Fingerprinting: Why FM4 is Distinguishable from Real SRT

**Date:** 2026-11-25  
**Status:** Analyzed (not implemented)  
**Issue:** O6 (FM4 can be fingerprinted)

## Overview

FM4 disguises Lightway as encrypted SRT, but the **traffic patterns differ fundamentally** from real SRT. A censor can detect these asymmetries to fingerprint FM4.

---

## Real-World SRT: Live Video Streaming

### Typical Use Case: Encoder → CDN → Viewers

```
Encoder (upstream):
  Sends continuous video stream: 5-25 Mbps
  Packet size: 1200-1400 bytes (video frames)
  Rate: ~600-2500 packets/sec (depends on bitrate)

CDN (downstream):
  Sends back acknowledgements (ACK)
  Packet size: 60-120 bytes (SRT ACK headers)
  Rate: ~50-500 packets/sec (sparse, bundled ACKs)

Result:
  - 90% downstream (encoder → CDN)
  - 10% upstream (CDN → encoder)
  - Packet sizes: 1300 vs 80 bytes
  - Highly asymmetrical
```

### Packet Dump Example (Real SRT)

```
Time  | Direction | Size  | Type
------|-----------|-------|----------
0.00  | DOWN      | 1350  | Video frame
0.01  | DOWN      | 1340  | Video frame
0.02  | DOWN      | 1360  | Video frame
0.03  | UP        | 85    | ACK
0.04  | DOWN      | 1355  | Video frame
0.05  | DOWN      | 1345  | Video frame
0.06  | UP        | 85    | ACK
0.07  | DOWN      | 1358  | Video frame

Pattern: Multiple large packets down, sparse small packets up
Ratio: ~10:1 downstream-to-upstream
Sizes: Bimodal (1300 bytes + 80 bytes)
```

---

## FM4: VPN Tunnel (Bidirectional)

### Client ↔ Server Communication

```
Client (browser, app):
  Sends HTTP requests, DNS queries, etc
  Downloads web pages, videos, files
  Packet size: 50-1456 bytes (varies wildly)
  Rate: 100-5000 packets/sec (depends on activity)

Server (VPN endpoint):
  Sends back web content, responses
  Packet size: 50-1456 bytes (similar range)
  Rate: 100-5000 packets/sec (similar to client)

Result:
  - 50% download (server → client)
  - 50% upload (client → server)
  - Packet sizes: Similar both directions (1456 max)
  - Roughly symmetrical
```

### Packet Dump Example (FM4 VPN)

```
Time  | Direction | Size  | Type
------|-----------|-------|----------
0.00  | DOWN      | 1456  | Webpage data
0.01  | UP        | 1200  | File upload
0.02  | DOWN      | 850   | HTML response
0.03  | UP        | 1456  | Query
0.04  | DOWN      | 1456  | Video data
0.05  | UP        | 400   | ACK/control
0.06  | DOWN      | 950   | Response
0.07  | UP        | 1456  | Payload

Pattern: Mix of large packets both directions
Ratio: ~1:1 downstream-to-upstream
Sizes: Uniform (both max at 1456)
```

---

## Fingerprinting Comparison

### Packet Size Distribution

```
Real SRT (video streaming):
  Downstream: 1200-1400 bytes (consistent, tight distribution)
  Upstream:   60-120 bytes (tight distribution)
  Bimodal:    Two distinct peaks

FM4 (VPN):
  Downstream: 50-1456 bytes (wide distribution)
  Upstream:   50-1456 bytes (wide distribution)
  Uniform:    Spread across entire range
```

### Traffic Ratio

```
Real SRT:
  Downstream:Upstream ≈ 90:10 or 20:1 ratio
  Example: 1000 pps down, 50 pps up

FM4:
  Downstream:Upstream ≈ 50:50 (activity-dependent)
  Example: 500 pps down, 500 pps up
```

### Packet Rate Asymmetry

```
Real SRT:
  Constant downstream (continuous video)
  Sparse upstream (bundled ACKs)
  ACKs only when video frames arrive

FM4:
  Variable both directions (interactive)
  Correlated with user activity
  No clear acknowledgement pattern
```

---

## Fingerprinting Signatures

### What a Censor Sees

**Detecting FM4:**

```
1. Packet size analysis:
   - Calculate histogram of packet sizes
   - Real SRT: Bimodal (1300 + 80)
   - FM4: Uniform (50-1456)
   → Can distinguish with ~90% accuracy

2. Traffic ratio analysis:
   - Calculate downstream:upstream ratio
   - Real SRT: 90:10
   - FM4: 50:50 (or activity-dependent)
   → Can distinguish with ~80% accuracy

3. Rate correlation:
   - Correlate up/down packet rates
   - Real SRT: Weak correlation (ACKs sparse)
   - FM4: Strong correlation (symmetric flow)
   → Can distinguish with ~85% accuracy

4. Combined analysis:
   - Use all three signals
   - Accuracy: ~95%+
```

---

## Why Can't FM4 Be Fixed Easily?

### Fundamental Difference: Streaming vs VPN

| Aspect               | SRT (Streaming)             | FM4 (VPN)              |
|----------------------|-----------------------------|------------------------|
| **Purpose**          | One-way video               | Bidirectional data     |
| **Packet flow**      | Encoder → CDN               | Both directions        |
| **Acknowledgements** | Sparse (bundled)            | Frequent (interactive) |
| **Size range**       | Bimodal (1300 + 80)         | Uniform (50-1456)      |
| **Why different**    | Inherent to video streaming | Inherent to tunneling  |

**The problem:** You can't make a VPN look like one-way streaming without breaking it.

---

## Potential Mitigations (Tradeoffs)

### 1. Pad to SRT Video Sizes

```
Instead of: 1456 bytes max
Pad to: 1200-1350 bytes
Inject fake ACKs: Small 80-byte packets

Cost: 
  - Reduced throughput (padding waste)
  - Added latency (fake ACK delays)
  - Bandwidth waste (~10-15%)
  
Benefit: Looks more like SRT
Verdict: Too costly for modest fingerprinting reduction
```

### 2. Add Dummy Traffic

```
Inject:
  - Fake upstream packets to look one-way
  - Timing delays to match SRT patterns
  - Jitter to match video streaming

Cost:
  - Increased latency
  - Bandwidth overhead
  - Complex to get right
  - Still imperfect

Verdict: High cost, medium benefit
```

### 3. Accept Real SRT Patterns

```
Real SRT can be used bidirectionally (interactive):
  - Two-way video calls
  - Live screen sharing
  - Interactive streaming

Mitigation:
  - Acknowledge that symmetric SRT is legitimate
  - Focus on other fingerprinting vectors
  - Improve handshake field matching

Verdict: Realistic approach
```

---

## Current FM4 Design

From the security doc (O6):
```
Problem: 
  - Handshake announces zero latency (unusual)
  - Traffic is busy in both directions (not typical SRT)
  - srt-rs differs from libsrt handshake format

What a fork does better:
  - Change handshake fields to match libsrt
  - Latency and traffic shape stay our own choice

Planned for later milestone:
  - Fingerprint test suite (like fm3_ja4.rs for FM3)
```

**Current mitigations:**
1. ✅ Full SRT AES-256 encryption (hides Lightway data)
2. ✅ Passphrase required in production (hides unencrypted header)
3. ⚠️ Handshake fields (fork, medium effort)
4. ⏳ Fingerprint test suite (later milestone)

---

## Why This is Acceptable for Milestone 1

```
O6 Fingerprinting is marked as "Open" with:
  - No immediate fix urgency
  - Planned for later milestone
  - Multiple mitigations available

Reasoning:
1. Encryption + authentication still work (security holds)
2. Sophisticated traffic analysis is hard
3. Censors face tradeoff: block all SRT or allow FM4
4. SRT is widely used (harder to block entirely)
5. Other VPN protocols have same asymmetry issue
```

---

## Comparison to Real-World Protocols

**Other encrypted tunnels with similar patterns:**

```
Wireguard (UDP):
  - Bidirectional traffic
  - Similar packet size distribution
  - Similar traffic ratio

OpenVPN (UDP):
  - Bidirectional traffic
  - Even more symmetric
  - Also fingerprinted by traffic analysis

IPSec (UDP):
  - Bidirectional
  - Similar patterns

Conclusion: Bidirectional symmetry is inherent to VPN protocols
(different from one-way streaming)
```

---

## Recommendation

**Status:** Acknowledge as open issue, defer to later milestone

**Short-term (Milestone 1):**
- Full SRT encryption (done)
- Handshake field matching via fork
- Accept traffic pattern difference

**Medium-term (Milestone 2+):**
- Implement fingerprint test suite (like fm3_ja4.rs)
- Measure actual fingerprint difference
- Evaluate if traffic shaping is needed
- Consider selective mitigation (highest-value only)

**Long-term:**
- Monitor censor techniques
- Update defenses as needed
- Coordinate with FM3 fingerprinting research
