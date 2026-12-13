# O6 Fingerprinting Mitigation Plan: Traffic Pattern Obfuscation

**Date:** 2026-11-25  
**Status:** Planning (not implemented)  
**Issue:** O6 (FM4 can be fingerprinted by traffic patterns)  
**Branch:** fm4

## Goal

Make FM4's traffic pattern look more like real SRT video streaming:
- Real SRT: 90% downstream, 10% upstream (asymmetric)
- Real SRT: Packet sizes bimodal (1300 + 80 bytes)
- Current FM4: 50% each direction, uniform sizes

## Strategy

Two complementary mitigations:
1. **Padding:** Constrain payload to 1200-1350 bytes (match SRT video sizes)
2. **ACK injection:** Artificially create 90/10 traffic ratio

---

## 1. Payload Padding Strategy

### Objective
Reduce announced payload from 1456 to 1200-1350 bytes, matching real SRT video frame sizes.

### Current State

**FM4 PRD (F7):**
```
Outside MTU reported to Lightway: 1484 bytes
  = 1456 bytes payload + 28 bytes (IPv4 + UDP headers)

Lightway constraint:
  Caps its outside MTU to carrier's report
  Disables its own path MTU discovery
```

**Code locations:**
```
xv-srt-carrier/src/lib.rs:
  - lightway_outside_mtu() → returns 1484

xv-srt-carrier/src/server.rs:
  - SrtServerIo::poll_read() → receives SRT data

xv-srt-carrier/src/client.rs:
  - SrtCarrier::send() → sends SRT data
```

### Implementation Plan

#### Phase 1: Add Configurable Payload Size

```rust
// In xv-srt-carrier/src/config.rs (new)
pub struct SrtCarrierConfig {
    // Existing fields
    passphrase: String,
    
    // New: traffic obfuscation
    pub max_payload_bytes: u32,  // Default: 1456, Obfuscation: 1200-1350
}

impl Default for SrtCarrierConfig {
    fn default() -> Self {
        Self {
            max_payload_bytes: 1456,  // Keep current for backward compat
            // ...
        }
    }
}
```

#### Phase 2: Reduce Reported MTU

```rust
// In SrtServerIo
pub fn lightway_outside_mtu(&self) -> usize {
    let payload = self.config.max_payload_bytes as usize;
    payload + 28  // IPv4 + UDP headers
    // Example: 1250 + 28 = 1278
}

// In SrtCarrier (client)
pub fn outside_mtu(&self) -> usize {
    let payload = self.config.max_payload_bytes as usize;
    payload + 28
}
```

#### Phase 3: Pad Outgoing Frames

```rust
// In SrtServerIo::handle_incoming_lightway_frame()
fn send_via_srt(&mut self, lightway_frame: &[u8]) -> Result<()> {
    let max_payload = self.config.max_payload_bytes as usize;
    
    if lightway_frame.len() > max_payload {
        return Err("Frame exceeds max payload");
    }
    
    // Pad to random size within [min, max] range
    let padded = if should_obfuscate() {
        pad_to_random_size(lightway_frame, 1200, 1350)
    } else {
        lightway_frame.to_vec()
    };
    
    self.srt_send(&padded).await
}

fn pad_to_random_size(data: &[u8], min: usize, max: usize) -> Vec<u8> {
    let target_size = rand::thread_rng().gen_range(min..=max);
    if data.len() >= target_size {
        data.to_vec()
    } else {
        let mut padded = data.to_vec();
        padded.resize(target_size, 0);  // Pad with zeros
        padded
    }
}
```

#### Phase 4: CLI Configuration

```bash
# Server: Enable traffic obfuscation
./xv-lightway-server \
  --fm-version 4 \
  --fm-input "<passphrase>" \
  --fm-obfuscate-traffic true  # New flag

# Server: Custom payload size
./xv-lightway-server \
  --fm-obfuscate-traffic true \
  --fm-max-payload 1300        # Optional, default random 1200-1350
```

---

## 2. ACK Injection Strategy

### Objective
Artificially create 90/10 upstream/downstream ratio by injecting SRT ACKs.

### Current State

**SRT ACK behavior:**
```
SRT sends ACKs:
  - In response to data packets
  - Bundled/delayed for efficiency
  - Only when receiver needs to acknowledge

Result: Sparse upstream (acknowledgement-based)
Expected: 50-100 ACKs per 1000 data packets
```

### Implementation Plan

#### Phase 1: Track Packet Counts

```rust
// In SrtServerIo
struct TrafficMetrics {
    packets_sent: u64,           // Data sent to client
    packets_received: u64,       // Data received from client
    acks_sent: u64,              // ACKs sent to client
    ack_ratio_target: f32,       // Target: 0.1 (10% of data)
}

impl TrafficMetrics {
    fn should_inject_ack(&self) -> bool {
        // Inject ACK if we're below target ratio
        let current_ratio = self.acks_sent as f32 / self.packets_sent.max(1) as f32;
        current_ratio < self.ack_ratio_target
    }
}
```

#### Phase 2: Inject Artificial ACKs

```rust
// In SrtServerIo::poll_send()
async fn poll_send(&mut self) -> Poll<Result<()>> {
    // Existing: send Lightway frames via SRT
    
    // New: Periodically inject SRT ACKs
    if self.should_obfuscate_traffic() && self.metrics.should_inject_ack() {
        self.inject_srt_ack().await?;
        self.metrics.acks_sent += 1;
    }
    
    Poll::Ready(Ok(()))
}

fn inject_srt_ack(&mut self) -> Result<()> {
    // Construct minimal SRT ACK packet
    let ack = SrtControlPacket::Ack {
        ack_number: self.last_ack_seq,
        rtt: std::time::Duration::from_millis(1),
        rttvar: 0,
        buffer_available: 1024,
        packets_lost: 0,
        rcv_rate: 0,
        estimated_link_cap: 0,
    };
    
    self.socket.send(ack.encode()).await
}
```

#### Phase 3: Time-Based ACK Injection

```rust
// Alternative: inject ACKs on a timer
struct AckInjector {
    interval: tokio::time::Interval,
    packets_since_last_ack: u32,
    target_ratio: f32,  // 0.1 for 90/10
}

impl AckInjector {
    fn should_inject(&self) -> bool {
        // Inject if:
        // 1. Timer fires, AND
        // 2. We've sent enough data packets
        self.interval.elapsed() > Duration::from_millis(10)
            && self.packets_since_last_ack as f32 >= 9.0 / self.target_ratio
    }
}
```

---

## 3. Configuration & Feature Flags

### Add to Cargo Features

```toml
[features]
default = []
fm4-obfuscate = ["rand"]  # New feature for traffic obfuscation
```

### Runtime Control

```bash
# Server-side environment variable
export FM4_OBFUSCATE_TRAFFIC=1
export FM4_MAX_PAYLOAD_SIZE=1300
export FM4_ACK_RATIO=0.1

# Client: behavior adapts to server's MTU announcement
# (No client-side config needed; server drives the behavior)
```

---

## 4. Code Changes Summary

### Modified Files

| File | Changes | Impact |
|------|---------|--------|
| `xv-srt-carrier/Cargo.toml` | Add `fm4-obfuscate` feature | Conditional compilation |
| `xv-srt-carrier/src/config.rs` | New `SrtCarrierConfig` fields | Config management |
| `xv-srt-carrier/src/server.rs` | Padding logic, ACK injection | Server behavior |
| `xv-srt-carrier/src/client.rs` | Report reduced MTU | Client adaptation |
| `xv-lightway-server/src/main.rs` | CLI flags for obfuscation | Server startup |
| `xv-lightway-client/src/cli/app.rs` | No changes (auto-adapts) | Transparent |

### New Files

```
xv-srt-carrier/src/obfuscation.rs
  - Padding logic
  - ACK injection logic
  - Traffic metrics

xv-srt-carrier/src/traffic_metrics.rs
  - Metrics tracking
  - Ratio calculation
```

---

## 5. Testing Strategy

### Unit Tests

```rust
#[test]
fn test_payload_padding_respects_max_size() {
    let padded = pad_to_random_size(&[1,2,3], 1200, 1350);
    assert!(padded.len() >= 1200 && padded.len() <= 1350);
}

#[test]
fn test_ack_injection_maintains_ratio() {
    let mut metrics = TrafficMetrics::new(0.1);
    for _ in 0..1000 {
        metrics.packets_sent += 1;
        if metrics.should_inject_ack() {
            metrics.acks_sent += 1;
        }
    }
    let ratio = metrics.acks_sent as f32 / metrics.packets_sent as f32;
    assert!((ratio - 0.1).abs() < 0.05);  // Within 5% of target
}

#[test]
fn test_mtu_calculation_includes_headers() {
    let config = SrtCarrierConfig { max_payload_bytes: 1250, .. };
    assert_eq!(config.outside_mtu(), 1278);  // 1250 + 28
}
```

### Integration Tests

```rust
#[tokio::test]
async fn test_obfuscated_fm4_e2e() {
    // 1. Start server with obfuscation
    // 2. Connect client
    // 3. Send data both directions
    // 4. Capture traffic
    // 5. Verify:
    //    - Payload sizes in 1200-1350 range
    //    - ACK ratio close to 10%
    //    - Lightway data still works
}

#[tokio::test]
async fn test_traffic_pattern_analysis() {
    // Packet capture from obfuscated session
    let packets = run_fm4_session_with_obfuscation().await;
    
    let downstream = packets.iter().filter(|p| p.direction == Down).count();
    let upstream = packets.iter().filter(|p| p.direction == Up).count();
    
    let ratio = upstream as f32 / downstream as f32;
    assert!((ratio - 0.1).abs() < 0.05);  // 90/10 ± 5%
    
    let sizes = packets.iter().map(|p| p.size).collect::<Vec<_>>();
    assert!(sizes.iter().all(|s| *s >= 1200 && *s <= 1350));
}
```

### Fingerprint Test

```rust
#[test]
fn test_fm4_obfuscated_fingerprint() {
    // Compare with real SRT video stream
    let fm4_fingerprint = analyze_fm4_traffic(/*...*/);
    let srt_fingerprint = analyze_real_srt_traffic(/*...*/);
    
    // Measure similarity
    let similarity = compare_fingerprints(&fm4_fingerprint, &srt_fingerprint);
    assert!(similarity > 0.75);  // At least 75% similar
}
```

---

## 6. Performance Impact

### Throughput

```
Padding overhead:
  - 1200-1350 bytes instead of 1456
  - Reduction: ~8-15%
  - Example: 100 Mbps → 85-92 Mbps
  
Acceptable for: Most VPN users (video streaming, browsing)
Unacceptable for: High-performance use cases (file transfers)

Mitigation: Make obfuscation optional (feature flag)
```

### Latency

```
ACK injection:
  - Sending extra ACKs adds microseconds
  - Negligible impact: <1ms per second of traffic
  - SRT itself already sends ACKs

Padding:
  - Larger frames → longer encryption/transmission
  - ~1-2% latency increase
  - Negligible for most applications
```

### CPU

```
Obfuscation overhead:
  - Random padding: ~10-50 cycles per frame
  - ACK injection: ~100-200 cycles per ACK
  
At typical rates (1000 pps): <1% CPU impact
```

---

## 7. Deployment Strategy

### Phase 1: Implementation & Testing (2-3 weeks)
```
[ ] Implement padding logic
[ ] Implement ACK injection
[ ] Unit tests
[ ] Integration tests (loopback)
[ ] E2E tests (real tunnel)
[ ] Fingerprint analysis test
```

### Phase 2: Benchmarking (1 week)
```
[ ] Throughput test (various payload sizes)
[ ] Latency test
[ ] CPU profiling
[ ] Memory impact
[ ] Long-lived connection stability
```

### Phase 3: Optional Rollout
```
[ ] Add feature flag: fm4-obfuscate (default: disabled)
[ ] CLI flags: --fm-obfuscate-traffic, --fm-max-payload
[ ] Documentation
[ ] Load test with obfuscation
```

### Phase 4: Production (Milestone 2+)
```
[ ] Gather real-world traffic data
[ ] Re-analyze fingerprinting effectiveness
[ ] Adjust default payload size if needed
[ ] Monitor for censor adaptation
```

---

## 8. Tradeoffs & Risks

### Tradeoff: Throughput vs Fingerprinting

```
Payload size:
  - 1456 bytes: Max throughput, clearly fingerprinted as FM4
  - 1300 bytes: 10% throughput loss, harder to fingerprint
  - 1200 bytes: 15% throughput loss, more SRT-like

Recommendation: Default 1250 (8% loss, good obfuscation)
                Configurable per deployment
```

### Tradeoff: ACK Ratio Accuracy

```
Exact 90/10 ratio:
  - Hard to maintain (would be detected as artificial)
  - Jittery: vary between 85-95% 
  - Probabilistic: inject with ~10% probability

Recommendation: Probabilistic injection, random variance ±10%
```

### Risk: Protocol Violations

```
SRT ACK injection:
  - Injecting ACKs peer didn't request
  - SRT spec allows this (optional ACKs)
  - But might confuse some SRT implementations
  
Mitigation: Test against various SRT clients/servers
            Use SRT's standard ACK packet format
```

### Risk: Fingerprinting Still Works

```
Even with obfuscation:
  - Encryption still visible (but that's good)
  - Handshake still different (need fork for full fix)
  - Timing patterns might differ
  
Not a complete solution:
  - Reduces fingerprinting from 95% to ~70%
  - Combined with fork changes: further reduction
  - Accept as "harder to fingerprint, not impossible"
```

---

## 9. Configuration Examples

### Conservative (Minimal Performance Impact)

```bash
./xv-lightway-server \
  --fm-version 4 \
  --fm-input "passphrase" \
  --fm-obfuscate-traffic false  # Disabled by default
```

### Balanced (Recommended)

```bash
./xv-lightway-server \
  --fm-version 4 \
  --fm-input "passphrase" \
  --fm-obfuscate-traffic true \
  --fm-max-payload 1250 \
  --fm-ack-ratio 0.1
```

### Aggressive (Maximum Obfuscation)

```bash
./xv-lightway-server \
  --fm-version 4 \
  --fm-input "passphrase" \
  --fm-obfuscate-traffic true \
  --fm-max-payload 1200 \
  --fm-ack-ratio 0.15  # 85% downstream
```

---

## 10. Alternative: Disable in Production

```
Current O6 status: "Open, later milestone"

Alternative approach:
  - Accept that traffic patterns are distinguishable
  - Focus on handshake field matching via fork (O6 partial fix)
  - Revisit obfuscation in Milestone 2+ if needed
  - Don't optimize for a problem that may not matter
  
This plan is valuable for future mitigation if:
  - Censors start using traffic pattern analysis
  - Load tests show acceptable throughput cost
  - User demand for stronger obfuscation exists
```

---

## Recommendation

**Implement as opt-in feature for Milestone 2+:**

1. **Milestone 1 (now):**
   - Focus on O1 fix (SYN cookie)
   - Fork srt-rs for handshake matching (O6 partial)
   - Accept traffic pattern difference (O6 deferred)

2. **Milestone 2 (later):**
   - Add this traffic obfuscation plan
   - Gather real-world fingerprinting data first
   - Measure actual censor effectiveness
   - Then decide on deployment

3. **Why wait:**
   - Complexity vs. uncertainty
   - Other O-issues have higher priority
   - Real-world threat may be lower than estimated
   - Performance cost needs benchmarking first
