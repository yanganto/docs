# #YWH-PGM15623-893 — Improper Fragment Reassembly on lightway-core

Improper fragment reassembly in `handle_outside_data_fragment()`
(`lightway-core/src/connection.rs`) via `FragmentMap::add_fragment()`
(`lightway-core/src/connection/fragment_map.rs`) leads to cross-packet splicing.

| Field                 | Value                                                                           |
|-----------------------|---------------------------------------------------------------------------------|
| Priority              | —                                                                               |
| Bug type              | Business Logic Errors (CWE-840) => [Remediation](#remediation)                  |
| CVE                   | —                                                                               |
| Impact                | Cross-Packet Splicing                                                           |
| Scope                 | https://github.com/expressvpn/lightway                                          |
| Severity              | M, score: 4.3, vector: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`           |
| Endpoint              | `handle_outside_data_fragment()` in `lightway-core/src/connection.rs`           |
| Vulnerable part       | others                                                                          |
| Part name             | `FragmentMap::add_fragment()` in `lightway-core/src/connection/fragment_map.rs` |
| Payload               | `id=4242, offset=8, more_fragments=0, data=BBBBBBBB`                            |
| Technical Environment | Ubuntu 22.04.5 LTS x86_64, rustc 1.97.1                                         |

## Description

Lightway reassembles fragmented inside packets on the receive path. Each decrypted
`DataFrag` / `EncodedDataFrag` frame is handed to `handle_outside_data_fragment`, which
forwards it to the per-connection `FragmentMap`. The reassembly cache is keyed on the
16-bit fragment id and nothing else.

```rust
// lightway-core/src/connection/fragment_map.rs:20
pub(crate) struct FragmentMap(LruCache<u16, FragmentedPacket>);
```

`add_fragment` looks the id up with `get_or_insert_mut`, so a fragment merges into
whatever incomplete reassembly already sits under that id. An entry is removed on a
fragment error and on completion; an incomplete entry is otherwise removed only when the
4096-entry LRU evicts it. No timer touches it.

```rust
// lightway-core/src/connection/fragment_map.rs:31-54
pub(crate) fn add_fragment(&mut self, frag: wire::DataFrag) -> FragmentMapResult {
    let id = frag.id;
    let fp = self.0.get_or_insert_mut(id, FragmentedPacket::new);   // merges into any same-id partial

    if let Err(err) = fp.update(frag) {
        // ...
        self.0.pop(&id).unwrap();                                   // removal: fragment error
        return FragmentMapResult::Err(err);
    }

    match fp.try_complete() {
        Some(b) => {
            // ...
            let _ = self.0.pop(&id);                                // removal: completion
            FragmentMapResult::Complete(b)
        }
        None => FragmentMapResult::Incomplete,                      // partial persists; no deadline
    }
}
```

`update` places a contiguous fragment by extending the existing run through
`add_wire_frag`, with no check that it belongs to the same logical packet.

```rust
// lightway-core/src/connection/fragment_map.rs:89-107
} else if frag.end_offset() == curr.start || curr.end() == frag.start_offset() {
    // Contiguous right before or after this fragment
    curr.add_wire_frag(frag)?;                       // extends the stored run
    // ...
    return Ok(());
}
```

`add_wire_frag` appends the new fragment's bytes and adopts its `more_fragments` flag, so
a fragment carrying `more_fragments=0` marks the whole extended run as final.

```rust
// lightway-core/src/connection/fragment_map.rs:201-207
} else if self.end() == frag.start_offset() {
    if self.is_last {
        return Err(FragmentMapError::AfterLast);
    }
    self.size += frag.data.len();
    self.data.push(frag.data);
    self.is_last = !frag.more_fragments;             // a new packet's tail closes the run
}
```

Completion is then unconditional on the shape of the run: a single fragment that starts at
offset 0 and is marked last is a "complete packet", regardless of how many distinct wire
packets contributed to it.

```rust
// lightway-core/src/connection/fragment_map.rs:170-172
fn is_complete_packet(&self) -> bool {
    self.start == 0 && self.is_last
}
```

The sender that produces these ids draws them from a `Wrapping<u16>` counter, so an id
repeats every 65536 fragmented packets.

```rust
// lightway-core/src/connection.rs:583
    fragment_counter: std::num::Wrapping<u16>,

// lightway-core/src/connection.rs:1449-1452
fn next_fragment_id(&mut self) -> u16 {
    self.fragment_counter += 1;
    self.fragment_counter.0
}
```

Put together: if a fragmented packet A loses one fragment, A's partial run is orphaned
under id `N` and never expires. When id `N` recurs — the honest counter wraps, or a peer
reuses it — a fragment of a different packet B that happens to be contiguous with A's
orphan is appended, and if it closes the run the cache delivers A's head concatenated with
B's tail as one packet. The path runs only after the peer is `Online`, and the completing
fragment's `is_encoded` flag (not the orphan's) decides whether the spliced buffer is
treated as codec-encoded.

```rust
// lightway-core/src/connection.rs:2661-2678
fn handle_outside_data_fragment(
    &mut self,
    frag: wire::DataFrag,
    is_encoded: bool,
) -> ConnectionResult<()> {
    if !matches!(self.state, State::Online) {           // reached only post-authentication
        return Err(ConnectionError::InvalidState);
    }

    match self.fragment_map.add_fragment(frag) {
        FragmentMapResult::Complete(data) => {
            self.handle_outside_data_bytes(data, is_encoded)?;   // routed by THIS call's is_encoded
            Ok(())
        }
        FragmentMapResult::Incomplete => Ok(()),
        FragmentMapResult::Err(err) => Err(err.into()),
    }
}
```

`is_encoded` is `false` for a `DataFrag` frame and `true` for an `EncodedDataFrag` frame
(`connection.rs:1894-1899`), and it is not part of the reassembly key, so a run assembled
from a plain orphan and an encoded closing fragment is routed as encoded, or the reverse.

## Exploitation

1. Authenticate as an ordinary client and reach `State::Online`;
   `handle_outside_data_fragment` rejects fragments in any other state
   (`connection.rs:2666`).
2. Send one head fragment `id=N, offset=0, more_fragments=1` carrying a chunk of data, and
   never send the rest of that packet. `add_fragment` inserts a `FragmentedPacket` under
   `N` holding a single run `0..len(head)` with `is_last=false` (`fragment_map.rs:33`,
   `:113`). Nothing removes it.
3. Wait for id `N` to recur. A malicious peer picks `N` directly on its next fragmented
   packet; an honest sender reaches it after the `Wrapping<u16>` counter wraps 65536
   fragmented packets later (`connection.rs:1449-1452`).
4. Send a fragment `id=N, offset=len(head), more_fragments=0` belonging to the new packet
   B. It is contiguous with the orphan (`frag.start_offset() == curr.end()`), so `update`
   appends it (`fragment_map.rs:89-107`) and `add_wire_frag` sets `is_last=true` (`:207`).
5. `try_complete` now sees one run from offset 0 marked last (`fragment_map.rs:121-127`,
   `:170-172`) and returns `Complete`. `handle_outside_data_fragment` forwards A's head
   concatenated with B's tail to `handle_outside_data_bytes` (`connection.rs:2672`), which
   delivers it to the inside interface. No error is raised at any step.

## PoC

- **Commit:** `faefedc`
- **Test:** [appendix](#appendix-complete-poc-source), saved as `lightway-core/tests/poc_fragment_id_reuse_splice.rs`

**Docker reproduction.** Save the appendix source as `poc_fragment_id_reuse_splice.rs`
beside this `Dockerfile`, then `docker build -t poc . && docker run --rm poc`.

```dockerfile
FROM rust:1-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang libclang-dev cmake pkg-config && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/expressvpn/lightway /src && git -C /src checkout faefedc
WORKDIR /src
COPY poc_fragment_id_reuse_splice.rs lightway-core/tests/
CMD ["cargo", "test", "-p", "lightway-core", "--test", "poc_fragment_id_reuse_splice", "--", "--nocapture"]
```

`FragmentMap`, `FragmentedPacket`, `Fragment` and `wire::DataFrag` are all `pub(crate)`,
so an integration test cannot name them. The reassembly types are reproduced verbatim from
the cited lines and driven directly, over the product's own
`LruCache<u16, FragmentedPacket>`. Two disclosed deviations: `wire::DataFrag` is reproduced
as a local `DataFrag` with the same fields and offset helpers; and the reused `add` wrapper
takes a logical `now` tick used only when the timeout fix is enabled (`POC_FRAG_FIX=1`), so
the negative control needs no wall clock. With the fix disabled the tick is ignored and
`add` is exactly the reproduced `FragmentMap::add_fragment` (`fragment_map.rs:31-54`).

**The run.** Packet A contributes `AAAAAAAA` (its tail never arrives) and packet B, under
the reused id, contributes `BBBBBBBB`; the reassembler delivers the concatenation.

```console
$ cargo test -p lightway-core --test poc_fragment_id_reuse_splice -- --nocapture

running 1 test
orphan for id 4242 still present after 200 unrelated fragments (no time-based eviction): true
packet A head: AAAAAAAA (id 4242, offset 0, more_fragments=true, tail never arrives)
packet B tail: BBBBBBBB (id 4242 reused, offset 8, is_last)
delivered to inside path: AAAAAAAABBBBBBBB  <-- spliced from two packets, no error
test poc_fragment_id_reuse_splice_delivers_spliced_packet ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

The delivered packet `AAAAAAAABBBBBBBB` is A's head joined to B's tail, handed to the
inside path with no error.

**Negative control.** Apply the one change below in the reproduced `add` (selected by
`POC_FRAG_FIX=1`), which drops a partial packet whose reassembly deadline has passed before
the recurring id can extend it, exactly as the Remediation diff does in the product
`add_fragment`. The same two fragments now leave B in a fresh reassembly and deliver
nothing, so the `Complete` assertion fails.

```console
$ POC_FRAG_FIX=1 cargo test -p lightway-core --test poc_fragment_id_reuse_splice -- --nocapture

running 1 test
orphan for id 4242 still present after 200 unrelated fragments (no time-based eviction): true
packet A head: AAAAAAAA (id 4242, offset 0, more_fragments=true, tail never arrives)
packet B tail: BBBBBBBB (id 4242 reused, offset 8, is_last)
id 4242 started a FRESH reassembly; nothing delivered (no splice)

thread 'poc_fragment_id_reuse_splice_delivers_spliced_packet' panicked at lightway-core/tests/poc_fragment_id_reuse_splice.rs:391:31:
a completed packet was delivered to the inside path
test poc_fragment_id_reuse_splice_delivers_spliced_packet ... FAILED

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Risk

An inside packet delivered to the TUN can be composed of fragments from two different
source packets, and neither the reassembler nor `handle_outside_data_bytes` raises an
error. The honest trigger is silent corruption of legitimate traffic: a fragmented packet
that loses one fragment leaves an orphan that never expires, and once the sender's
`Wrapping<u16>` id has cycled through 65536 fragmented packets, a later packet's contiguous
fragment can complete the orphan into a spliced packet the inside stack never sent. An
authenticated peer can also drive the splice deterministically by orphaning a head under
some id and then reusing that id with a contiguous closing fragment. The impact is bounded
— each `Connection` has its own `FragmentMap`, so fragments never cross between peers, and
a spliced packet with a mismatched length or checksum is usually dropped by the inside
stack — which is why this is a data-integrity defect rather than a channel compromise. The
related `is_encoded` gap means the codec treatment of a completed packet follows whichever
fragment closed it, not the packet's own frame type.

## Preempt the Rebuttal

**Authenticated, not on-path.** The attacker holds a normal account and sends its own
frames on its own connection; it never intercepts or modifies another peer's traffic.
Reusing a fragment id is a value choice in a field the sender owns.

**The primary path needs no attacker.** The splice also occurs for a wholly honest client
and server: one lost fragment plus the ordinary 65536-packet id wrap is sufficient, and
there is no timer to discard the orphan in between. The deterministic peer-driven reuse in
the PoC is a reproduction of the same mechanism, not a precondition for it.

**Per-connection isolation is real and stated.** Because `FragmentMap` is per-connection,
the two spliced halves come from the same peer's stream, so this does not let one client
forge another client's packets. The defect is that a completed reassembly is not guaranteed
to be a single wire packet.

**A timeout is sufficient, an epoch is not required.** The reassembler cannot distinguish
A's fragments from B's by any wire field, because the 16-bit id is the only packet
identifier the format carries. A deadline is the standard defence (IP reassembly relies on
one) and closes the honest path completely: fragments of one packet arrive within a round
trip, far inside any sane deadline, while a recurring id is 65536 packets away.

## Remediation

Give each partial reassembly a deadline and drop it before a recurring id can extend it.
The change is local to `FragmentMap::add_fragment` and `FragmentedPacket`, needs no
wire-format change, and is invisible to peers.

```diff
diff --git a/lightway-core/src/connection/fragment_map.rs b/lightway-core/src/connection/fragment_map.rs
index 20d8896..81413ff 100644
--- a/lightway-core/src/connection/fragment_map.rs
+++ b/lightway-core/src/connection/fragment_map.rs
@@ -1,4 +1,5 @@
 use std::num::NonZeroU16;
+use std::time::{Duration, Instant};

 use bytes::{Bytes, BytesMut};
 use lru::LruCache;
@@ -32,6 +33,15 @@ impl FragmentMap {
         let id = frag.id;
         let fp = self.0.get_or_insert_mut(id, FragmentedPacket::new);

+        // A partial reassembly has a deadline. If the entry under this id has
+        // been waiting longer than the reassembly timeout it belongs to an
+        // earlier packet whose 16-bit fragment id has since recurred (the
+        // sender's counter is `Wrapping<u16>`). Drop the stale orphan and start
+        // fresh so a new packet's fragment is never spliced onto it.
+        if fp.created.elapsed() > FragmentedPacket::REASSEMBLY_TIMEOUT {
+            *fp = FragmentedPacket::new();
+        }
+
         if let Err(err) = fp.update(frag) {
             // No `entry` API for LRU so we must lookup again in
             // order to remove, which must succeed since we have a
@@ -57,12 +67,21 @@ impl FragmentMap {
 /// Track a single fragmented packet
 struct FragmentedPacket {
     fragments: Vec<Fragment>,
+    /// When this partial reassembly was started, for the reassembly deadline.
+    created: Instant,
 }

 impl FragmentedPacket {
+    /// Maximum time a partial packet may wait for its remaining fragments.
+    /// Fragments of one packet arrive within a round trip, so this is a
+    /// generous bound and is far shorter than the interval over which the
+    /// 16-bit fragment id can wrap and recur.
+    const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(2);
+
     fn new() -> Self {
         Self {
             fragments: Vec::with_capacity(4),
+            created: Instant::now(),
         }
     }
```

The deadline is checked lazily when the id is next touched, so no sweep task is needed. A
stricter alternative is to add a per-packet generation to the wire format and include it in
the key; that eliminates even the deterministic same-peer self-splice, but it changes the
frame format, so a peer without the change would have its fragmented packets rejected, and
the timeout above already closes the honest-corruption path. Applied to the tree, the diff
compiles and the `lightway-core` library suite passes.

```console
$ cargo test -p lightway-core --lib

test result: ok. 502 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s
```

## Appendix: complete PoC source

Save verbatim as `lightway-core/tests/poc_fragment_id_reuse_splice.rs`.

```rust
//! PoC: inbound fragment reassembly splices two different packets because a
//! partial reassembly is identified by the 16-bit fragment id alone, with no
//! per-packet generation and no reassembly timeout.
//!
//! `FragmentMap` is `LruCache<u16, FragmentedPacket>`, keyed only on the
//! fragment id (`lightway-core/src/connection/fragment_map.rs:20`).
//! `add_fragment` does `get_or_insert_mut(id, FragmentedPacket::new)`
//! (`fragment_map.rs:31-54`), so a fragment merges into whatever incomplete
//! reassembly already sits under that id. A completed id is popped; an
//! *incomplete* one is only ever removed by completion, a fragment error, or
//! the 4096-entry LRU cap. There is no time-based eviction anywhere in the
//! module.
//!
//! The sender's id generator is `Wrapping<u16>`
//! (`connection.rs:583`, `next_fragment_id` `connection.rs:1449-1452`), so ids
//! repeat every 65536 fragmented packets. When a fragmented packet loses one
//! fragment its orphan survives, and when the id later recurs (honest wrap, or
//! a peer that deliberately reuses it) the same-id fragment of a *different*
//! packet is contiguous with the orphan. `FragmentedPacket::update` extends the
//! stored run (`fragment_map.rs:69-115`) and `try_complete` accepts it because
//! `is_complete_packet` is just `start == 0 && is_last`
//! (`fragment_map.rs:121-127`, `:170-172`), delivering to the inside path a
//! packet whose halves came from two different source packets, with no error.
//!
//! `FragmentMap`, `FragmentedPacket`, `Fragment` and `wire::DataFrag` are all
//! `pub(crate)`, so an integration test cannot name them. The types below are
//! reproduced verbatim from the cited lines and driven directly. The only
//! deviations, both disclosed at their site: `wire::DataFrag` is reproduced as
//! a local `DataFrag` with the same fields and offset helpers; and the reused
//! `add` wrapper carries a logical `now` tick used *only* when the timeout fix
//! is enabled (`POC_FRAG_FIX=1`) so the negative control needs no wall clock.
//! With the fix disabled the tick is ignored and `add` is exactly the
//! reproduced product `FragmentMap::add_fragment` (`fragment_map.rs:31-54`).

use std::num::NonZeroU16;

use bytes::{Bytes, BytesMut};
use lru::LruCache;

// ---------------------------------------------------------------------------
// Reproduced `wire::DataFrag` (data_frag.rs:30-35, start/end_offset :135-142).
// ---------------------------------------------------------------------------
#[derive(Clone)]
struct DataFrag {
    id: u16,
    offset: usize,
    more_fragments: bool,
    data: Bytes,
}

impl DataFrag {
    // data_frag.rs:135-137
    fn start_offset(&self) -> usize {
        self.offset
    }
    // data_frag.rs:140-142
    fn end_offset(&self) -> usize {
        self.offset + self.data.len()
    }
}

// ---------------------------------------------------------------------------
// Reproduced result and error types (fragment_map.rs:9-17, :215-227).
// ---------------------------------------------------------------------------
enum FragmentMapResult {
    Complete(BytesMut),
    Incomplete,
    Err(FragmentMapError),
}

#[derive(Debug)]
enum FragmentMapError {
    Empty,
    Overlapping,
    LastFragmentBeforeCurrentTail,
    AfterLast,
}

type Result<T> = std::result::Result<T, FragmentMapError>;

// ---------------------------------------------------------------------------
// Reproduced `Fragment` (fragment_map.rs:139-213), verbatim.
// ---------------------------------------------------------------------------
struct Fragment {
    start: usize,
    size: usize,
    is_last: bool,
    data: Vec<Bytes>,
}

impl Fragment {
    fn new(data: DataFrag) -> Self {
        let DataFrag {
            offset,
            more_fragments,
            data,
            ..
        } = data;

        Self {
            start: offset,
            size: data.len(),
            is_last: !more_fragments,
            data: vec![data],
        }
    }

    fn end(&self) -> usize {
        self.start + self.size
    }

    fn is_complete_packet(&self) -> bool {
        self.start == 0 && self.is_last
    }

    fn merge(&mut self, mut next: Self) -> Result<()> {
        assert_eq!(self.end(), next.start, "Fragments are not contiguous");

        if self.is_last {
            return Err(FragmentMapError::AfterLast);
        }

        self.size += next.size;
        self.is_last = next.is_last;
        self.data.append(&mut next.data);
        Ok(())
    }

    fn add_wire_frag(&mut self, frag: DataFrag) -> Result<()> {
        if self.start == frag.end_offset() {
            if !frag.more_fragments {
                return Err(FragmentMapError::LastFragmentBeforeCurrentTail);
            }
            self.start = frag.start_offset();
            self.size += frag.data.len();
            self.data.insert(0, frag.data);
        } else if self.end() == frag.start_offset() {
            if self.is_last {
                return Err(FragmentMapError::AfterLast);
            }
            self.size += frag.data.len();
            self.data.push(frag.data);
            self.is_last = !frag.more_fragments;
        } else {
            panic!("New wire::DataFrag must be contiguous");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Reproduced `FragmentedPacket` (fragment_map.rs:57-136), verbatim.
// ---------------------------------------------------------------------------
struct FragmentedPacket {
    fragments: Vec<Fragment>,
}

impl FragmentedPacket {
    fn new() -> Self {
        Self {
            fragments: Vec::with_capacity(4),
        }
    }

    fn update(&mut self, frag: DataFrag) -> Result<()> {
        if frag.data.is_empty() {
            return Err(FragmentMapError::Empty);
        }

        for idx in 0..self.fragments.len() {
            let curr = &mut self.fragments[idx];

            // Check for overlap
            if frag.end_offset() > curr.start && frag.start_offset() < curr.end() {
                return Err(FragmentMapError::Overlapping);
            };

            // No overlaps, so now try to see where it will fit.
            if frag.end_offset() < curr.start {
                self.fragments.insert(idx, Fragment::new(frag));
                return Ok(());
            } else if frag.end_offset() == curr.start || curr.end() == frag.start_offset() {
                // Contiguous right before or after this fragment
                curr.add_wire_frag(frag)?;

                if idx < self.fragments.len() - 1
                    && self.fragments[idx].end() == self.fragments[idx + 1].start
                {
                    let frag = self.fragments.remove(idx + 1);
                    self.fragments[idx].merge(frag)?;
                }

                return Ok(());
            }
        }

        // New non-contiguous frag after the last fragment or no fragments
        self.fragments.push(Fragment::new(frag));
        Ok(())
    }

    fn try_complete(&mut self) -> Option<BytesMut> {
        if self.fragments.len() != 1 {
            return None;
        }
        if !self.fragments[0].is_complete_packet() {
            return None;
        }

        let frag = self.fragments.remove(0);
        debug_assert!(self.fragments.is_empty());

        let mut b = BytesMut::with_capacity(frag.size);
        b.extend(frag.data);

        Some(b)
    }
}

// ---------------------------------------------------------------------------
// Reproduced `FragmentMap` (fragment_map.rs:20-54), verbatim. The backing store
// is the product's `LruCache<u16, FragmentedPacket>`, keyed only on the id.
// ---------------------------------------------------------------------------
struct FragmentMap(LruCache<u16, FragmentedPacket>);

impl FragmentMap {
    const DEFAULT_MAX_ENTRIES: NonZeroU16 = NonZeroU16::new(4096).unwrap();

    fn new(max_capacity: NonZeroU16) -> Self {
        Self(LruCache::new(max_capacity.into()))
    }

    fn add_fragment(&mut self, frag: DataFrag) -> FragmentMapResult {
        let id = frag.id;
        let fp = self.0.get_or_insert_mut(id, FragmentedPacket::new);

        if let Err(err) = fp.update(frag) {
            self.0.pop(&id).unwrap();
            return FragmentMapResult::Err(err);
        }

        match fp.try_complete() {
            Some(b) => {
                let _ = self.0.pop(&id);
                FragmentMapResult::Complete(b)
            }
            None => FragmentMapResult::Incomplete,
        }
    }
}

// ---------------------------------------------------------------------------
// Test-only wrapper. `add` is the reproduced product path; when `fix` is set it
// first drops any partial reassembly whose deadline has passed, exactly as the
// Remediation diff does in `add_fragment`. `now` is a logical tick, ignored
// unless `fix` is set, so the negative control is deterministic and needs no
// wall clock.
// ---------------------------------------------------------------------------
struct Reassembler {
    map: FragmentMap,
    fix: bool,
    timeout: u64,
    created: std::collections::HashMap<u16, u64>,
}

impl Reassembler {
    fn new(fix: bool, timeout: u64) -> Self {
        Self {
            map: FragmentMap::new(FragmentMap::DEFAULT_MAX_ENTRIES),
            fix,
            timeout,
            created: std::collections::HashMap::new(),
        }
    }

    fn contains(&self, id: u16) -> bool {
        self.map.0.contains(&id)
    }

    fn add(&mut self, frag: DataFrag, now: u64) -> FragmentMapResult {
        let id = frag.id;

        if self.fix {
            // Fix: a partial packet has a reassembly deadline. Drop a stale
            // orphan before a recurring id can splice a new fragment onto it.
            if let Some(&t) = self.created.get(&id) {
                if now.saturating_sub(t) > self.timeout {
                    self.map.0.pop(&id);
                    self.created.remove(&id);
                }
            }
        }

        let was_present = self.map.0.contains(&id);
        let r = self.map.add_fragment(frag);
        if self.fix {
            match &r {
                FragmentMapResult::Incomplete if !was_present => {
                    self.created.insert(id, now);
                }
                FragmentMapResult::Complete(_) | FragmentMapResult::Err(_) => {
                    self.created.remove(&id);
                }
                FragmentMapResult::Incomplete => {}
            }
        }
        r
    }
}

fn s(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap_or("<binary>")
}

#[test]
fn poc_fragment_id_reuse_splice_delivers_spliced_packet() {
    let fix = std::env::var("POC_FRAG_FIX").is_ok();
    const ID: u16 = 4242;
    const TIMEOUT: u64 = 100;

    let mut r = Reassembler::new(fix, TIMEOUT);

    // (1) Packet A is fragmented; only its head fragment arrives. The tail is
    //     lost, so the reassembly under id 4242 is orphaned (Incomplete).
    let a = DataFrag {
        id: ID,
        offset: 0,
        more_fragments: true,
        data: Bytes::from_static(b"AAAAAAAA"),
    };
    assert!(matches!(r.add(a.clone(), 0), FragmentMapResult::Incomplete));

    // (2) Nothing expires the orphan. 200 unrelated fragments (other ids) pass
    //     and it is still present; the only removals are completion, a fragment
    //     error, or the 4096-entry LRU cap (fragment_map.rs:31-54). No timer.
    for k in 0..200u16 {
        let _ = r.add(
            DataFrag {
                id: 1000 + k,
                offset: 0,
                more_fragments: true,
                data: Bytes::from_static(b"........"),
            },
            k as u64,
        );
    }
    println!(
        "orphan for id {ID} still present after 200 unrelated fragments (no time-based eviction): {}",
        r.contains(ID)
    );

    // (3) Much later the 16-bit id recurs: the sender's Wrapping<u16> counter
    //     wraps after 65536 fragmented packets (connection.rs:583, 1449-1452),
    //     or a peer simply reuses it. Packet B is a *different* packet; its
    //     fragment at offset 8 arrives and is contiguous with A's orphan.
    let now_reuse = 1_000_000; // the id-reuse interval, >> TIMEOUT
    let b = DataFrag {
        id: ID,
        offset: 8,
        more_fragments: false,
        data: Bytes::from_static(b"BBBBBBBB"),
    };
    println!(
        "packet A head: {} (id {ID}, offset 0, more_fragments=true, tail never arrives)",
        s(&a.data)
    );
    println!(
        "packet B tail: {} (id {ID} reused, offset 8, is_last)",
        s(&b.data)
    );

    let delivered = match r.add(b, now_reuse) {
        FragmentMapResult::Complete(bytes) => {
            println!("delivered to inside path: {}  <-- spliced from two packets, no error", s(&bytes));
            Some(bytes)
        }
        FragmentMapResult::Incomplete => {
            println!("id {ID} started a FRESH reassembly; nothing delivered (no splice)");
            None
        }
        FragmentMapResult::Err(e) => {
            println!("fragment rejected: {e:?}");
            None
        }
    };

    // The delivered packet is A's head concatenated with B's tail: a packet
    // handed to the inside data path whose two halves came from two different
    // source packets, with no error raised. A reassembler that drops the stale
    // orphan instead starts B fresh, so nothing is delivered and this fails.
    let delivered = delivered.expect("a completed packet was delivered to the inside path");
    assert_eq!(
        &delivered[..],
        &b"AAAAAAAABBBBBBBB"[..],
        "the inside path received a packet spliced from two different source packets"
    );
}
```
