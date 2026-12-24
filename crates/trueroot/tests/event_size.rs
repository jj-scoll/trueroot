//! What a queued event takes in memory, measured: the byte bounds of the feed
//! queues and the store's queue rest on [`event_bytes`].
//!
//! One test in a binary of its own: the counting allocator below is
//! process-wide, and a second test's allocations would be counted too.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::Timestamp;
use trueroot::clock::{Clock, FakeClock};
use trueroot::daemon::{FEED, PIPELINE_QUEUE};
use trueroot::decode::RawEvent;
use trueroot::entity::{EntityCache, MAX_CHAIN};
use trueroot::fim::FIM_QUEUE;
use trueroot::sink_queue::{PRIORITY_BYTES, event_bytes};
use trueroot::store::{PRIORITY_QUEUE, QUEUE_BYTES};
use trueroot_common::{KIND_EXEC, KIND_POLICY_MATCH, RawExec, RawPolicyMatch, match_kind, tags};

/// Live heap bytes, as jemalloc (the daemon's allocator) rounds them up.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);

fn class(n: usize) -> usize {
    match n {
        0..=8 => 8,
        9..=128 => n.next_multiple_of(16),
        _ => n.next_multiple_of(n.next_power_of_two() / 8),
    }
}

// SAFETY: every call goes to `System` unchanged; the counter is only
// bookkeeping on the side.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(class(layout.size()), Ordering::Relaxed);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(class(layout.size()), Ordering::Relaxed);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(p, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn exec(pid: u32, tag_bits: u32, added: u32) -> RawExec {
    // SAFETY: a `repr(C)` record of integers and byte arrays.
    let mut e: RawExec = unsafe { std::mem::zeroed() };
    e.hdr.kind = KIND_EXEC;
    e.hdr.tgid = pid;
    e.hdr.ppid = pid - 1;
    e.hdr.start_ns = 1_000_000_000_000 + u64::from(pid) * 1_000_000_000;
    e.hdr.lineage.tags = tag_bits;
    e.hdr.lineage.orphan_of = tag_bits;
    e.tags_added = added;
    e.match_kind = match_kind::EXE;
    e.path = [b'p'; 256];
    e.path[0] = b'/';
    e.path[255] = 0;
    e
}

/// Bytes that a boxed copy of `e` takes: what a queue holds.
fn measured<T: Clone>(e: &T) -> usize {
    let before = LIVE.load(Ordering::Relaxed);
    let copy = Box::new(e.clone());
    let taken = LIVE.load(Ordering::Relaxed) - before;
    drop(copy);
    taken
}

#[test]
fn an_event_takes_no_more_memory_than_the_queues_reckon() {
    let at: Timestamp = "2026-11-24T12:00:00Z".parse().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(at));
    let empty_heap = LIVE.load(Ordering::Relaxed);
    let mut c = EntityCache::new("0123456789abcdef".into(), 4096);
    let mut seen = |e: RawEvent| c.observe(e, &*clock).unwrap();

    let mut small = exec(4_000_000, 0, 0);
    small.path = [0; 256];
    small.path[..7].copy_from_slice(b"/bin/sh");
    small.args[..6].copy_from_slice(b"sh\0-c\0");
    small.argc = 2;
    let small = seen(RawEvent::Exec(small));

    // The deepest chain, every tag from another process, and arguments that
    // cost the most: each empty one is a `String` of its own.
    let first = 4_100_000;
    for i in 0..MAX_CHAIN as u32 {
        let tag = 1u32.checked_shl(i).unwrap_or(0) & tags::ALL;
        seen(RawEvent::Exec(exec(first + i, tags::ALL, tag)));
    }
    let last = first + MAX_CHAIN as u32;
    let mut empty = exec(last, tags::ALL, 0);
    empty.argc = 512;
    let empty = seen(RawEvent::Exec(empty));
    let mut letters = exec(last + 1, tags::ALL, 0);
    letters.argc = 256;
    letters.args.chunks_mut(2).for_each(|a| a[0] = b'a');
    let letters = seen(RawEvent::Exec(letters));
    // SAFETY: as above.
    let mut m: RawPolicyMatch = unsafe { std::mem::zeroed() };
    m.hdr = exec(last, tags::ALL, 0).hdr;
    m.hdr.kind = KIND_POLICY_MATCH;
    m.path = [b'p'; 256];
    let alert = seen(RawEvent::PolicyMatch(m));
    // As a Sigma alert carries it.
    let mut copied = alert.clone();
    copied.process.clone_from(&empty.process);

    let mut largest = 0;
    for (name, e) in [
        ("a small exec", &small),
        ("an exec with 512 empty arguments", &empty),
        ("an exec with 256 one-letter arguments", &letters),
        ("a policy match", &alert),
        ("an alert with 512 empty arguments", &copied),
    ] {
        let (is, reckoned) = (measured(e), event_bytes(e));
        println!("{name}: {is} bytes, reckoned {reckoned}");
        assert!(reckoned >= is, "{name}: {is} bytes, reckoned {reckoned}");
        assert!(reckoned <= is + is / 4, "{name}: {is}, reckoned {reckoned}");
        largest = largest.max(reckoned);
    }
    let writer = measured(&c.writer(&exec(last, tags::ALL, 0).hdr));
    // Processes with a long path and every tag.
    for pid in 1..=4096 {
        let mut e = exec(5_000_000 + pid, tags::ALL, tags::ALL);
        e.hdr.ppid = 1;
        c.observe(RawEvent::Exec(e), &*clock);
    }
    let process = (LIVE.load(Ordering::Relaxed) - empty_heap) / c.len();
    println!("the writer of a file change: {writer} bytes; a cached process: {process}");
    let mut total = 0;
    for (name, bytes) in [
        ("store queue", QUEUE_BYTES),
        ("feed queues", 2 * (FEED.bytes + PRIORITY_BYTES)),
        // Decoded events, the detection queue and the store's batch.
        (
            "events between stages",
            (PIPELINE_QUEUE + 1024 + 1024) * largest,
        ),
        ("file changes", FIM_QUEUE * (writer + 1024)),
        ("process table", 65_536 * process),
    ] {
        println!("{name}: at most {} MiB", bytes >> 20);
        total += bytes;
    }
    println!("together {} MiB", total >> 20);
    // Of the unit's 1 GiB; docs/limitations.md, "Memory of the queues".
    assert!(total <= 900 << 20, "{total}");
    // The store makes room for an alert with telemetry; this many alerts must
    // fit without.
    assert!(
        PRIORITY_QUEUE * largest <= QUEUE_BYTES,
        "{largest} bytes each"
    );
}
