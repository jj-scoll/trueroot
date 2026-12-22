//! Hook-site integrity: the kallsyms check must not hold the view. A RHEL 9
//! kernel's `/proc/kallsyms` is 12 MB and 279,000 lines, and the daemon
//! reads it at start, inside whatever memory limit its unit has.
//!
//! One test in a binary of its own: the counting allocator below is
//! process-wide, and a second test's allocations would be counted too.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::io::{BufReader, Read};
use std::sync::atomic::{AtomicUsize, Ordering};

use trueroot::integrity::kallsyms_listed;

/// Live heap bytes, and their highest value since the last reset.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to `System` unchanged; the counters are only
// bookkeeping on the side.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(p, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// A kallsyms view of `lines` kernel symbols, made as it is read so the
/// test holds none of it. Every 1000th line is one of `names` in turn.
struct View<'a> {
    lines: usize,
    next: usize,
    names: &'a [&'a str],
    pending: Vec<u8>,
    bytes: usize,
}

impl Read for View<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pending.is_empty() {
            if self.next == self.lines {
                return Ok(0);
            }
            let i = self.next;
            self.next += 1;
            let line = if i % 1000 == 0 {
                let name = self.names[(i / 1000) % self.names.len()];
                format!("ffffffff81{i:06x} T {name}\n")
            } else {
                format!("ffffffff81{i:06x} t some_kernel_function_{i}.cold\n")
            };
            self.pending = line.into_bytes();
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        self.bytes += n;
        Ok(n)
    }
}

/// 279,000 lines (the alma9 leg's count), over 12 MB: the check may hold
/// its line and its read buffer, not the view or a set of its names.
#[test]
fn kallsyms_check_does_not_hold_the_view() {
    let names = ["add_taint", "nf_hook_slow", "kallsyms_lookup_name"];
    let mut wanted: BTreeSet<String> = names.iter().map(|n| n.to_string()).collect();
    wanted.insert("security_add_hooks".to_string());
    let mut view = View {
        lines: 279_000,
        next: 0,
        names: &names,
        pending: Vec::new(),
        bytes: 0,
    };

    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let listed = kallsyms_listed(BufReader::new(&mut view), &wanted).unwrap();
    let held = PEAK.load(Ordering::Relaxed) - before;

    assert!(view.bytes > 12 << 20, "the view was {} bytes", view.bytes);
    let want: BTreeSet<String> = names.iter().map(|n| n.to_string()).collect();
    assert_eq!(listed, want);
    assert!(
        held < 64 << 10,
        "the check held {held} bytes of heap at its peak, over a {} byte view",
        view.bytes
    );
}
