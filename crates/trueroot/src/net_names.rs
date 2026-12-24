//! W4: the names the kernel learned for each address, and the daemon's own
//! network counters.
//!
//! **Trust boundary.** A name comes out of a DNS reply: it is whatever the
//! resolver (or whoever answered in its place) sent. It is decoded with
//! every length checked, reduced to a fixed alphabet, and only ever written
//! into an event as a string.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicU64;

/// Names kept per address, most recent first.
pub const NAMES_PER_ADDR: usize = 4;

/// Address to names, bounded by a number of addresses.
#[derive(Debug)]
pub struct NameTable {
    cap: usize,
    names: HashMap<[u8; 16], Vec<String>>,
    /// First-learned order, for eviction.
    order: VecDeque<[u8; 16]>,
    evicted: u64,
}

impl NameTable {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            names: HashMap::new(),
            order: VecDeque::new(),
            evicted: 0,
        }
    }

    /// Records that `name` resolved to `addr`. A fifth name for one address
    /// drops its oldest; an address over the cap evicts the oldest address,
    /// which is counted.
    pub fn learn(&mut self, addr: [u8; 16], name: &str) {
        if let Some(v) = self.names.get_mut(&addr) {
            v.retain(|n| n != name);
            v.insert(0, name.to_owned());
            v.truncate(NAMES_PER_ADDR);
            return;
        }
        while self.names.len() >= self.cap {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if self.names.remove(&old).is_some() {
                self.evicted += 1;
            }
        }
        self.names.insert(addr, vec![name.to_owned()]);
        self.order.push_back(addr);
    }

    /// The names learned for `addr`, most recent first; at most
    /// [`NAMES_PER_ADDR`].
    pub fn names(&self, addr: &[u8; 16]) -> &[String] {
        self.names.get(addr).map_or(&[], Vec::as_slice)
    }

    /// Addresses evicted since the table was made.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }
}

/// The dotted, lower-case form of a DNS wire name (`\x03www\x07example`,
/// with or without the root byte).
/// `None` when a label runs past the buffer, is longer than 63 bytes, or
/// the name is empty. A byte outside `[a-z0-9_-]` becomes `?`, so the
/// result is printable whatever the packet held.
pub fn wire_to_dotted(wire: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut i = 0;
    // The kernel's record has no root byte: the name ends where the
    // buffer does. A root byte ends it too.
    while let Some(&len) = wire.get(i) {
        let len = usize::from(len);
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let label = wire.get(i + 1..i + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        for b in label {
            let c = b.to_ascii_lowercase();
            out.push(match c {
                b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => char::from(c),
                _ => '?',
            });
        }
        i += 1 + len;
    }
    (!out.is_empty()).then_some(out)
}

/// The daemon's own network counters; `status.json` `net.user` and the
/// inputs of `resolver_grade`.
#[derive(Debug, Default)]
pub struct NetUserStats {
    /// Net records whose process the entity cache did not know, and flow
    /// rows whose pid it could not give to one process.
    pub unattributed: AtomicU64,
    pub name_table_evicted: AtomicU64,
    pub flow_rows_emitted: AtomicU64,
    /// Wall time spent turning net records into events.
    pub net_decode_ns: AtomicU64,
    /// Allowed connects whose name was learned on the lineage's own socket.
    pub grade_own: AtomicU64,
    /// Allowed connects whose name was learned on another process's socket.
    pub grade_host: AtomicU64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(n: u8) -> [u8; 16] {
        trueroot_common::net::v4_mapped([10, 0, 0, n])
    }

    #[test]
    fn learn_then_lookup() {
        let mut t = NameTable::new(8);
        assert!(t.names(&a(1)).is_empty());
        t.learn(a(1), "one.example.test");
        t.learn(a(2), "two.example.test");
        assert_eq!(t.names(&a(1)), ["one.example.test"]);
        assert_eq!(t.names(&a(2)), ["two.example.test"]);
        // The same name again does not duplicate.
        t.learn(a(1), "one.example.test");
        assert_eq!(t.names(&a(1)), ["one.example.test"]);
        assert_eq!(t.evicted(), 0);
    }

    #[test]
    fn fifth_name_for_an_address_drops_the_oldest() {
        let mut t = NameTable::new(8);
        for n in ["a", "b", "c", "d", "e"] {
            t.learn(a(1), n);
        }
        assert_eq!(t.names(&a(1)), ["e", "d", "c", "b"]);
        // Re-learning moves a name to the front without dropping another.
        t.learn(a(1), "c");
        assert_eq!(t.names(&a(1)), ["c", "e", "d", "b"]);
        assert_eq!(t.evicted(), 0);
    }

    #[test]
    fn over_cap_evicts_and_counts() {
        let mut t = NameTable::new(2);
        t.learn(a(1), "one");
        t.learn(a(2), "two");
        t.learn(a(3), "three");
        assert!(t.names(&a(1)).is_empty(), "oldest address first");
        assert_eq!(t.names(&a(2)), ["two"]);
        assert_eq!(t.names(&a(3)), ["three"]);
        assert_eq!(t.evicted(), 1);
        // A name for a known address evicts nothing.
        t.learn(a(2), "deux");
        assert_eq!(t.evicted(), 1);
    }

    #[test]
    fn wire_names_are_bounds_checked_and_printable() {
        assert_eq!(
            wire_to_dotted(b"\x03WwW\x07example\x04test\x00").as_deref(),
            Some("www.example.test")
        );
        // Trailing bytes after the root label are ignored.
        assert_eq!(wire_to_dotted(b"\x01a\x00zz").as_deref(), Some("a"));
        assert_eq!(wire_to_dotted(b""), None);
        assert_eq!(wire_to_dotted(b"\x00"), None, "the root alone");
        assert_eq!(wire_to_dotted(b"\x05ab"), None, "label past the end");
        // The form `RawDnsLearn.name` has: no root byte.
        assert_eq!(wire_to_dotted(b"\x03abc\x02de").as_deref(), Some("abc.de"));
        assert_eq!(wire_to_dotted(&[0xc0, 0x0c]), None, "a pointer");
        assert_eq!(
            wire_to_dotted(b"\x06a/..\n;\x00").as_deref(),
            Some("a?????")
        );
    }
}
