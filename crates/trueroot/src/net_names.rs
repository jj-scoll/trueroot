//! W4: the names the kernel learned for each address, and the daemon's own
//! network counters.
//!
//! **Trust boundary.** A name comes out of a DNS reply: it is whatever the
//! resolver (or whoever answered in its place) sent. It is decoded with
//! every length checked, reduced to a fixed alphabet, and only ever written
//! into an event as a string.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::AtomicU64;

/// Names kept per address for each network namespace, most recent first.
pub const NAMES_PER_ADDR: usize = 4;

/// Names kept per address for all namespaces but the host's together. A big
/// host runs some hundred containers, and they ask the same service.
const OTHERS_PER_ADDR: usize = 256;

#[derive(Debug)]
struct Learned {
    name: String,
    /// The [`netns_id`](trueroot_common::net::netns_id) of the socket that
    /// asked. Whoever owns a namespace may have written the answers in it: the
    /// events of the others do not carry the name, but for flow rows, which do
    /// not say where they are from.
    netns: u16,
}

/// Whose names a lookup is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// A call from this network namespace: what was learned there, then what
    /// the host learned, as the kernel judges it. 0 is the host's.
    Netns(u16),
    /// Not known from which: every name, the host's first.
    Any,
}

impl View {
    fn sees(self, netns: u16) -> bool {
        netns == 0 || self == Self::Any || self == Self::Netns(netns)
    }
}

/// Addresses learned before the daemon started, and in which namespaces.
pub type Inherited = HashMap<[u8; 16], HashSet<u16>>;

/// Address to names, at most `cap` addresses and [`NAMES_PER_ADDR`] times as
/// many names.
#[derive(Debug)]
struct Names {
    cap: usize,
    names: HashMap<[u8; 16], Vec<Learned>>,
    /// First-learned order, for eviction.
    order: VecDeque<[u8; 16]>,
    /// Names in `names`.
    held: usize,
    evicted: u64,
}

impl Names {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            names: HashMap::new(),
            order: VecDeque::new(),
            held: 0,
            evicted: 0,
        }
    }

    fn learn(&mut self, addr: [u8; 16], name: &str, netns: u16) {
        let v = self.names.entry(addr).or_insert_with(|| {
            self.order.push_back(addr);
            Vec::new()
        });
        self.held -= v.len();
        v.retain(|n| n.name != name || n.netns != netns);
        v.insert(
            0,
            Learned {
                name: name.to_owned(),
                netns,
            },
        );
        let mut own = 0;
        v.retain(|n| {
            own += usize::from(n.netns == netns);
            n.netns != netns || own <= NAMES_PER_ADDR
        });
        v.truncate(OTHERS_PER_ADDR);
        self.held += v.len();
        while self.order.len() > 1
            && (self.order.len() > self.cap || self.held > self.cap * NAMES_PER_ADDR)
        {
            let old = self.order.pop_front();
            if let Some(v) = old.and_then(|a| self.names.remove(&a)) {
                self.held -= v.len();
                self.evicted += 1;
            }
        }
    }

    fn at(&self, addr: &[u8; 16]) -> impl Iterator<Item = &Learned> {
        self.names.get(addr).into_iter().flatten()
    }
}

/// The names learned for each address. Those of the host have a room of their
/// own: whoever controls another namespace can have any number learned.
#[derive(Debug)]
pub struct NameTable {
    host: Names,
    others: Names,
    /// Addresses the kernel's map held at the start, from the daemon before:
    /// learned for a name, but the map has only the name's hash. With each,
    /// the `netns` it was learned in.
    inherited: Inherited,
}

impl NameTable {
    pub fn new(cap: usize) -> Self {
        Self::inheriting(cap, Inherited::new())
    }

    /// A table that knows `inherited` were learned, and not for which names.
    pub fn inheriting(cap: usize, inherited: Inherited) -> Self {
        Self {
            inherited,
            host: Names::new(cap),
            others: Names::new(cap),
        }
    }

    /// Records that `name` resolved to `addr`. A namespace's fifth name for one
    /// address drops its oldest; an address over the cap evicts the oldest
    /// address, which is counted.
    pub fn learn(&mut self, addr: [u8; 16], name: &str, netns: u16) {
        let table = if netns == 0 {
            &mut self.host
        } else {
            &mut self.others
        };
        table.learn(addr, name, netns);
    }

    /// The names learned for `addr` that `view` sees, most recent first, but a
    /// namespace's own before the host's, and those before all others.
    pub fn names(&self, addr: &[u8; 16], view: View) -> Vec<&str> {
        let host = self.host.at(addr);
        let others = self.others.at(addr).filter(|n| view.sees(n.netns));
        let seen: Vec<_> = match view {
            View::Netns(_) => others.chain(host).collect(),
            View::Any => host.chain(others).collect(),
        };
        seen.into_iter().map(|n| n.name.as_str()).collect()
    }

    /// Whether `addr` was learned for a name that `view` sees, one the table
    /// knows or not. "No" is certain only while nothing was
    /// [evicted](Self::evicted).
    pub fn named(&self, addr: &[u8; 16], view: View) -> bool {
        !self.names(addr, view).is_empty()
            || self
                .inherited
                .get(addr)
                .is_some_and(|all| all.iter().any(|n| view.sees(*n)))
    }

    /// Addresses evicted since the table was made.
    pub fn evicted(&self) -> u64 {
        self.host.evicted + self.others.evicted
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

    const HOST: View = View::Netns(0);

    fn a(n: u8) -> [u8; 16] {
        trueroot_common::net::v4_mapped([10, 0, 0, n])
    }

    #[test]
    fn learn_then_lookup() {
        let mut t = NameTable::new(8);
        assert!(t.names(&a(1), HOST).is_empty());
        t.learn(a(1), "one.example.test", 0);
        t.learn(a(2), "two.example.test", 0);
        assert_eq!(t.names(&a(1), HOST), ["one.example.test"]);
        assert_eq!(t.names(&a(2), HOST), ["two.example.test"]);
        // The same name again does not duplicate.
        t.learn(a(1), "one.example.test", 0);
        assert_eq!(t.names(&a(1), HOST), ["one.example.test"]);
        assert_eq!(t.evicted(), 0);
    }

    #[test]
    fn fifth_name_for_an_address_drops_the_oldest() {
        let mut t = NameTable::new(8);
        for n in ["a", "b", "c", "d", "e"] {
            t.learn(a(1), n, 0);
        }
        assert_eq!(t.names(&a(1), HOST), ["e", "d", "c", "b"]);
        // Re-learning moves a name to the front without dropping another.
        t.learn(a(1), "c", 0);
        assert_eq!(t.names(&a(1), HOST), ["c", "e", "d", "b"]);
        assert_eq!(t.evicted(), 0);
    }

    #[test]
    fn over_cap_evicts_and_counts() {
        let mut t = NameTable::new(2);
        t.learn(a(1), "one", 0);
        t.learn(a(2), "two", 0);
        t.learn(a(3), "three", 0);
        assert!(t.names(&a(1), HOST).is_empty(), "oldest address first");
        assert_eq!(t.names(&a(2), HOST), ["two"]);
        assert_eq!(t.names(&a(3), HOST), ["three"]);
        assert_eq!(t.evicted(), 1);
        // A name for a known address evicts nothing.
        t.learn(a(2), "deux", 0);
        assert_eq!(t.evicted(), 1);
    }

    /// A name from another network namespace is no name to the host, and takes
    /// no host name's place.
    #[test]
    fn names_of_other_namespaces_stay_there() {
        let mut t = NameTable::new(8);
        t.learn(a(1), "host", 0);
        for n in ["a", "b", "c", "d", "host"] {
            t.learn(a(1), n, 7);
        }
        assert_eq!(t.names(&a(1), HOST), ["host"]);
        let own_first = ["host", "d", "c", "b", "host"];
        assert_eq!(t.names(&a(1), View::Netns(7)), own_first);
        let host_first = ["host", "host", "d", "c", "b"];
        assert_eq!(t.names(&a(1), View::Any), host_first);
        assert_eq!(t.names(&a(1), View::Netns(8)), ["host"]);
        // Its own first, as the kernel judges.
        t.learn(a(1), "late", 0);
        assert_eq!(t.names(&a(1), View::Netns(7))[4..], ["late", "host"]);
        t.learn(a(2), "a", 7);
        assert!(!t.named(&a(2), HOST) && t.named(&a(2), View::Any));
        let t = NameTable::inheriting(8, [(a(3), [7].into()), (a(4), [0].into())].into());
        assert!(!t.named(&a(3), HOST) && t.named(&a(3), View::Any));
        assert!(t.named(&a(4), HOST) && t.named(&a(4), View::Any));
    }

    /// Containers that ask one service for its address, as many as a big host
    /// has. Each keeps its name, whatever one of them has learned there.
    #[test]
    fn a_namespace_takes_no_name_from_another() {
        let mut t = NameTable::new(8);
        for netns in 1..=250 {
            t.learn(a(1), "api", netns);
        }
        for i in 0..100 {
            t.learn(a(1), &format!("n{i}"), 300);
        }
        for netns in 1..=250 {
            assert_eq!(t.names(&a(1), View::Netns(netns)), ["api"], "{netns}");
        }
        let own = ["n99", "n98", "n97", "n96"];
        assert_eq!(t.names(&a(1), View::Netns(300)), own);
        assert_eq!(t.evicted(), 0);
    }

    /// Nothing that other namespaces learn takes a name of the host's.
    #[test]
    fn other_namespaces_cannot_push_out_the_hosts_names() {
        let mut t = NameTable::new(8);
        t.learn(a(1), "host", 0);
        for netns in 1..2000 {
            t.learn(a(1), "one address", netns);
        }
        for i in 1..200 {
            t.learn(a(i), "many addresses", 7);
        }
        for i in 0..40 {
            t.learn(a(i), &format!("n{i}"), 8);
        }
        assert_eq!(t.names(&a(1), HOST), ["host"]);
        assert!(t.evicted() > 0, "counted");
    }

    /// However many namespaces there are, the table has a largest size.
    #[test]
    fn names_of_other_namespaces_have_a_bounded_room() {
        let held = |t: &NameTable| -> usize {
            let all = (0..200).map(|i| t.names(&a(i), View::Any).len());
            all.sum()
        };
        let mut t = NameTable::new(8);
        for netns in 1..2000 {
            t.learn(a(1), "one address", netns);
        }
        assert_eq!(held(&t), OTHERS_PER_ADDR);
        assert_eq!(t.names(&a(1), View::Netns(1999)), ["one address"]);
        let mut t = NameTable::new(8);
        for i in 0..8 {
            for netns in 1..=6 {
                t.learn(a(i), "eight addresses", netns);
            }
        }
        assert!(held(&t) <= 8 * NAMES_PER_ADDR, "{} names", held(&t));
        assert!(t.evicted() > 0, "counted");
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
