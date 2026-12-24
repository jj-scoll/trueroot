//! The rows of the pinned map `SELF_IDS`: the ids of the daemon's own maps,
//! programs and links, which the self-protection hooks refuse to a tagged
//! lineage.
//!
//! At a restart two sets of links exist. The rows of the last daemon are
//! still in the map, and the map has [`trueroot_common::SELF_IDS_ROWS`]
//! rows, fewer than two full sets need.

use std::io;

use trueroot_common::{SelfId, self_kind};

/// The map, as [`sync`] uses it (a set in tests).
pub(crate) trait Rows {
    fn keys(&self) -> Vec<SelfId>;
    fn insert(&mut self, id: SelfId) -> io::Result<()>;
    fn remove(&mut self, id: SelfId);
}

/// Inserts each of `ids`; the ones refused, with the error.
fn insert_all(rows: &mut impl Rows, ids: &[SelfId]) -> Vec<(SelfId, String)> {
    ids.iter()
        .filter_map(|id| Some((*id, rows.insert(*id).err()?.to_string())))
        .collect()
}

/// Removes the rows that are neither in `want` nor kept by `keep`; how many
/// `keep` kept.
fn drop_old(rows: &mut impl Rows, want: &[SelfId], keep: impl Fn(SelfId) -> bool) -> usize {
    let mut old = rows.keys();
    old.retain(|id| !want.contains(id));
    let (kept, gone): (Vec<_>, Vec<_>) = old.into_iter().partition(|id| keep(*id));
    for id in gone {
        rows.remove(id);
    }
    kept.len()
}

/// Makes `want` the rows of the map and returns those it could not write,
/// with the error. Call it when the new links are pinned and the old pins
/// are gone; the kernel frees the old objects a moment later.
///
/// The row of an old link stays until the link is gone (`alive`, asked
/// again after each `wait`): an fd of a link can detach it, or keep it
/// attached. The rows of old programs go first, to make room: an fd of a
/// program can do neither. When `wait` returns false there is no time left,
/// and the rows of old links go too: the next start, or an older version put
/// back, must find this daemon's rows and no others.
pub(crate) fn sync(
    rows: &mut impl Rows,
    want: &[SelfId],
    alive: impl Fn(SelfId) -> bool,
    mut wait: impl FnMut() -> bool,
) -> Vec<(SelfId, String)> {
    let old_link = |id: SelfId| id.kind == self_kind::LINK && alive(id);
    drop_old(rows, want, old_link);
    let missing = insert_all(rows, want);
    while drop_old(rows, want, old_link) > 0 {
        if !wait() {
            drop_old(rows, want, |_| false);
            break;
        }
    }
    // The old links made room since.
    let missing: Vec<SelfId> = missing.into_iter().map(|(id, _)| id).collect();
    insert_all(rows, &missing)
}

/// How the reason begins when `SELF_IDS` lacks some of the daemon's own
/// objects.
const SHORT_REASON: &str = "self-protection does not cover all of trueroot's own BPF objects";

/// What `loader::write_self_ids` came to.
#[derive(Debug, Default)]
pub struct SelfIds {
    /// Rows written.
    pub written: usize,
    /// The objects that have no row, each with the error.
    pub missing: Vec<String>,
}

impl SelfIds {
    /// The reason for `status.json` and coverage; none when no row is
    /// missing.
    pub fn reason(&self) -> Option<String> {
        const NAMED: usize = 5;
        let n = self.missing.len();
        let more = match n.saturating_sub(NAMED) {
            0 => String::new(),
            more => format!("; and {more} more (see the log)"),
        };
        let named = &self.missing[..n.min(NAMED)];
        (n > 0).then(|| format!("{SHORT_REASON}: {n} missing: {}{more}", named.join("; ")))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::rc::Rc;

    use trueroot_common::SELF_IDS_ROWS;

    use super::*;

    /// The programs and links of the last daemon that still exist, each
    /// with the number of waits until it is gone.
    type Old = Rc<RefCell<BTreeMap<SelfId, usize>>>;

    #[derive(Default)]
    struct Map {
        rows: BTreeSet<SelfId>,
        old: Old,
        /// Links whose row went while the link existed.
        exposed: usize,
    }

    impl Rows for Map {
        fn keys(&self) -> Vec<SelfId> {
            self.rows.iter().copied().collect()
        }

        fn insert(&mut self, id: SelfId) -> io::Result<()> {
            if self.rows.len() >= SELF_IDS_ROWS as usize && !self.rows.contains(&id) {
                return Err(io::Error::from_raw_os_error(libc::E2BIG));
            }
            self.rows.insert(id);
            Ok(())
        }

        fn remove(&mut self, id: SelfId) {
            let exists = self.old.borrow().contains_key(&id);
            self.exposed += usize::from(exists && id.kind == self_kind::LINK);
            self.rows.remove(&id);
        }
    }

    /// A host over several daemon starts.
    #[derive(Default)]
    pub(crate) struct Host {
        map: Map,
        starts: u32,
        /// The programs and links of the running daemon.
        own: Vec<SelfId>,
    }

    /// What one start came to.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct Started {
        /// Rows that could not be written.
        pub(crate) missing: usize,
        /// Old links that lost their row while they existed.
        pub(crate) exposed: usize,
        /// Rows in the map afterwards.
        pub(crate) rows: usize,
        /// Waits used.
        pub(crate) waits: usize,
    }

    impl Host {
        /// Starts a daemon with `maps` pinned maps and `hooks` hooks, each
        /// one program and one link. The programs and links of the one
        /// before exist through `linger` waits; `patience` are allowed.
        pub(crate) fn start(
            &mut self,
            maps: usize,
            hooks: usize,
            linger: usize,
            patience: usize,
        ) -> Started {
            self.starts += 1;
            let first = self.starts * 1000;
            let ids =
                |kind, first: u32, n: usize| (first..).take(n).map(move |id| SelfId { kind, id });
            let old: Old = Rc::default();
            if linger > 0 {
                let lives = self.own.drain(..).map(|id| (id, linger));
                old.borrow_mut().extend(lives);
            }
            self.map.old = old.clone();
            self.map.exposed = 0;
            self.own = ids(self_kind::LINK, first, hooks)
                .chain(ids(self_kind::PROG, first, hooks))
                .collect();
            let want: Vec<SelfId> = ids(self_kind::MAP, 1, maps)
                .chain(ids(self_kind::BPFFS, 7, 1))
                .chain(self.own.iter().copied())
                .collect();
            let mut waits = 0;
            let missing = sync(
                &mut self.map,
                &want,
                |id| old.borrow().contains_key(&id),
                || {
                    if waits == patience {
                        return false;
                    }
                    waits += 1;
                    old.borrow_mut().retain(|_, left| {
                        *left -= 1;
                        *left > 0
                    });
                    true
                },
            );
            let absent: Vec<SelfId> = want
                .iter()
                .filter(|id| !self.map.rows.contains(id))
                .copied()
                .collect();
            let reported: Vec<SelfId> = missing.iter().map(|(id, _)| *id).collect();
            assert_eq!(absent, reported, "every absent row is reported");
            Started {
                missing: missing.len(),
                exposed: self.map.exposed,
                rows: self.map.rows.len(),
                waits,
            }
        }
    }

    /// 69 maps and 48 hooks, the most a shipped profile attaches: two full
    /// sets need 262 rows.
    #[test]
    fn a_restart_writes_every_row_however_long_the_old_objects_exist() {
        for linger in [0, 1, 5, 50] {
            let mut host = Host::default();
            for run in 1..=5 {
                let s = host.start(69, 48, linger, 100);
                assert_eq!(
                    (s.missing, s.exposed, s.rows),
                    (0, 0, 69 + 1 + 2 * 48),
                    "start {run}, linger {linger}: {s:?}"
                );
            }
        }
    }

    /// Held by someone's fd: the start does not wait for ever, and the next
    /// one still finds only the rows of its predecessor.
    #[test]
    fn an_old_link_that_stays_costs_no_new_row() {
        let mut host = Host::default();
        for run in 1..=5 {
            let s = host.start(69, 48, usize::MAX, 10);
            let waits = if run == 1 { 0 } else { 10 };
            assert_eq!(
                (s.missing, s.rows, s.waits),
                (0, 69 + 1 + 2 * 48, waits),
                "start {run}: {s:?}"
            );
        }
    }

    /// Rows for which there is no room even without old ones are reported,
    /// each of them.
    #[test]
    fn a_set_that_does_not_fit_is_reported() {
        let mut host = Host::default();
        for run in 1..=3 {
            let s = host.start(69, 100, 1, 10);
            assert_eq!(
                (s.missing, s.rows),
                (69 + 1 + 200 - 256, 256),
                "start {run}"
            );
        }
    }

    #[test]
    fn the_reason_names_the_first_missing_objects() {
        let ids = |n: usize| SelfIds {
            written: 10,
            missing: (1..=n).map(|i| format!("link h{i}: full")).collect(),
        };
        assert_eq!(ids(0).reason(), None);
        assert_eq!(
            ids(1).reason().unwrap(),
            format!("{SHORT_REASON}: 1 missing: link h1: full")
        );
        let many = ids(7).reason().unwrap();
        assert!(many.contains("7 missing: link h1: full; "), "{many}");
        assert!(
            many.ends_with("link h5: full; and 2 more (see the log)"),
            "{many}"
        );
    }
}
