//! The rows of the pinned map `SELF_IDS`: the ids of the daemon's own maps,
//! programs and links, which the self-protection hooks refuse to a tagged
//! lineage.
//!
//! At a restart two sets of links exist. The rows of the last daemon are
//! still in the map, and the map has [`trueroot_common::SELF_IDS_ROWS`]
//! rows, fewer than two full sets need.
//!
//! The programs of the last daemon refuse by this map until the new ones are
//! attached, which takes seconds. So the new objects get their rows as they
//! are made ([`begin`], [`add`]), and [`sync`] settles the map at the end.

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

/// The rows [`add`] keeps to while it can: the maps, the bpffs and two sets of
/// links of the shipped profile with the most hooks (71 + 1 + 2 * 50), which
/// are never given up. A start that also replaced maps ends above it, by a row
/// for each: the old map is there until the last daemon's programs are gone.
///
/// The version this one can go back to, 0.1.0-rc.4, keeps to 166 of them
/// and deletes before it inserts, so it finds room whatever is left here.
/// 0.1.0-rc.3 inserted first, and does not always find it.
pub(crate) const ROWS_WHILE_LOADING: usize = 172;

/// Before a daemon attaches anything: drops the rows of objects that are
/// gone, which a daemon that died while it loaded leaves, and [`add`]s its
/// `maps`. Returns what [`add`] does.
pub(crate) fn begin(
    rows: &mut impl Rows,
    maps: &[SelfId],
    exists: impl Fn(SelfId) -> bool,
) -> Vec<(SelfId, String)> {
    drop_old(rows, maps, exists);
    add(rows, maps, &[])
}

/// Adds rows for objects just made, while the last daemon's are in use, and
/// returns the ones refused, with the error. With [`ROWS_WHILE_LOADING`] rows
/// there, a new one takes the place of a program's: an fd of a program
/// neither detaches it nor keeps it attached. Every link keeps its row, and a
/// new one gets one with no program's left too, up to the size of the map.
/// The last daemon's programs go first, those it loaded first last. Then this
/// one's go: `own` has them, the one to keep longest first
/// (`loader::own_programs`).
pub(crate) fn add(rows: &mut impl Rows, ids: &[SelfId], own: &[u32]) -> Vec<(SelfId, String)> {
    let mut have = rows.keys();
    let mut refused = Vec::new();
    for &id in ids {
        if have.contains(&id) {
            continue;
        }
        if have.len() >= ROWS_WHILE_LOADING {
            let progs = have.iter().filter(|o| o.kind == self_kind::PROG);
            let keep = |o: &SelfId| own.iter().position(|id| *id == o.id);
            if let Some(prog) = progs.max_by_key(|o| (keep(o).unwrap_or(own.len()), o.id)) {
                let prog = *prog;
                rows.remove(prog);
                have.retain(|o| *o != prog);
            }
        }
        match rows.insert(id) {
            Ok(()) => have.push(id),
            Err(e) => refused.push((id, e.to_string())),
        }
    }
    refused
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
        /// The ids of the pinned maps.
        maps: Vec<u32>,
        /// How many of them each of the next daemons makes anew, as it does
        /// with those that another version defined differently.
        pub(crate) replace: usize,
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
        /// Most rows in the map before the new links replaced the old.
        pub(crate) loading: usize,
        /// Maps, links and programs attached before seeding that had no row
        /// once they were made.
        pub(crate) open: usize,
        /// Core programs of the last daemon that had none during seeding.
        pub(crate) old_core: usize,
        /// Core programs that have a row when every hook is attached.
        pub(crate) core_at_end: usize,
    }

    /// Hooks of the core group: attached before seeding, the programs get
    /// their rows with the links.
    const CORE: usize = 4;
    /// The hook that marks foreign code comes before them. Its program gets a
    /// row like theirs, and gives it up before they do.
    const MARKS: usize = 1;

    impl Host {
        /// A daemon until all its hooks are attached: the rows it wants, and
        /// what it came to so far. All of the one before it exists.
        fn load(&mut self, maps: usize, hooks: usize) -> (Vec<SelfId>, Started) {
            self.starts += 1;
            let first = self.starts * 1000;
            let ids =
                |kind, first: u32, n: usize| (first..).take(n).map(move |id| SelfId { kind, id });
            let old: Old = Rc::default();
            old.borrow_mut()
                .extend(self.own.iter().map(|id| (*id, usize::MAX)));
            self.map.old = old.clone();
            self.map.exposed = 0;
            // A version that has fewer maps lists only its own.
            self.maps.truncate(maps);
            let mut new_map = first..;
            for id in self.maps.iter_mut().take(self.replace) {
                *id = new_map.next().unwrap();
            }
            self.maps.extend(new_map.take(maps - self.maps.len()));
            let map = |id: &u32| SelfId {
                kind: self_kind::MAP,
                id: *id,
            };
            let fixed: Vec<SelfId> = (self.maps.iter().map(map))
                .chain(ids(self_kind::BPFFS, 7, 1))
                .collect();
            let exists = |id: SelfId| id.kind == self_kind::MAP || old.borrow().contains_key(&id);
            begin(&mut self.map, &fixed, exists);
            let (mut most, mut open, mut old_core, mut new_early) = (0, 0, 0, 0);
            // As `loader::own_programs` has them: the core programs first.
            let mut own: Vec<u32> = (first..).take(hooks).collect();
            own[..MARKS + CORE].rotate_left(MARKS);
            let mut made = |map: &mut Map, new: &[SelfId]| {
                add(map, new, &own);
                most = most.max(map.rows.len());
                open += new.iter().filter(|id| !map.rows.contains(id)).count();
            };
            made(&mut self.map, &fixed);
            let links: Vec<SelfId> = ids(self_kind::LINK, first, hooks).collect();
            let progs: Vec<SelfId> = ids(self_kind::PROG, first, hooks).collect();
            for (n, (link, prog)) in links.iter().zip(&progs).enumerate() {
                made(&mut self.map, &[*link]);
                let early = MARKS + CORE;
                if n < early {
                    made(&mut self.map, &[*prog]);
                }
                if n + 1 == early {
                    // Seeding, which can take longest.
                    let absent = |id: &&SelfId| !self.map.rows.contains(id);
                    new_early = progs[..early].iter().filter(absent).count();
                    let old = self.own.iter().filter(|id| id.kind == self_kind::PROG);
                    old_core = old
                        .skip(MARKS)
                        .take(CORE)
                        .filter(|id| !self.map.rows.contains(id))
                        .count();
                }
            }
            let absent = |id: &&SelfId| !self.map.rows.contains(id);
            open += new_early;
            open += links.iter().filter(absent).count();
            let core = &progs[MARKS..MARKS + CORE];
            let loaded = Started {
                missing: 0,
                exposed: self.map.exposed,
                rows: self.map.rows.len(),
                waits: 0,
                loading: most,
                open,
                old_core,
                core_at_end: CORE - core.iter().filter(absent).count(),
            };
            (
                fixed.into_iter().chain(links).chain(progs).collect(),
                loaded,
            )
        }

        /// A daemon that dies once all its hooks are attached, before their
        /// links are pinned: they go with it. The rows it leaves.
        fn die_loading(&mut self, maps: usize, hooks: usize) -> Started {
            self.load(maps, hooks).1
        }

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
            let (want, loaded) = self.load(maps, hooks);
            let old: Old = Rc::default();
            if linger > 0 {
                let lives = self.own.drain(..).map(|id| (id, linger));
                old.borrow_mut().extend(lives);
            }
            self.map.old = old.clone();
            self.own = want[maps + 1..].to_vec();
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
                ..loaded
            }
        }
    }

    /// 71 maps and 50 hooks, the most a shipped profile attaches: two full
    /// sets need 272 rows.
    #[test]
    fn a_restart_writes_every_row_however_long_the_old_objects_exist() {
        for linger in [0, 1, 5, 50] {
            let mut host = Host::default();
            for run in 1..=5 {
                let s = host.start(71, 50, linger, 100);
                assert_eq!(
                    (s.missing, s.exposed, s.rows),
                    (0, 0, 71 + 1 + 2 * 50),
                    "start {run}, linger {linger}: {s:?}"
                );
            }
        }
    }

    /// A new object has its row as soon as it is made, also over a version
    /// with fewer maps and hooks, whose rows are here first.
    #[test]
    fn new_objects_have_rows_while_the_daemon_loads() {
        let mut host = Host::default();
        host.start(68, 45, 1, 100);
        for run in 1..=4 {
            let s = host.start(71, 50, 1, 100);
            assert_eq!((s.open, s.old_core), (0, 0), "start {run}: {s:?}");
            assert_eq!((s.exposed, s.missing), (0, 0), "start {run}: {s:?}");
            assert!(s.loading <= ROWS_WHILE_LOADING, "start {run}: {s:?}");
        }
    }

    /// The links need their rows more than the programs do. While there is
    /// room for programs, the last to lose theirs are the core ones: the
    /// marking program costs them none.
    #[test]
    fn the_core_programs_are_the_last_to_lose_their_rows() {
        for hooks in 41..=50 {
            let mut host = Host::default();
            host.start(71, hooks, 1, 100);
            let s = host.start(71, hooks, 1, 100);
            let room = ROWS_WHILE_LOADING - (71 + 1 + 2 * hooks);
            assert_eq!(s.core_at_end, room.min(CORE), "{hooks} hooks: {s:?}");
        }
    }

    /// Daemons that die while they load, one after the other, do not fill the
    /// map, and the next one has all its rows.
    #[test]
    fn daemons_that_die_while_they_load_leave_room() {
        let mut host = Host::default();
        host.start(71, 50, 1, 100);
        for run in 1..=5 {
            let s = host.die_loading(71, 50);
            assert_eq!((s.open, s.exposed), (0, 0), "start {run}: {s:?}");
            assert_eq!(s.rows, ROWS_WHILE_LOADING, "start {run}");
        }
        let s = host.start(71, 50, 1, 100);
        assert_eq!((s.open, s.exposed, s.missing), (0, 0, 0), "{s:?}");
    }

    /// The same where each of them also replaced a map or two, as when this
    /// version and 0.1.0-rc.4 take turns: then those of the daemon that ran, of
    /// the one that died and of the next one have rows at once. 0.1.0-rc.4 has
    /// the same [`begin`], [`add`] and [`sync`], so this is a rollback to it too.
    #[test]
    fn a_daemon_that_dies_while_it_replaces_maps_leaves_room() {
        for hooks in 41..=50 {
            for replace in [1, 2] {
                let mut host = Host::default();
                host.start(71, hooks, 1, 100);
                host.replace = replace;
                for run in 1..=3 {
                    let died = host.die_loading(71, hooks);
                    let s = host.start(71, hooks, 1, 100);
                    let at = format!("{hooks} hooks, {replace} replaced, start {run}");
                    for s in [&died, &s] {
                        assert_eq!((s.open, s.exposed, s.missing), (0, 0, 0), "{at}: {s:?}");
                        assert!(s.loading <= ROWS_WHILE_LOADING + 2 * replace, "{at}: {s:?}");
                    }
                    assert_eq!(s.rows, 71 + 1 + 2 * hooks, "{at}: {s:?}");
                }
            }
        }
    }

    /// Held by someone's fd: the start does not wait for ever, and the next
    /// one still finds only the rows of its predecessor.
    #[test]
    fn an_old_link_that_stays_costs_no_new_row() {
        let mut host = Host::default();
        for run in 1..=5 {
            let s = host.start(71, 50, usize::MAX, 10);
            let waits = if run == 1 { 0 } else { 10 };
            assert_eq!(
                (s.missing, s.rows, s.waits),
                (0, 71 + 1 + 2 * 50, waits),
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
            let s = host.start(71, 100, 1, 10);
            assert_eq!(
                (s.missing, s.rows),
                (71 + 1 + 200 - 256, 256),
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
