//! `PinnedMarks`: the `RESP_SESSIONS` marks and their `RESP_ACTIVE[0]`
//! count, over the daemon's pins.

use std::io;

use aya::maps::{Array, HashMap as BpfHashMap, Map, MapData};
use trueroot_common::{SessionMark, SessionRef, maps};

use super::Marks;
use crate::loader::PinLayout;

/// The two maps behind [`MarksOver`], so tests can use a fake pair.
pub trait MarkMaps: Send {
    fn insert(&mut self, s: SessionRef, m: SessionMark) -> Result<(), String>;
    /// Ok(false): there was no row.
    fn delete(&mut self, s: SessionRef) -> Result<bool, String>;
    fn get(&self, s: SessionRef) -> Option<SessionMark>;
    fn rows(&self) -> Vec<(SessionRef, SessionMark)>;
    fn set_active(&mut self, n: u32) -> Result<(), String>;
}

/// [`Marks`] over a map pair. Every change sets `RESP_ACTIVE[0]` to the
/// number of rows after it, so the programs' fast path (`RESP_ACTIVE[0]
/// == 0`: nothing to look up) is never wrong for longer than one write.
pub struct MarksOver<M: MarkMaps> {
    maps: M,
}

impl<M: MarkMaps> MarksOver<M> {
    pub fn new(maps: M) -> Self {
        Self { maps }
    }

    /// The maps, for tests that play the kernel's part.
    #[cfg(test)]
    pub fn maps_mut(&mut self) -> &mut M {
        &mut self.maps
    }

    /// Sets `RESP_ACTIVE[0]` to the row count.
    pub fn recount(&mut self) -> Result<(), String> {
        let n = u32::try_from(self.maps.rows().len()).unwrap_or(u32::MAX);
        self.maps.set_active(n)
    }

    /// Removes every mark: the daemon's first step, before the program
    /// that reads them is attached. A mark in the maps then belonged to a
    /// daemon that is gone, and no action of this one renews or removes
    /// it. The count goes to 0 first, so the program stops looking rows up
    /// before the rows go. Returns how many rows there were.
    pub fn clear(&mut self) -> Result<usize, String> {
        self.maps.set_active(0)?;
        let rows = self.maps.rows();
        for (s, _) in &rows {
            self.maps.delete(*s)?;
        }
        Ok(rows.len())
    }
}

impl<M: MarkMaps> Marks for MarksOver<M> {
    /// Writes the row (a renewal keeps the row's counters), then the count.
    fn put(&mut self, s: SessionRef, mode: u32, until: u64) -> Result<(), String> {
        let mut m = self.maps.get(s).unwrap_or(SessionMark {
            mode,
            tag_filter: 0,
            until_boot_ns: until,
            denied_forks: 0,
            denied_execs: 0,
            self_kills: 0,
        });
        m.mode = mode;
        m.until_boot_ns = until;
        self.maps.insert(s, m)?;
        self.recount()
    }

    /// Deletes the row, then sets the count. The row as it was, if any.
    fn remove(&mut self, s: SessionRef) -> Option<SessionMark> {
        let old = self.maps.get(s);
        match self.maps.delete(s) {
            Ok(_) => {}
            Err(e) => log::warn!("response: removing the mark of {}: {e}", s.root_tgid),
        }
        if let Err(e) = self.recount() {
            log::warn!("response: setting {}: {e}", maps::RESP_ACTIVE);
        }
        old
    }

    fn get(&self, s: SessionRef) -> Option<SessionMark> {
        self.maps.get(s)
    }

    fn all(&self) -> Vec<(SessionRef, SessionMark)> {
        self.maps.rows()
    }
}

/// The daemon's `RESP_SESSIONS` and `RESP_ACTIVE` pins.
pub struct PinnedMaps {
    sessions: BpfHashMap<MapData, SessionRef, SessionMark>,
    active: Array<MapData, u32>,
}

/// [`Marks`] over the pins.
pub type PinnedMarks = MarksOver<PinnedMaps>;

impl PinnedMarks {
    pub fn open(pins: &PinLayout) -> io::Result<Self> {
        let open = |name: &str| {
            MapData::from_pin(pins.maps().join(name))
                .map_err(|e| io::Error::other(format!("opening {name}: {e}")))
        };
        let sessions = BpfHashMap::try_from(Map::HashMap(open(maps::RESP_SESSIONS)?))
            .map_err(io::Error::other)?;
        let active =
            Array::try_from(Map::Array(open(maps::RESP_ACTIVE)?)).map_err(io::Error::other)?;
        Ok(Self::new(PinnedMaps { sessions, active }))
    }
}

/// [`MarksOver::clear`] on the pins, logged. Called by the loader once the
/// maps exist and before it attaches the response programs, whatever
/// `response_enabled` says.
pub fn clear_stale(pins: &PinLayout) {
    match PinnedMarks::open(pins)
        .map_err(|e| e.to_string())
        .and_then(|mut m| m.clear())
    {
        Ok(0) => {}
        Ok(n) => log::warn!("response: removed {n} mark(s) a previous daemon left behind"),
        Err(e) => log::error!("response: clearing the marks of a previous daemon: {e}"),
    }
}

impl MarkMaps for PinnedMaps {
    fn insert(&mut self, s: SessionRef, m: SessionMark) -> Result<(), String> {
        self.sessions
            .insert(&s, &m, 0)
            .map_err(|e| format!("writing {}: {e}", maps::RESP_SESSIONS))
    }

    fn delete(&mut self, s: SessionRef) -> Result<bool, String> {
        match self.sessions.remove(&s) {
            Ok(()) => Ok(true),
            Err(aya::maps::MapError::KeyNotFound) => Ok(false),
            Err(e) => Err(format!("deleting from {}: {e}", maps::RESP_SESSIONS)),
        }
    }

    fn get(&self, s: SessionRef) -> Option<SessionMark> {
        self.sessions.get(&s, 0).ok()
    }

    fn rows(&self) -> Vec<(SessionRef, SessionMark)> {
        self.sessions.iter().filter_map(Result::ok).collect()
    }

    fn set_active(&mut self, n: u32) -> Result<(), String> {
        self.active
            .set(0, &n, 0)
            .map_err(|e| format!("writing {}: {e}", maps::RESP_ACTIVE))
    }
}

/// An in-memory pair, for tests here and in the executor.
#[derive(Default)]
pub struct MemMaps {
    pub rows: Vec<(SessionRef, SessionMark)>,
    pub active: u32,
}

impl MarkMaps for MemMaps {
    fn insert(&mut self, s: SessionRef, m: SessionMark) -> Result<(), String> {
        if let Some(row) = self.rows.iter_mut().find(|(k, _)| *k == s) {
            row.1 = m;
        } else if self.rows.len() >= 64 {
            return Err("RESP_SESSIONS is full".into());
        } else {
            self.rows.push((s, m));
        }
        Ok(())
    }

    fn delete(&mut self, s: SessionRef) -> Result<bool, String> {
        let n = self.rows.len();
        self.rows.retain(|(k, _)| *k != s);
        Ok(self.rows.len() != n)
    }

    fn get(&self, s: SessionRef) -> Option<SessionMark> {
        self.rows.iter().find(|(k, _)| *k == s).map(|(_, v)| *v)
    }

    fn rows(&self) -> Vec<(SessionRef, SessionMark)> {
        self.rows.clone()
    }

    fn set_active(&mut self, n: u32) -> Result<(), String> {
        self.active = n;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use trueroot_common::RESP_MODE_DOOM;

    use super::*;

    fn s(n: u32) -> SessionRef {
        SessionRef {
            root_tgid: n,
            _pad: 0,
            root_start_ns: u64::from(n) * 10,
        }
    }

    #[test]
    fn resp_active_equals_row_count_after_put_and_remove() {
        let mut m = MarksOver::new(MemMaps::default());
        m.put(s(1), RESP_MODE_DOOM, 100).unwrap();
        assert_eq!(m.maps.active, 1);
        m.put(s(2), RESP_MODE_DOOM, 100).unwrap();
        assert_eq!(m.maps.active, 2);
        // A renewal is not a new row.
        m.put(s(1), RESP_MODE_DOOM, 200).unwrap();
        assert_eq!(m.maps.active, 2);
        assert_eq!(m.get(s(1)).unwrap().until_boot_ns, 200);
        assert!(m.remove(s(1)).is_some());
        assert_eq!(m.maps.active, 1);
        assert!(m.remove(s(2)).is_some());
        assert_eq!(m.maps.active, 0);
    }

    #[test]
    fn a_mark_present_at_start_is_cleared() {
        let mut m = MarksOver::new(MemMaps::default());
        m.put(s(1), RESP_MODE_DOOM, u64::MAX).unwrap();
        m.put(s(2), RESP_MODE_DOOM, 100).unwrap();
        assert_eq!(m.clear(), Ok(2));
        assert!(m.all().is_empty());
        assert_eq!(m.maps.active, 0);
        assert_eq!(m.clear(), Ok(0));
    }

    /// A row that cannot be deleted is reported, and the count is still 0:
    /// the program does not look the row up.
    #[test]
    fn clear_zeroes_the_count_even_when_a_delete_fails() {
        struct Stuck(MemMaps);
        impl MarkMaps for Stuck {
            fn insert(&mut self, s: SessionRef, m: SessionMark) -> Result<(), String> {
                self.0.insert(s, m)
            }
            fn delete(&mut self, _: SessionRef) -> Result<bool, String> {
                Err("stuck".into())
            }
            fn get(&self, s: SessionRef) -> Option<SessionMark> {
                self.0.get(s)
            }
            fn rows(&self) -> Vec<(SessionRef, SessionMark)> {
                self.0.rows()
            }
            fn set_active(&mut self, n: u32) -> Result<(), String> {
                self.0.set_active(n)
            }
        }
        let mut m = MarksOver::new(Stuck(MemMaps::default()));
        m.put(s(1), RESP_MODE_DOOM, u64::MAX).unwrap();
        assert!(m.clear().is_err());
        assert_eq!(m.maps.0.active, 0);
    }

    #[test]
    fn remove_of_a_missing_row_keeps_the_count() {
        let mut m = MarksOver::new(MemMaps::default());
        m.put(s(1), RESP_MODE_DOOM, 100).unwrap();
        assert_eq!(m.remove(s(9)), None);
        assert_eq!(m.maps.active, 1);
    }

    #[test]
    fn renewal_keeps_the_counters() {
        let mut m = MarksOver::new(MemMaps::default());
        m.put(s(1), RESP_MODE_DOOM, 100).unwrap();
        m.maps.rows[0].1.denied_forks = 7;
        m.put(s(1), RESP_MODE_DOOM, 300).unwrap();
        assert_eq!(m.get(s(1)).unwrap().denied_forks, 7);
    }

    #[test]
    fn a_full_map_is_an_error_and_the_count_is_unchanged() {
        let mut m = MarksOver::new(MemMaps::default());
        for n in 1..=64 {
            m.put(s(n), RESP_MODE_DOOM, 100).unwrap();
        }
        assert!(m.put(s(65), RESP_MODE_DOOM, 100).is_err());
        assert_eq!(m.maps.active, 64);
    }
}
