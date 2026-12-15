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
