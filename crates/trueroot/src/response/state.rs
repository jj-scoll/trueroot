//! `state_dir/response/actions.json`: what a live action needs that the
//! pinned maps cannot hold (W5 plan Decision 11). Marks and leases stay
//! in the maps; this file is never the source of a lease.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use trueroot_common::SessionRef;

use super::{Marks, MemberRec};
use crate::secure::write_atomic;

/// One live action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub id: String,
    /// `kill_lineage`, `freeze_lineage`, ...
    pub action: String,
    #[serde(with = "session_serde")]
    pub session: Option<SessionRef>,
    /// `(pid, uid)` of the requester.
    pub requester: (u32, u32),
    pub started_boot_ns: u64,
    /// Freeze cgroups the action created.
    #[serde(default)]
    pub cgroups: Vec<PathBuf>,
    #[serde(default)]
    pub members: Vec<MemberRec>,
}

/// The file's records.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actions {
    pub records: Vec<ActionRecord>,
}

impl Actions {
    /// The records of `path` (none when it does not exist), less the stale
    /// ones: a record whose session has no mark and none of whose cgroups
    /// exists was left by a boot that is over.
    pub fn load(path: &Path, marks: &dyn Marks) -> io::Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let mut a: Self = serde_json::from_str(&text).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        })?;
        a.records.retain(|r| {
            let marked = r.session.is_some_and(|s| marks.get(s).is_some());
            marked || r.cgroups.iter().any(|c| c.exists())
        });
        Ok(a)
    }

    /// Writes the records to `path` atomically, creating its directory
    /// (mode 0700) if needed.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        write_atomic(path, &json)
    }

    /// Adds `r`, or replaces the record with its id.
    pub fn upsert(&mut self, r: ActionRecord) {
        match self.records.iter_mut().find(|x| x.id == r.id) {
            Some(x) => *x = r,
            None => self.records.push(r),
        }
    }

    /// Drops the record `id`; true when there was one.
    pub fn remove(&mut self, id: &str) -> bool {
        let n = self.records.len();
        self.records.retain(|r| r.id != id);
        self.records.len() != n
    }
}

/// `SessionRef` as `[root_tgid, root_start_ns]` (the shared contract type
/// has no serde).
mod session_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use trueroot_common::SessionRef;

    pub fn serialize<S: Serializer>(s: &Option<SessionRef>, ser: S) -> Result<S::Ok, S::Error> {
        s.map(|s| (s.root_tgid, s.root_start_ns)).serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SessionRef>, D::Error> {
        Ok(
            Option::<(u32, u64)>::deserialize(d)?.map(|(root_tgid, root_start_ns)| SessionRef {
                root_tgid,
                _pad: 0,
                root_start_ns,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use trueroot_common::RESP_MODE_DOOM;

    use super::*;
    use crate::response::marks::{MarksOver, MemMaps};

    fn s(n: u32) -> SessionRef {
        SessionRef {
            root_tgid: n,
            _pad: 0,
            root_start_ns: u64::from(n) * 10,
        }
    }

    fn rec(id: &str, session: Option<SessionRef>, cgroups: Vec<PathBuf>) -> ActionRecord {
        ActionRecord {
            id: id.into(),
            action: "kill_lineage".into(),
            session,
            requester: (42, 0),
            started_boot_ns: 1_000,
            cgroups,
            members: vec![MemberRec {
                tgid: 7,
                start_ns: 70,
                threads: 2,
            }],
        }
    }

    #[test]
    fn actions_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("response").join("actions.json");
        let mut marks = MarksOver::new(MemMaps::default());
        marks.put(s(1), RESP_MODE_DOOM, 100).unwrap();
        let mut a = Actions::default();
        a.upsert(rec("a1", Some(s(1)), vec![]));
        a.save(&path).unwrap();
        assert_eq!(Actions::load(&path, &marks).unwrap(), a);
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        // No temp file is left beside it.
        let names: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["actions.json"]);
    }

    #[test]
    fn record_without_mark_or_cgroup_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("actions.json");
        let cg = dir.path().join("trueroot-frz-x");
        fs::create_dir(&cg).unwrap();
        let mut marks = MarksOver::new(MemMaps::default());
        marks.put(s(1), RESP_MODE_DOOM, 100).unwrap();
        let mut a = Actions::default();
        a.upsert(rec("marked", Some(s(1)), vec![]));
        a.upsert(rec("cgroup", Some(s(2)), vec![cg]));
        a.upsert(rec("stale", Some(s(3)), vec![dir.path().join("gone")]));
        a.upsert(rec("nothing", None, vec![]));
        a.save(&path).unwrap();
        let ids: Vec<_> = Actions::load(&path, &marks)
            .unwrap()
            .records
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(ids, ["marked", "cgroup"]);
    }

    #[test]
    fn missing_file_is_no_records_and_garbage_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let marks = MarksOver::new(MemMaps::default());
        let path = dir.path().join("actions.json");
        assert_eq!(Actions::load(&path, &marks).unwrap(), Actions::default());
        fs::write(&path, "{not json").unwrap();
        assert_eq!(
            Actions::load(&path, &marks).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn upsert_replaces_and_remove_drops() {
        let mut a = Actions::default();
        a.upsert(rec("a1", Some(s(1)), vec![]));
        let mut r = rec("a1", Some(s(1)), vec![]);
        r.started_boot_ns = 5;
        a.upsert(r);
        assert_eq!(a.records.len(), 1);
        assert_eq!(a.records[0].started_boot_ns, 5);
        assert!(a.remove("a1"));
        assert!(!a.remove("a1"));
    }
}
