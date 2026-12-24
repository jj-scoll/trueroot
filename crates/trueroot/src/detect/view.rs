//! The field view a Sigma rule sees for one exec event, and the detection
//! thread's own parent table. Nothing here reads `/proc`.

use std::collections::{HashMap, VecDeque};

use serde_json::Value;
use trueroot_events::{EntityId, Event};

use super::engine::Lookup;
use crate::entity::KTHREADD_PID;

/// The Sigma fields the view answers. A rule reading any other field is
/// unsupported. `Tags` is trueroot's own: the exec's lineage tags by their
/// wire names (`WEB_SPAWN`), one value each.
pub const SUPPORTED: [&str; 6] = [
    "Image",
    "CommandLine",
    "ParentImage",
    "ParentCommandLine",
    "User",
    "Tags",
];

/// argv reaches userspace through a 512-byte kernel buffer
/// (`RawExec.args`); a command line this close to it may have been cut.
const MAYBE_TRUNCATED: usize = 511;

/// uid → user name, from the text of `/etc/passwd`.
#[derive(Debug, Default)]
pub struct Users {
    names: HashMap<String, String>,
}

impl Users {
    /// Lines that are not seven `:`-separated fields with a non-empty name
    /// and a numeric uid are skipped. The first entry for a uid wins, as
    /// `getpwuid` returns it.
    pub fn parse(passwd: &str) -> Users {
        let mut names = HashMap::new();
        for line in passwd.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() != 7 || f[0].is_empty() || f[2].parse::<u32>().is_err() {
                continue;
            }
            names
                .entry(f[2].to_owned())
                .or_insert_with(|| f[0].to_owned());
        }
        Users { names }
    }

    /// The name for `uid`, or `uid` itself when it is unknown.
    pub fn name(&self, uid: &str) -> String {
        self.names
            .get(uid)
            .cloned()
            .unwrap_or_else(|| uid.to_owned())
    }
}

/// Bounded map of entity id → (executable, command line), evicted oldest
/// first.
#[derive(Debug)]
pub struct Parents {
    cap: usize,
    map: HashMap<EntityId, (String, String)>,
    order: VecDeque<EntityId>,
}

impl Parents {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Records `e`'s process as a future parent. An id already held is
    /// updated in place (a process that execs again) and keeps its place.
    pub fn record(&mut self, e: &Event) {
        let Some(p) = &e.process else { return };
        let entry = (p.executable.clone(), p.args.join(" "));
        if let Some(v) = self.map.get_mut(&p.entity_id) {
            *v = entry;
            return;
        }
        while self.order.len() >= self.cap.max(1) {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        self.order.push_back(p.entity_id.clone());
        self.map.insert(p.entity_id.clone(), entry);
    }

    pub fn get(&self, id: &EntityId) -> Option<(&str, &str)> {
        self.map.get(id).map(|(x, c)| (x.as_str(), c.as_str()))
    }
}

/// One `Value::String` per field present, built once per event.
#[derive(Debug, Default)]
pub struct FieldView {
    fields: Vec<(&'static str, Value)>,
}

#[cfg(test)]
impl FieldView {
    /// A view holding exactly `fields`, for engine tests.
    pub(crate) fn of(fields: &[(&'static str, &str)]) -> Self {
        FieldView {
            fields: fields
                .iter()
                .map(|(f, v)| (*f, Value::String((*v).to_owned())))
                .collect(),
        }
    }
}

impl Lookup for FieldView {
    fn values(&self, field: &str) -> Vec<&Value> {
        self.fields
            .iter()
            .filter(|(f, _)| *f == field)
            .map(|(_, v)| v)
            .collect()
    }
}

pub struct Built {
    pub view: FieldView,
    /// The event names a parent the table does not hold.
    pub parent_miss: bool,
    /// The command line is long enough that argv may have been cut.
    pub maybe_truncated: bool,
}

/// The view of exec event `e`. Parent fields come only from `parents`; an
/// event that names a parent the table does not hold leaves them absent and
/// sets `parent_miss`, unless that is kthreadd, which never exec'd. An event
/// with no process gives an empty view.
pub fn build(e: &Event, parents: &Parents, users: &Users) -> Built {
    let mut fields = Vec::with_capacity(SUPPORTED.len());
    let mut parent_miss = false;
    let mut maybe_truncated = false;
    if let Some(p) = &e.process {
        fields.push(("Image", Value::String(p.executable.clone())));
        fields.push(("CommandLine", Value::String(p.args.join(" "))));
        maybe_truncated = p.args.iter().map(|a| a.len() + 1).sum::<usize>() >= MAYBE_TRUNCATED;
        if let Some(parent) = &p.parent {
            match parents.get(&parent.entity_id) {
                Some((exe, cmdline)) => {
                    fields.push(("ParentImage", Value::String(exe.to_owned())));
                    fields.push(("ParentCommandLine", Value::String(cmdline.to_owned())));
                }
                None => parent_miss = parent.pid != KTHREADD_PID,
            }
        }
    }
    if let Some(u) = &e.user {
        fields.push(("User", Value::String(users.name(&u.id))));
    }
    for t in e.lineage.iter().flat_map(|l| l.tags.iter().flatten()) {
        if let Ok(v @ Value::String(_)) = serde_json::to_value(t) {
            fields.push(("Tags", v));
        }
    }
    Built {
        view: FieldView { fields },
        parent_miss,
        maybe_truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueroot_events::{EventId, Lineage, Parent, Process, User};

    const BOOT: &str = "0123456789abcdef0123456789abcdef";

    fn ent(pid: u32) -> EntityId {
        EntityId::new(BOOT, pid, u64::from(pid) * 1000)
    }

    fn exec(pid: u32, ppid: Option<u32>, exe: &str, args: &[&str], uid: &str) -> Event {
        let ts = "2026-12-01T00:00:00Z".parse().unwrap();
        let process = Process {
            entity_id: ent(pid),
            pid,
            executable: exe.into(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            parent: ppid.map(|p| Parent {
                entity_id: ent(p),
                pid: p,
            }),
            exit_code: None,
        };
        Event::process_exec(
            ts,
            EventId::new_at(ts),
            process,
            Some(User::new(uid, uid)),
            Lineage::new(vec![]),
        )
    }

    fn strings(v: &dyn Lookup, field: &str) -> Vec<String> {
        v.values(field)
            .into_iter()
            .map(|x| x.as_str().expect("view values are strings").to_owned())
            .collect()
    }

    fn view_of(e: &Event) -> Built {
        build(e, &Parents::new(8), &Users::default())
    }

    #[test]
    fn image_is_executable() {
        let b = view_of(&exec(10, None, "/usr/bin/curl", &["curl"], "0"));
        assert_eq!(strings(&b.view, "Image"), ["/usr/bin/curl"]);
    }

    #[test]
    fn commandline_joins_with_one_space() {
        let b = view_of(&exec(
            10,
            None,
            "/usr/bin/curl",
            &["curl", "-s", "http://x"],
            "0",
        ));
        assert_eq!(strings(&b.view, "CommandLine"), ["curl -s http://x"]);
        assert!(!b.maybe_truncated);
    }

    #[test]
    fn full_buffer_counts_maybe_truncated() {
        // Σ(len + 1) = 511: 7 args of 72 bytes (7 × 73 = 511).
        let long = "a".repeat(72);
        let args: Vec<&str> = std::iter::repeat_n(long.as_str(), 7).collect();
        let b = view_of(&exec(10, None, "/bin/a", &args, "0"));
        assert!(b.maybe_truncated);
        // 400 bytes: 4 args of 99 (4 × 100 = 400).
        let short = "a".repeat(99);
        let args: Vec<&str> = std::iter::repeat_n(short.as_str(), 4).collect();
        let b = view_of(&exec(10, None, "/bin/a", &args, "0"));
        assert!(!b.maybe_truncated);
    }

    #[test]
    fn parent_fields_from_table() {
        let mut parents = Parents::new(8);
        let parent = exec(10, None, "/bin/bash", &["bash", "-c", "x"], "0");
        parents.record(&parent);
        let child = exec(11, Some(10), "/usr/bin/curl", &["curl"], "0");
        let b = build(&child, &parents, &Users::default());
        assert_eq!(strings(&b.view, "ParentImage"), ["/bin/bash"]);
        assert_eq!(strings(&b.view, "ParentCommandLine"), ["bash -c x"]);
        assert!(!b.parent_miss);
    }

    #[test]
    fn parent_miss_leaves_fields_absent() {
        let child = exec(11, Some(10), "/usr/bin/curl", &["curl"], "0");
        let b = view_of(&child);
        assert!(b.view.values("ParentImage").is_empty());
        assert!(b.view.values("ParentCommandLine").is_empty());
        assert!(b.parent_miss);
    }

    /// kthreadd is never in the table: it never exec'd.
    #[test]
    fn a_kernel_parent_is_not_a_miss() {
        let child = exec(11, Some(2), "/tmp/helper", &["/tmp/helper"], "0");
        let b = view_of(&child);
        assert!(b.view.values("ParentImage").is_empty());
        assert!(!b.parent_miss);
    }

    #[test]
    fn parent_table_evicts_oldest() {
        let mut parents = Parents::new(2);
        for pid in [1, 2, 3] {
            parents.record(&exec(pid, None, &format!("/bin/p{pid}"), &["p"], "0"));
        }
        assert_eq!(parents.get(&ent(1)), None);
        assert_eq!(parents.get(&ent(3)), Some(("/bin/p3", "p")));
        // Re-recording an entry updates it in place and evicts nothing.
        parents.record(&exec(2, None, "/bin/q2", &["q"], "0"));
        assert_eq!(parents.get(&ent(2)), Some(("/bin/q2", "q")));
        assert_eq!(parents.get(&ent(3)), Some(("/bin/p3", "p")));
    }

    #[test]
    fn user_name_or_numeric() {
        let users =
            Users::parse("root:x:0:0::/root:/bin/sh\nmalformed\nbad:x:notanumber:0::/:/bin/sh\n");
        assert_eq!(users.name("0"), "root");
        assert_eq!(users.name("1000"), "1000");
        let b = build(
            &exec(10, None, "/bin/a", &["a"], "0"),
            &Parents::new(8),
            &users,
        );
        assert_eq!(strings(&b.view, "User"), ["root"]);
    }

    /// `Tags`: one value per lineage tag, by its wire name, so a rule can
    /// say `Tags: WEB_SPAWN` (any-value semantics).
    #[test]
    fn tags_are_their_wire_names() {
        use trueroot_events::Tag;
        assert!(SUPPORTED.contains(&"Tags"));
        let mut e = exec(10, None, "/bin/sh", &["sh", "-c", "id"], "33");
        e.lineage = Some(Lineage::new(vec![Tag::WebRuntime, Tag::WebSpawn]));
        assert_eq!(
            strings(&view_of(&e).view, "Tags"),
            ["WEB_RUNTIME", "WEB_SPAWN"]
        );
        let untagged = exec(11, None, "/bin/sh", &["sh"], "0");
        assert!(view_of(&untagged).view.values("Tags").is_empty());
        e.lineage = None;
        assert!(view_of(&e).view.values("Tags").is_empty());
    }

    #[test]
    fn unknown_field_is_empty() {
        let b = view_of(&exec(10, None, "/usr/bin/curl", &["curl"], "0"));
        assert!(b.view.values("CurrentDirectory").is_empty());
    }

    #[test]
    fn exec_without_process_is_handled() {
        let mut e = exec(10, Some(9), "/usr/bin/curl", &["curl"], "0");
        e.process = None;
        e.user = None;
        let b = view_of(&e);
        for f in SUPPORTED {
            assert!(b.view.values(f).is_empty(), "{f}");
        }
        assert!(!b.parent_miss);
        let mut parents = Parents::new(8);
        parents.record(&e);
        assert_eq!(parents.map.len(), 0);
    }
}
