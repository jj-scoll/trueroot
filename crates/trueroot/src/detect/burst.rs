//! The web burst detector (web-runtime design 2026-12-04 §5.5): a stage in
//! the detection thread, next to Sigma, which cannot aggregate.
//!
//! A web session is the runtime master: the kernel's `lineage.web_session`
//! (slice 4), which the record itself carries, so it holds when the entity
//! cache has lost the master. Without it (it is always set alongside
//! `WEB_SPAWN` by this kernel; kept for a gap), the `WEB_RUNTIME`
//! `tag_origin` names the same process. Tags are never removed, so a
//! lineage has one such master; the entity id carries the start time, so a
//! reused pid is a new session. A spawn with neither counts in one
//! host-wide bucket with no session. Audit only: a burst is an alert, never
//! a block.

use std::collections::{HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};

use jiff::{SignedDuration, Timestamp};
use trueroot_events::{BurstTrigger, EntityId, Event, Tag, WebBurst};

/// Distinct normalised command lines in [`DISTINCT_WINDOW`] that raise an
/// alert (Microsoft's hunting threshold, a starting value).
pub const DISTINCT: usize = 20;
pub const DISTINCT_WINDOW: SignedDuration = SignedDuration::from_secs(60);
/// Marker-batch matches in [`MARKER_WINDOW`] that raise an alert.
pub const MARKERS: usize = 5;
pub const MARKER_WINDOW: SignedDuration = SignedDuration::from_secs(15 * 60);
/// Distinct command lines remembered per session.
pub const RING: usize = 64;
/// Sessions remembered; past it the least recently active is dropped.
pub const SESSIONS: usize = 1024;
/// Command lines in an alert's sample.
pub const SAMPLE: usize = 32;
/// Bytes a remembered command line keeps.
pub const CLIP: usize = 128;

/// `rule.id` of a burst alert.
pub const RULE_ID: &str = "trueroot.web.burst";
pub const RULE_NAME: &str = "web-runtime command burst";
/// The Sigma rule whose matches the marker half counts (`assets/sigma/web`).
pub const MARKER_RULE: &str = "trueroot.web.marker_batch";

/// A session, or the bucket of spawns whose session is unknown.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Session(EntityId),
    Unattributed,
}

/// The session of exec `e`: `None` unless it holds `WEB_SPAWN`.
pub fn key(e: &Event) -> Option<Key> {
    let l = e.lineage.as_ref()?;
    if !l.tags.as_ref()?.contains(&Tag::WebSpawn) {
        return None;
    }
    Some(match runtime_origin(e) {
        Some(root) => Key::Session(root.clone()),
        None => Key::Unattributed,
    })
}

/// The runtime master of `e`: its kernel `web_session`, else the process
/// that earned its `WEB_RUNTIME`.
fn runtime_origin(e: &Event) -> Option<&EntityId> {
    let l = e.lineage.as_ref()?;
    l.web_session.as_ref().or_else(|| {
        l.tag_origin
            .iter()
            .find(|o| o.tag == Tag::WebRuntime)
            .map(|o| &o.entity)
    })
}

/// An exit that ends a session: the process is its own runtime master.
pub fn is_root_exit(e: &Event) -> bool {
    e.event.action == "exit"
        && e.process
            .as_ref()
            .is_some_and(|p| runtime_origin(e) == Some(&p.entity_id))
}

/// The command line with each path replaced by `<path>` and each run of
/// digits by `0`, so a per-request file name does not make it distinct.
/// The first word keeps only its base name. A path is the rest of a word
/// from its first `/`, or from just after a `=`, `@`, `:` or quote before
/// it (`--out=/x` is `--out=<path>`).
pub fn normalise(cmdline: &str) -> String {
    let mut out = String::with_capacity(cmdline.len());
    for (i, word) in cmdline.split_ascii_whitespace().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let word = if i == 0 {
            word.rsplit('/').next().unwrap_or(word)
        } else {
            word
        };
        match word.find('/') {
            Some(slash) => {
                let head = &word[..slash];
                let cut = head.rfind(['=', '@', ':', '\'', '"']).map_or(0, |j| j + 1);
                digits(&head[..cut], &mut out);
                out.push_str("<path>");
            }
            None => digits(word, &mut out),
        }
    }
    out
}

/// `s` with each run of ASCII digits as one `0`.
fn digits(s: &str, out: &mut String) {
    let mut in_run = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !in_run {
                out.push('0');
            }
            in_run = true;
        } else {
            out.push(c);
            in_run = false;
        }
    }
}

/// The command line the Sigma view sees (`CommandLine`), or the
/// executable when argv is empty.
fn cmdline(e: &Event) -> String {
    match &e.process {
        Some(p) if !p.args.is_empty() => p.args.join(" "),
        Some(p) => p.executable.clone(),
        None => String::new(),
    }
}

fn hash_of(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

/// At most [`CLIP`] bytes of `s`, cut on a character boundary.
fn clip(s: &str) -> Box<str> {
    let mut end = s.len().min(CLIP);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].into()
}

struct Seen {
    hash: u64,
    at: Timestamp,
    cmd: Box<str>,
}

#[derive(Default)]
struct Session {
    /// Distinct hashes, oldest last sight first.
    ring: VecDeque<Seen>,
    /// The latest marker batches, oldest first.
    markers: VecDeque<Seen>,
    last: Option<Timestamp>,
    /// No alert of that trigger before these.
    quiet_distinct: Option<Timestamp>,
    quiet_markers: Option<Timestamp>,
}

impl Session {
    /// The distinct-command alert `at` raises, if any.
    fn distinct(&mut self, at: Timestamp, last: &str) -> Option<WebBurst> {
        let since = at - DISTINCT_WINDOW;
        let inside: Vec<&Seen> = self.ring.iter().filter(|x| x.at >= since).collect();
        if inside.len() < DISTINCT || self.quiet_distinct.is_some_and(|q| at < q) {
            return None;
        }
        self.quiet_distinct = Some(at + DISTINCT_WINDOW);
        Some(burst(
            BurstTrigger::DistinctCommands,
            &inside,
            DISTINCT_WINDOW,
            last,
        ))
    }

    /// The marker-batch alert `at` raises, if any.
    fn markers(&mut self, at: Timestamp, last: &str) -> Option<WebBurst> {
        let since = at - MARKER_WINDOW;
        let inside: Vec<&Seen> = self.markers.iter().filter(|x| x.at >= since).collect();
        if inside.len() < MARKERS || self.quiet_markers.is_some_and(|q| at < q) {
            return None;
        }
        self.quiet_markers = Some(at + MARKER_WINDOW);
        Some(burst(
            BurstTrigger::MarkerBatches,
            &inside,
            MARKER_WINDOW,
            last,
        ))
    }
}

/// An alert over `inside`, the window's entries in ring order.
fn burst(trigger: BurstTrigger, inside: &[&Seen], window: SignedDuration, last: &str) -> WebBurst {
    let first = inside
        .iter()
        .min_by_key(|x| x.at)
        .map_or_else(String::new, |x| x.cmd.to_string());
    let skip = inside.len().saturating_sub(SAMPLE);
    WebBurst {
        trigger,
        session: None,
        count: u32::try_from(inside.len()).unwrap_or(u32::MAX),
        window_s: u32::try_from(window.as_secs()).unwrap_or(u32::MAX),
        first_command_line: first,
        last_command_line: last.to_owned(),
        sample: inside[skip..].iter().map(|x| x.cmd.to_string()).collect(),
    }
}

/// Per-session burst state, bounded: [`SESSIONS`] sessions of [`RING`]
/// command lines and [`MARKERS`] marker batches, each clipped to [`CLIP`]
/// bytes.
pub struct Bursts {
    cap: usize,
    sessions: HashMap<Key, Session>,
    /// Spawn execs with no session (counted in [`Key::Unattributed`]).
    pub unattributed: u64,
    /// Sessions dropped at the cap.
    pub evicted: u64,
}

impl Bursts {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            sessions: HashMap::new(),
            unattributed: 0,
            evicted: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Counts exec `e` (`marker`: the marker rule matched it) and returns
    /// the alerts it raises.
    pub fn exec(&mut self, e: &Event, marker: bool) -> Vec<WebBurst> {
        let Some(key) = key(e) else {
            return Vec::new();
        };
        if key == Key::Unattributed {
            self.unattributed += 1;
        }
        let session = match &key {
            Key::Session(id) => Some(id.clone()),
            Key::Unattributed => None,
        };
        let (at, cmd) = (e.timestamp, cmdline(e));
        let s = self.session(key);
        s.last = Some(s.last.map_or(at, |l| l.max(at)));

        let hash = hash_of(&normalise(&cmd));
        if let Some(i) = s.ring.iter().position(|x| x.hash == hash) {
            s.ring.remove(i);
        }
        s.ring.push_back(Seen {
            hash,
            at,
            cmd: clip(&cmd),
        });
        if s.ring.len() > RING {
            s.ring.pop_front();
        }
        let mut out: Vec<WebBurst> = s.distinct(at, &cmd).into_iter().collect();

        if marker {
            s.markers.push_back(Seen {
                hash,
                at,
                cmd: clip(&cmd),
            });
            if s.markers.len() > MARKERS {
                s.markers.pop_front();
            }
            out.extend(s.markers(at, &cmd));
        }
        for b in &mut out {
            b.session = session.clone();
        }
        out
    }

    /// The state of `key`, made room for when it is new.
    fn session(&mut self, key: Key) -> &mut Session {
        if !self.sessions.contains_key(&key) && self.sessions.len() >= self.cap {
            let idle = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.last)
                .map(|(k, _)| k.clone());
            if let Some(k) = idle {
                self.sessions.remove(&k);
                self.evicted += 1;
            }
        }
        self.sessions.entry(key).or_default()
    }

    /// Drops the session `e` ends, if it ends one.
    pub fn exit(&mut self, e: &Event) {
        if is_root_exit(e)
            && let Some(id) = runtime_origin(e)
        {
            self.sessions.remove(&Key::Session(id.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueroot_events::{EventId, Lineage, MatchKind, Process, TagOrigin, User};

    const BOOT: &str = "0123456789abcdef0123456789abcdef";

    fn t(secs: i64) -> Timestamp {
        let base: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
        base + SignedDuration::from_secs(secs)
    }

    fn ent(pid: u32) -> EntityId {
        EntityId::new(BOOT, pid, u64::from(pid) * 1000)
    }

    fn origin(root: u32) -> TagOrigin {
        TagOrigin {
            tag: Tag::WebRuntime,
            entity: ent(root),
            match_kind: MatchKind::Exe,
            catalogue_id: None,
        }
    }

    /// An exec at `secs` of `args` by pid `pid`, with `tags`, whose
    /// WEB_RUNTIME origin is `root` (none for 0).
    fn exec_at(secs: i64, pid: u32, root: u32, tags: Vec<Tag>, args: &[&str]) -> Event {
        let process = Process {
            entity_id: ent(pid),
            pid,
            executable: format!("/bin/{}", args[0]),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            parent: None,
            exit_code: None,
        };
        let mut l = Lineage::new(tags);
        if root != 0 {
            l.tag_origin = vec![origin(root)];
        }
        Event::process_exec(
            t(secs),
            EventId::new_at(t(secs)),
            process,
            Some(User::new("33", "33")),
            l,
        )
    }

    /// A spawn of session `root` running `sh -c <cmd>`.
    fn spawn(secs: i64, root: u32, cmd: &str) -> Event {
        exec_at(
            secs,
            5000 + secs as u32,
            root,
            vec![Tag::WebRuntime, Tag::WebSpawn],
            &["sh", "-c", cmd],
        )
    }

    fn exit_of(pid: u32, root: u32) -> Event {
        let mut e = exec_at(0, pid, root, vec![Tag::WebRuntime], &["webd"]);
        e.event.action = "exit".into();
        e
    }

    /// The 25 distinct commands of K-W5: no digits, no paths.
    const WORDS: [&str; 25] = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
        "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee",
    ];

    fn word(i: usize) -> String {
        format!("echo {}", WORDS[i % WORDS.len()])
    }

    // ---- normalisation ----------------------------------------------------

    #[test]
    fn normalise_paths_and_digits() {
        assert_eq!(
            normalise("sh -c convert /var/www/up/123.jpg -resize 64x64 /var/www/th/123.jpg"),
            "sh -c convert <path> -resize 0x0 <path>"
        );
        assert_eq!(normalise("/usr/bin/cp a/b17 c"), "cp <path> c");
        assert_eq!(
            normalise("curl --data-binary @/srv/www/.env http://x/y"),
            "curl --data-binary @<path> http:<path>"
        );
        assert_eq!(
            normalise("x --out=/tmp/a9 '/tmp/b'"),
            "x --out=<path> '<path>"
        );
        assert_eq!(normalise("sleep 10  20"), "sleep 0 0");
        assert_eq!(normalise(""), "");
    }

    #[test]
    fn normalise_keeps_distinct_commands_distinct() {
        let all: std::collections::HashSet<String> = (0..25)
            .map(|i| normalise(&format!("sh -c {}", word(i))))
            .collect();
        assert_eq!(all.len(), 25);
        for (a, b) in [
            ("id", "whoami"),
            ("uname -a", "uname -r"),
            ("/usr/bin/id", "/usr/bin/whoami"),
        ] {
            assert_ne!(normalise(a), normalise(b), "{a} vs {b}");
        }
    }

    #[test]
    fn convert_style_lines_are_one() {
        let a = normalise("sh -c /usr/bin/cp /var/tmp/up/img17.jpg /var/tmp/th/img17.jpg");
        let b = normalise("sh -c /usr/bin/cp /var/tmp/up/img4.jpg /var/tmp/th/img4.jpg");
        assert_eq!(a, b);
    }

    // ---- keys ---------------------------------------------------------------

    #[test]
    fn key_is_the_web_runtime_origin_of_a_spawn() {
        assert_eq!(key(&spawn(0, 100, "id")), Some(Key::Session(ent(100))));
        let lone = exec_at(0, 7, 0, vec![Tag::WebRuntime, Tag::WebSpawn], &["id"]);
        assert_eq!(key(&lone), Some(Key::Unattributed));
        let runtime = exec_at(0, 7, 100, vec![Tag::WebRuntime], &["webd"]);
        assert_eq!(key(&runtime), None);
        let untagged = exec_at(0, 7, 0, vec![], &["id"]);
        assert_eq!(key(&untagged), None);
    }

    /// Slice 4: the kernel's `web_session` names the session even when the
    /// entity cache lost the master (no `tag_origin`), and the master's own
    /// exit ends it the same way.
    #[test]
    fn kernel_web_session_keys_a_spawn_without_its_origin() {
        let mut lost = exec_at(0, 7, 0, vec![Tag::WebRuntime, Tag::WebSpawn], &["id"]);
        lost.lineage.as_mut().unwrap().web_session = Some(ent(100));
        assert_eq!(key(&lost), Some(Key::Session(ent(100))));
        // Both known: they name the same master, one key.
        let mut both = spawn(0, 100, "id");
        both.lineage.as_mut().unwrap().web_session = Some(ent(100));
        assert_eq!(key(&both), key(&spawn(0, 100, "id")));

        let mut master = exit_of(100, 0);
        master.lineage.as_mut().unwrap().web_session = Some(ent(100));
        assert!(is_root_exit(&master));
        let mut worker = exit_of(101, 0);
        worker.lineage.as_mut().unwrap().web_session = Some(ent(100));
        assert!(!is_root_exit(&worker), "a worker");

        let mut b = Bursts::new(SESSIONS);
        b.exec(&lost, false);
        assert_eq!(b.unattributed, 0);
        b.exit(&master);
        assert!(b.is_empty(), "the master's exit ends the session");
    }

    #[test]
    fn root_exit_is_the_origin_itself() {
        assert!(is_root_exit(&exit_of(100, 100)));
        assert!(!is_root_exit(&exit_of(101, 100)), "a worker");
        assert!(!is_root_exit(&exit_of(100, 0)), "no origin");
        let mut e = exit_of(100, 100);
        e.event.action = "exec".into();
        assert!(!is_root_exit(&e), "an exec");
    }

    // ---- the distinct-command half ------------------------------------------

    #[test]
    fn twenty_distinct_in_a_minute_alert_once() {
        let mut b = Bursts::new(SESSIONS);
        for i in 0..19 {
            assert!(
                b.exec(&spawn(i as i64 * 2, 100, &word(i)), false)
                    .is_empty(),
                "{i}"
            );
        }
        let got = b.exec(&spawn(38, 100, &word(19)), false);
        assert_eq!(got.len(), 1);
        let a = &got[0];
        assert_eq!(a.trigger, BurstTrigger::DistinctCommands);
        assert_eq!(a.session, Some(ent(100)));
        assert_eq!(a.count, 20);
        assert_eq!(a.window_s, 60);
        assert_eq!(a.first_command_line, "sh -c echo alpha");
        assert_eq!(a.last_command_line, "sh -c echo tango");
        assert_eq!(a.sample.len(), 20);
        assert_eq!(a.sample[0], "sh -c echo alpha");
        assert_eq!(a.sample[19], "sh -c echo tango");
        for i in 20..25 {
            assert!(
                b.exec(&spawn(38 + i as i64 - 19, 100, &word(i)), false)
                    .is_empty(),
                "{i}"
            );
        }
    }

    #[test]
    fn spread_past_the_window_stays_quiet() {
        let mut b = Bursts::new(SESSIONS);
        for i in 0..25 {
            assert!(
                b.exec(&spawn(i as i64 * 4, 100, &word(i)), false)
                    .is_empty(),
                "{i}"
            );
        }
    }

    #[test]
    fn repeats_and_per_file_names_count_once() {
        let mut b = Bursts::new(SESSIONS);
        for i in 0..40 {
            let cmd = format!("/usr/bin/cp /var/tmp/up/img{i}.jpg /var/tmp/th/img{i}.jpg");
            assert!(b.exec(&spawn(i, 100, &cmd), false).is_empty(), "{i}");
            assert!(b.exec(&spawn(i, 100, "echo same"), false).is_empty(), "{i}");
        }
    }

    #[test]
    fn sessions_are_counted_apart() {
        let mut b = Bursts::new(SESSIONS);
        for i in 0..15 {
            assert!(b.exec(&spawn(i as i64, 100, &word(i)), false).is_empty());
            assert!(
                b.exec(&spawn(i as i64, 200, &word(i + 5)), false)
                    .is_empty()
            );
        }
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn only_spawns_count() {
        let mut b = Bursts::new(SESSIONS);
        for i in 0..30 {
            let rt = exec_at(
                i,
                9,
                100,
                vec![Tag::WebRuntime],
                &["webd", WORDS[i as usize % 25]],
            );
            let other = exec_at(
                i,
                9,
                0,
                vec![Tag::Agent],
                &["sh", "-c", WORDS[i as usize % 25]],
            );
            assert!(b.exec(&rt, false).is_empty());
            assert!(b.exec(&other, false).is_empty());
        }
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn unattributed_spawns_share_a_bucket() {
        let mut b = Bursts::new(SESSIONS);
        let mut got = Vec::new();
        for i in 0..20 {
            let e = exec_at(
                i,
                600 + i as u32,
                0,
                vec![Tag::WebRuntime, Tag::WebSpawn],
                &["sh", "-c", &word(i as usize)],
            );
            got.extend(b.exec(&e, false));
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].session, None);
        assert_eq!(b.unattributed, 20);
    }

    #[test]
    fn a_sustained_burst_alerts_once_a_window_with_a_capped_sample() {
        let mut b = Bursts::new(SESSIONS);
        let mut alerts = Vec::new();
        for i in 0..100usize {
            let cmd = format!("echo {} {}", WORDS[i % 25], WORDS[i / 25]);
            for a in b.exec(&spawn(i as i64, 100, &cmd), false) {
                alerts.push((i, a));
            }
        }
        let at: Vec<usize> = alerts.iter().map(|(i, _)| *i).collect();
        assert_eq!(
            at,
            [19, 79],
            "once at 20 distinct, again when the quiet minute ends"
        );
        let (_, second) = &alerts[1];
        assert_eq!(second.count, 61, "seconds 19..=79");
        assert_eq!(second.sample.len(), SAMPLE);
        assert_eq!(second.last_command_line, "sh -c echo echo delta");
        assert_eq!(second.sample.last().unwrap(), "sh -c echo echo delta");
    }

    // ---- bounds -------------------------------------------------------------

    #[test]
    fn ring_and_clip_are_bounded() {
        let mut b = Bursts::new(SESSIONS);
        let long = "x".repeat(400);
        for i in 0..200usize {
            let cmd = format!("echo {} {} {long}", WORDS[i % 25], WORDS[i / 25]);
            b.exec(&spawn(i as i64 * 100, 100, &cmd), false);
        }
        let s = &b.sessions[&Key::Session(ent(100))];
        assert_eq!(s.ring.len(), RING);
        assert!(s.ring.iter().all(|x| x.cmd.len() <= CLIP));
    }

    #[test]
    fn clip_keeps_a_char_boundary() {
        let mut b = Bursts::new(SESSIONS);
        let cmd = "é".repeat(100);
        b.exec(&spawn(0, 100, &cmd), false);
        let s = &b.sessions[&Key::Session(ent(100))];
        let c = &s.ring[0].cmd;
        assert!(c.len() <= CLIP && c.len() >= CLIP - 1, "{}", c.len());
    }

    #[test]
    fn sessions_are_capped_least_recently_active_first() {
        let mut b = Bursts::new(4);
        for root in 1..=4 {
            b.exec(&spawn(root as i64, root * 100, "id"), false);
        }
        // Session 100 is touched again, so 200 is now the least recent.
        b.exec(&spawn(10, 100, "whoami"), false);
        b.exec(&spawn(11, 500, "id"), false);
        assert_eq!(b.len(), 4);
        assert_eq!(b.evicted, 1);
        assert!(!b.sessions.contains_key(&Key::Session(ent(200))));
        assert!(b.sessions.contains_key(&Key::Session(ent(100))));
    }

    #[test]
    fn default_cap_holds_1024_sessions() {
        let mut b = Bursts::new(SESSIONS);
        for root in 1..=1025u32 {
            b.exec(&spawn(0, root * 10, "id"), false);
        }
        assert_eq!(b.len(), SESSIONS);
        assert_eq!(b.evicted, 1);
    }

    #[test]
    fn root_exit_drops_its_session_only() {
        let mut b = Bursts::new(SESSIONS);
        for i in 0..10 {
            b.exec(&spawn(i, 100, &word(i as usize)), false);
            b.exec(&spawn(i, 200, &word(i as usize)), false);
        }
        b.exit(&exit_of(101, 100));
        assert_eq!(b.len(), 2, "a worker's exit ends nothing");
        b.exit(&exit_of(100, 100));
        assert_eq!(b.len(), 1);
        assert!(!b.sessions.contains_key(&Key::Session(ent(100))));
        // A new spawn after the exit starts from nothing.
        for i in 10..20 {
            assert!(b.exec(&spawn(i, 100, &word(i as usize)), false).is_empty());
        }
    }

    // ---- the marker half -----------------------------------------------------

    #[test]
    fn five_marker_batches_in_fifteen_minutes_alert() {
        let mut b = Bursts::new(SESSIONS);
        for i in 0..4 {
            let e = spawn(i * 200, 100, &format!("echo ===; {}", word(i as usize)));
            assert!(b.exec(&e, true).is_empty(), "{i}");
        }
        let got = b.exec(&spawn(850, 100, "echo ===; id; echo ==="), true);
        assert_eq!(got.len(), 1);
        let a = &got[0];
        assert_eq!(a.trigger, BurstTrigger::MarkerBatches);
        assert_eq!(a.session, Some(ent(100)));
        assert_eq!(a.count, 5);
        assert_eq!(a.window_s, 900);
        assert_eq!(a.first_command_line, "sh -c echo ===; echo alpha");
        assert_eq!(a.last_command_line, "sh -c echo ===; id; echo ===");
        assert_eq!(a.sample.len(), 5);
        // A sixth inside the quiet window raises nothing.
        assert!(b.exec(&spawn(900, 100, "echo ===; uname"), true).is_empty());
    }

    #[test]
    fn marker_batches_spread_past_fifteen_minutes_stay_quiet() {
        let mut b = Bursts::new(SESSIONS);
        for i in 0..8 {
            let e = spawn(i * 240, 100, &format!("echo ===; {}", word(i as usize)));
            assert!(b.exec(&e, true).is_empty(), "{i}");
        }
    }
}
