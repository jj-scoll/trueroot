//! `trueroot bundle`: one compressed archive for a bug report or a first
//! look at a host. Read-only, and nothing is sent anywhere.
//!
//! It is needed most when the daemon is dead or wedged, so nothing here
//! talks to the daemon. Every section runs on a thread of its own with a
//! common time limit; one that fails, panics or hangs is recorded in
//! `manifest.json` and the others are kept.
//!
//! All collected text goes through [`Sink`], which masks secrets
//! ([`redact`]), escapes control characters and enforces the section's size
//! cap, so a collector cannot skip any of the three. Member names are the
//! constants in [`SECTIONS`]: no name found on the host reaches the archive's
//! directory.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use aya::maps::MapData;
use aya::programs::loaded_programs;
use jiff::Timestamp;
use serde_json::{Value, json};
use trueroot_common::{SessionRef, TaskLineage, maps};
use trueroot_events::{Event, Tag};

use super::{EXIT_ERROR, EXIT_PERMISSION, sanitize, status::pid_alive};
use crate::av::rules::sha256_hex;
use crate::clock::{Clock as _, SystemClock};
use crate::config::{Config, ConfigError};
use crate::loader::PinLayout;
use crate::probe::{self, ProbeEnv};
use crate::seed::ns_per_tick;
use crate::store::StoreReader;
use crate::task_storage::TaskStorageMap;
use crate::{forward, policy_maps, status};

mod redact;
#[cfg(test)]
mod tests;

/// The bundle was written and a section is missing or incomplete.
const EXIT_INCOMPLETE: u8 = 1;
/// `--since` is not a duration.
const EXIT_INVALID: u8 = 2;

/// Time every section has, counted from the start: they run side by side.
const SECTION_LIMIT: Duration = Duration::from_secs(20);
/// Time one external tool has; shorter, so it is killed rather than left.
const TOOL_LIMIT: Duration = Duration::from_secs(8);

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;
/// The most a bundle holds before compression, manifest aside. Each
/// section has a share of its own, so none can crowd out another.
const TOTAL_CAP: usize = 32 * MIB;
/// The most read of one small `/proc` or state file.
const FILE_CAP: u64 = 64 << 10;
/// The most kept of one process's arguments.
const ARGS_CAP: usize = 2 * KIB;
/// The most read from one external tool.
const TOOL_OUTPUT_CAP: u64 = 64 << 20;
const JOURNAL_LINES: &str = "20000";
const DIR_IN_ARCHIVE: &str = "trueroot-bundle";
const REVIEW: &str = "Secrets are masked by pattern, which can miss one. \
                      Look through this bundle before sharing it.";

/// What the collectors read; tests point it at a directory.
struct Ctx {
    root: PathBuf,
    pins: PinLayout,
    config_path: PathBuf,
    config_found: bool,
    config_error: Option<String>,
    cfg: Config,
    since: Timestamp,
    until: Timestamp,
    /// Program and leading arguments; empty when not installed.
    journalctl: Vec<String>,
    systemctl: Vec<String>,
    tool_limit: Duration,
    programs: fn() -> Result<Programs, String>,
}

/// Id and name of each loaded trueroot program.
type Programs = Vec<(u32, String)>;

/// Which lines a full section keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keep {
    First,
    /// For sections in time order: the newest.
    Last,
}

#[derive(Clone, Copy)]
struct Section {
    name: &'static str,
    file: &'static str,
    cap: usize,
    keep: Keep,
    collect: fn(&Ctx, &Sink) -> Result<(), String>,
}

const fn section(
    name: &'static str,
    file: &'static str,
    cap: usize,
    keep: Keep,
    collect: fn(&Ctx, &Sink) -> Result<(), String>,
) -> Section {
    Section {
        name,
        file,
        cap,
        keep,
        collect,
    }
}

const SECTIONS: &[Section] = &[
    section("status", "status.json", MIB, Keep::First, daemon_status),
    section("coverage", "coverage.json", MIB, Keep::First, coverage),
    section("probe", "probe.json", 64 * KIB, Keep::First, probe_facts),
    section("host", "host.json", 64 * KIB, Keep::First, host),
    section("config", "config.json", 256 * KIB, Keep::First, config),
    section("policy", "policy.json", 64 * KIB, Keep::First, policy),
    section("bpf", "bpf.json", 256 * KIB, Keep::First, bpf),
    section("journal", "journal.txt", 4 * MIB, Keep::Last, journal),
    section(
        "processes",
        "processes.jsonl",
        8 * MIB,
        Keep::First,
        processes_with_lineage,
    ),
    section("sockets", "sockets.jsonl", 4 * MIB, Keep::First, sockets),
    section("units", "units.txt", MIB, Keep::First, units),
    section("alerts", "alerts.jsonl", 8 * MIB, Keep::Last, alerts),
];

/// Takes a section's text, line by line.
struct Sink {
    cap: usize,
    keep: Keep,
    inner: Mutex<Content>,
}

#[derive(Default)]
struct Content {
    lines: VecDeque<String>,
    bytes: usize,
    truncated: bool,
    notes: Vec<String>,
    /// The section's time is up; a collector still running is ignored.
    closed: bool,
}

impl Content {
    fn text(&self) -> String {
        let mut s = String::with_capacity(self.bytes);
        for l in &self.lines {
            s.push_str(l);
            s.push('\n');
        }
        s
    }
}

impl Sink {
    fn new(cap: usize, keep: Keep) -> Self {
        Self {
            cap,
            keep,
            inner: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Content> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds text that is already masked and escaped. False when nothing
    /// more will be taken.
    fn push(&self, line: String) -> bool {
        let mut c = self.lock();
        if c.closed {
            return false;
        }
        let len = line.len() + 1;
        if len > self.cap {
            c.truncated = true;
            return self.keep == Keep::Last;
        }
        if c.bytes + len > self.cap {
            c.truncated = true;
            if self.keep == Keep::First {
                return false;
            }
            while c.bytes + len > self.cap {
                let Some(old) = c.lines.pop_front() else {
                    break;
                };
                c.bytes -= old.len() + 1;
            }
        }
        c.bytes += len;
        c.lines.push_back(line);
        true
    }

    /// One line of plain text.
    fn text(&self, s: &str) -> bool {
        self.push(clean(s))
    }

    /// One JSON value on a line.
    fn row(&self, v: Value) -> bool {
        self.push(clean_json(v).to_string())
    }

    /// The section's only JSON value, indented. Kept whole or not at all.
    fn document(&self, v: Value) -> Result<(), String> {
        let s = serde_json::to_string_pretty(&clean_json(v)).map_err(|e| e.to_string())?;
        self.push(s);
        Ok(())
    }

    /// Something the reader of this section must know.
    fn note(&self, s: &str) {
        let mut c = self.lock();
        if !c.closed && c.notes.len() < 20 {
            c.notes.push(clean(s));
        }
    }

    fn close(&self) -> Content {
        let mut c = self.lock();
        let taken = std::mem::take(&mut *c);
        c.closed = true;
        taken
    }
}

/// Masks first: an escape inside a secret would hide it from the patterns.
fn clean(s: &str) -> String {
    sanitize(&redact::redact(s))
}

/// [`clean`] for every string in `v`. An array of strings is taken as an
/// argument vector, and a key that names a secret masks its whole value.
fn clean_json(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(clean(&s)),
        Value::Array(a) if a.iter().all(Value::is_string) => {
            let args: Vec<String> = a
                .into_iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            redact::redact_args(&args)
                .iter()
                .map(|s| Value::String(sanitize(s)))
                .collect()
        }
        Value::Array(a) => a.into_iter().map(clean_json).collect(),
        Value::Object(o) => o
            .into_iter()
            .map(|(k, v)| {
                let v = match v {
                    Value::String(_) | Value::Array(_) | Value::Object(_)
                        if redact::is_secret_name(&k) =>
                    {
                        Value::String(redact::MASK.to_owned())
                    }
                    v => clean_json(v),
                };
                (sanitize(&k), v)
            })
            .collect(),
        v => v,
    }
}

/// How a section ended.
struct Done {
    name: &'static str,
    file: &'static str,
    /// `ok`, `failed` or `timeout`. The last two may still have data.
    status: &'static str,
    error: Option<String>,
    notes: Vec<String>,
    data: Vec<u8>,
    truncated: bool,
}

/// Runs the sections side by side and waits at most `limit` for all of them.
fn collect_all(ctx: &Arc<Ctx>, sections: &[Section], limit: Duration) -> Vec<Done> {
    let deadline = Instant::now() + limit;
    let running: Vec<_> = sections
        .iter()
        .map(|s| {
            let sink = Arc::new(Sink::new(s.cap, s.keep));
            let (tx, rx) = mpsc::channel();
            let (ctx, out, collect) = (ctx.clone(), sink.clone(), s.collect);
            let spawned = thread::Builder::new()
                .name(format!("bundle-{}", s.name))
                .spawn(move || {
                    let _ = tx.send(collect(&ctx, &out));
                });
            (s, sink, rx, spawned.err())
        })
        .collect();
    running
        .into_iter()
        .map(|(s, sink, rx, spawn_error)| {
            let left = deadline.saturating_duration_since(Instant::now());
            let (status, error) = match (spawn_error, rx.recv_timeout(left)) {
                (Some(e), _) => ("failed", Some(format!("starting a thread: {e}"))),
                (_, Ok(Ok(()))) => ("ok", None),
                (_, Ok(Err(e))) => ("failed", Some(clean(&e))),
                (_, Err(RecvTimeoutError::Timeout)) => (
                    "timeout",
                    Some(format!("not finished after {} s", limit.as_secs())),
                ),
                (_, Err(RecvTimeoutError::Disconnected)) => {
                    ("failed", Some("the collector panicked".to_owned()))
                }
            };
            let content = sink.close();
            Done {
                name: s.name,
                file: s.file,
                status,
                error,
                data: content.text().into_bytes(),
                truncated: content.truncated,
                notes: content.notes,
            }
        })
        .collect()
}

fn manifest(ctx: &Ctx, done: &[Done]) -> Vec<u8> {
    let sections: Vec<Value> = done
        .iter()
        .map(|d| {
            json!({
                "name": d.name,
                "file": d.file,
                "status": d.status,
                "error": d.error,
                "notes": d.notes,
                "bytes": d.data.len(),
                "truncated": d.truncated,
            })
        })
        .collect();
    let v = json!({
        "format": 1,
        "version": env!("CARGO_PKG_VERSION"),
        "created": ctx.until.to_string(),
        "window": { "since": ctx.since.to_string(), "until": ctx.until.to_string() },
        "max_bytes": TOTAL_CAP,
        "review": REVIEW,
        "sections": sections,
    });
    // The parts are masked and escaped already.
    let mut out = format!("{v:#}").into_bytes();
    out.push(b'\n');
    out
}

/// The compressed archive, manifest first.
fn pack(ctx: &Ctx, done: &[Done]) -> io::Result<Vec<u8>> {
    let manifest = manifest(ctx, done);
    let mtime = ctx.until.as_second();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    member(&mut gz, "manifest.json", &manifest, mtime)?;
    for d in done {
        member(&mut gz, d.file, &d.data, mtime)?;
    }
    // Two empty blocks end a tar archive.
    gz.write_all(&[0; 1024])?;
    gz.finish()
}

/// One regular file, mode 0600, as a POSIX ustar member.
fn member(out: &mut impl io::Write, name: &str, data: &[u8], mtime: i64) -> io::Result<()> {
    let mut h = [0u8; 512];
    let mut put = |at: usize, s: &str| h[at..at + s.len()].copy_from_slice(s.as_bytes());
    put(0, &format!("{DIR_IN_ARCHIVE}/{name}"));
    put(100, "0000600\0");
    put(108, "0000000\0");
    put(116, "0000000\0");
    put(124, &format!("{:011o}\0", data.len()));
    put(136, &format!("{:011o}\0", mtime.max(0)));
    // The checksum is taken with its own field as spaces.
    put(148, "        ");
    put(156, "0");
    put(257, "ustar\x0000");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    out.write_all(&h)?;
    out.write_all(data)?;
    out.write_all(&[0; 512][..data.len().next_multiple_of(512) - data.len()])
}

/// A new file only root (or the caller) can read. `O_EXCL` fails on
/// anything already there, a dangling symlink included.
fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// The config, whether the file exists, and why the defaults are used
/// instead. A parse error names only the line: its text quotes the file.
fn load_config(path: &Path) -> (Config, bool, Option<String>) {
    match Config::load(path) {
        Ok((cfg, found)) => (cfg, found, None),
        Err(ConfigError::Parse(e)) => {
            let line = e.span().zip(fs::read(path).ok()).map(|(span, text)| {
                1 + text
                    .iter()
                    .take(span.start)
                    .filter(|b| **b == b'\n')
                    .count()
            });
            let at = line.map_or(String::new(), |l| format!(" at line {l}"));
            let why = format!("the file does not parse{at}; the defaults are shown and used");
            (Config::default(), true, Some(why))
        }
        Err(e) => (Config::default(), true, Some(clean(&e.to_string()))),
    }
}

/// The first of the fixed system directories that has `name`. `$PATH` is
/// not used: this usually runs as root.
fn find_tool(name: &str) -> Vec<String> {
    ["/usr/bin", "/bin", "/run/current-system/sw/bin"]
        .iter()
        .map(|d| format!("{d}/{name}"))
        .find(|p| Path::new(p).is_file())
        .into_iter()
        .collect()
}

pub fn run(config: &Path, output: Option<PathBuf>, since: &str) -> u8 {
    let window = match super::plan::parse_since(since) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("trueroot: --since: {e}");
            return EXIT_INVALID;
        }
    };
    let until = Timestamp::now();
    let since = i64::try_from(window)
        .ok()
        .and_then(|s| until.checked_sub(jiff::SignedDuration::from_secs(s)).ok())
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .max(Timestamp::UNIX_EPOCH);
    let path = output.unwrap_or_else(|| {
        PathBuf::from(format!(
            "trueroot-bundle-{}.tar.gz",
            until.strftime("%Y%m%dT%H%M%SZ")
        ))
    });
    let shown = sanitize(&path.to_string_lossy());
    // First, so a refusal comes before the wait.
    let mut file = match create(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("trueroot: creating {shown}: {e} (an existing file is never replaced)");
            return if e.kind() == ErrorKind::PermissionDenied {
                EXIT_PERMISSION
            } else {
                EXIT_ERROR
            };
        }
    };
    let (cfg, config_found, config_error) = load_config(config);
    let ctx = Arc::new(Ctx {
        root: "/".into(),
        pins: PinLayout::default(),
        config_path: config.to_owned(),
        config_found,
        config_error,
        cfg,
        since,
        until,
        journalctl: find_tool("journalctl"),
        systemctl: find_tool("systemctl"),
        tool_limit: TOOL_LIMIT,
        programs: trueroot_programs,
    });
    let done = collect_all(&ctx, SECTIONS, SECTION_LIMIT);
    let written = pack(&ctx, &done).and_then(|gz| file.write_all(&gz).map(|()| gz.len()));
    let bytes = match written {
        Ok(n) => n,
        Err(e) => {
            // Through the open file: the path may name something else by now.
            let _ = file.set_len(0);
            eprintln!("trueroot: writing {shown}: {e}; it was left empty");
            return EXIT_ERROR;
        }
    };
    println!("wrote {shown} ({bytes} bytes)");
    for d in &done {
        let cut = if d.truncated {
            ", cut to its size limit"
        } else {
            ""
        };
        let why = d.error.as_ref().map_or(String::new(), |e| format!(": {e}"));
        println!("  {:<10} {}{cut}{why}", d.name, d.status);
        for n in &d.notes {
            println!("  {:<10} note: {n}", "");
        }
    }
    println!("{REVIEW}");
    if done.iter().all(|d| d.status == "ok") {
        0
    } else {
        EXIT_INCOMPLETE
    }
}

/// At most [`FILE_CAP`] bytes of a file, invalid UTF-8 replaced.
fn read_small(path: &Path) -> io::Result<String> {
    let mut buf = Vec::new();
    File::open(path)?.take(FILE_CAP).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn named<T>(path: &Path, r: io::Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("reading {}: {e}", path.display()))
}

/// `run_dir/status.json`, whatever version wrote it. `None`: no such file.
fn read_status(ctx: &Ctx) -> Result<Option<Value>, String> {
    let path = ctx.cfg.run_dir.join(status::FILE_NAME);
    let mut buf = Vec::new();
    match File::open(&path).and_then(|f| f.take(MIB as u64).read_to_end(&mut buf)) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return named(&path, Err(e)),
    }
    serde_json::from_slice(&buf)
        .map(Some)
        .map_err(|e| format!("{} does not parse: {e}", path.display()))
}

/// As `trueroot status --json`, and for a dead daemon also what it last
/// reported.
fn daemon_status(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let Some(st) = read_status(ctx)? else {
        let path = ctx.cfg.run_dir.join(status::FILE_NAME);
        let reason = format!("no status file at {}", path.display());
        return sink.document(json!({ "running": false, "reason": reason }));
    };
    let pid = st["pid"].as_u64().and_then(|p| u32::try_from(p).ok());
    if !pid.is_some_and(|p| pid_alive(p, &ctx.cfg.pid_path())) {
        return sink.document(json!({
            "running": false,
            "reason": "the pid in the status file is dead",
            "last_status": st,
        }));
    }
    let age = st["heartbeat_ns"]
        .as_u64()
        .filter(|ns| *ns != 0)
        .zip(SystemClock.boot_ns())
        .map(|(beat, now)| now.saturating_sub(beat));
    sink.document(json!({ "running": true, "heartbeat_age_ns": age, "status": st }))
}

fn coverage(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let e = StoreReader::from_config(&ctx.cfg)
        .and_then(|r| r.latest_coverage())
        .map_err(|e| e.to_string())?
        .ok_or("the store holds no coverage event")?;
    sink.document(serde_json::to_value(e).map_err(|e| e.to_string())?)
}

fn probe_facts(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let p = probe::read_facts(&ProbeEnv {
        root: ctx.root.clone(),
    });
    let d = probe::select_tier(&p);
    sink.document(json!({
        "tier": d.tier.to_string(),
        "reasons": d.reasons,
        "kernel_release": p.kernel_release,
        "lsm": p.lsm_list,
        "bpf_lsm_built": p.bpf_lsm_built,
        "btf": p.btf,
        "cgroup2": p.cgroup2,
        "lockdown": p.lockdown,
        "privileged": p.privileged,
    }))
}

fn host(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let read = |rel: &str| {
        let path = ctx.root.join(rel);
        named(&path, read_small(&path))
            .map_err(|e| sink.note(&e))
            .ok()
    };
    let os_release: Option<BTreeMap<String, String>> = read("etc/os-release").map(|s| {
        s.lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.trim_matches('"').to_owned()))
            .collect()
    });
    let cmdline = read("proc/cmdline").map(|s| s.trim_end().to_owned());
    sink.document(json!({
        "arch": std::env::consts::ARCH,
        "os_release": os_release,
        "kernel_command_line": cmdline,
    }))
}

/// The settings in force. Keys trueroot does not know are not shown.
fn config(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    sink.document(json!({
        "path": ctx.config_path.display().to_string(),
        "file_found": ctx.config_found,
        "error": ctx.config_error,
        "effective": ctx.cfg,
    }))
}

/// The generation in force and which policy files are there. A policy names
/// the operator's paths and rules, so its text is not copied.
fn policy(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let st = read_status(ctx).unwrap_or_else(|e| {
        sink.note(&e);
        None
    });
    let st = st.map(|s| s["policy"].clone()).unwrap_or_default();
    let dir = policy_maps::policy_dir(&ctx.cfg.state_dir);
    let mut files = Vec::new();
    for name in ["active.toml", "pending.toml"] {
        let path = dir.join(name);
        let mut buf = Vec::new();
        match File::open(&path).and_then(|f| f.take(8 * MIB as u64).read_to_end(&mut buf)) {
            Ok(_) => files.push(json!({
                "name": name,
                "bytes": buf.len(),
                "sha256": sha256_hex(&buf),
                "is_shipped_policy": buf == policy_maps::SHIPPED.as_bytes(),
            })),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => sink.note(&format!("reading {}: {e}", path.display())),
        }
    }
    sink.document(json!({
        "generation": st["generation"],
        "last_error": st["last_error"],
        "files": files,
    }))
}

/// Loaded `trueroot_*` programs and the names pinned under the pin root.
fn bpf(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let list = |dir: &Path| -> Vec<String> {
        let names = fs::read_dir(dir).and_then(|d| {
            d.map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
                .collect::<io::Result<Vec<_>>>()
        });
        match names {
            Ok(mut n) => {
                n.sort_unstable();
                n
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                sink.note(&format!("reading {}: {e}", dir.display()));
                Vec::new()
            }
        }
    };
    let mut pins = BTreeMap::new();
    for dir in [ctx.pins.maps()].into_iter().chain(ctx.pins.link_dirs()) {
        let name = dir.file_name().unwrap_or_default().to_string_lossy();
        pins.insert(name.into_owned(), list(&dir));
    }
    if pins.values().all(Vec::is_empty) {
        sink.note(&format!("no pins found at {}", ctx.pins.root.display()));
    }
    let programs = (ctx.programs)().unwrap_or_else(|e| {
        sink.note(&format!("listing loaded programs: {e}"));
        Vec::new()
    });
    let programs: Vec<Value> = programs
        .into_iter()
        .map(|(id, name)| json!({ "id": id, "name": name }))
        .collect();
    sink.document(json!({ "pins": pins, "programs": programs }))
}

/// The kernel keeps 15 bytes of a program's name, so names are cut short.
/// A program unloaded during the listing is an error of its own only, so
/// errors count when nothing was found.
fn trueroot_programs() -> Result<Programs, String> {
    let mut found = Vec::new();
    let mut error = None;
    for p in loaded_programs() {
        match p {
            Ok(p) if p.name().starts_with(b"trueroot_") => {
                found.push((p.id(), String::from_utf8_lossy(p.name()).into_owned()));
            }
            Ok(_) => {}
            Err(e) => error = Some(e.to_string()),
        }
    }
    match error {
        Some(e) if found.is_empty() => Err(e),
        _ => Ok(found),
    }
}

/// Runs a tool without a shell and with an environment of its own, its
/// standard output going to `sink`. It is killed at the time limit.
fn tool(ctx: &Ctx, sink: &Sink, name: &str, argv: &[String], args: &[&str]) -> Result<(), String> {
    let (program, lead) = argv.split_first().ok_or(format!("{name} not found"))?;
    let mut child = Command::new(program)
        .args(lead)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/run/current-system/sw/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("running {name}: {e}"))?;
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let deadline = Instant::now() + ctx.tool_limit;
    let (status, complaint) = thread::scope(|s| {
        s.spawn(move || {
            let Some(out) = out else { return };
            let mut out = BufReader::new(out.take(TOOL_OUTPUT_CAP));
            let mut line = Vec::new();
            while out.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
                let text = String::from_utf8_lossy(&line);
                if !sink.text(text.trim_end_matches('\n')) {
                    break;
                }
                line.clear();
            }
        });
        let complaint = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(e) = err {
                let _ = e.take(FILE_CAP).read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).trim().to_owned()
        });
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        (status, complaint.join().unwrap_or_default())
    });
    match status {
        Some(st) if st.success() => Ok(()),
        // A full section stops reading, and the tool then dies of SIGPIPE.
        Some(_) if sink.keep == Keep::First && sink.lock().truncated => Ok(()),
        Some(st) => Err(format!("{name}: {st}: {complaint}")),
        None => Err(format!(
            "{name} did not finish in {} ms and was killed",
            ctx.tool_limit.as_millis()
        )),
    }
}

/// The newest lines of the two services in the window.
fn journal(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let since = format!("--since=@{}", ctx.since.as_second());
    let args = [
        "--unit=trueroot.service",
        "--unit=trueroot-watchdog.service",
        &since,
        "--lines",
        JOURNAL_LINES,
        "--output=short-iso",
        "--no-hostname",
        "--no-pager",
        "--quiet",
    ];
    tool(ctx, sink, "journalctl", &ctx.journalctl, &args)
}

fn units(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let list = |title: &str, args: &[&str]| {
        sink.text(title);
        tool(ctx, sink, "systemctl", &ctx.systemctl, args)
    };
    let enabled = list(
        "# enabled units",
        &[
            "list-unit-files",
            "--state=enabled,enabled-runtime",
            "--no-legend",
            "--no-pager",
        ],
    );
    let timers = list("# timers", &["list-timers", "--all", "--no-pager"]);
    enabled.and(timers)
}

/// Every pid under `/proc`, ascending.
fn pids(ctx: &Ctx) -> Result<Vec<u32>, String> {
    let dir = ctx.root.join("proc");
    let mut v: Vec<u32> = named(&dir, fs::read_dir(&dir))?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    v.sort_unstable();
    Ok(v)
}

fn processes_with_lineage(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let pin = ctx.pins.maps().join(maps::TASK_LINEAGE);
    // The map outlives the daemon, so tags show after it died too.
    let map = match open_pin(&pin) {
        Ok(m) => Some(TaskStorageMap::new(m)),
        Err(e) => {
            sink.note(&format!("no lineage tags: opening {}: {e}", pin.display()));
            None
        }
    };
    processes(ctx, sink, &|pid| {
        let Some(map) = &map else { return Ok(None) };
        lineage_of(map, pid).map_err(|e| e.to_string())
    })
}

/// `BPF_OBJ_GET` with `BPF_F_RDONLY`. aya opens a pin read-write, which this
/// command does not need and self-protection reports or refuses.
fn open_pin(path: &Path) -> io::Result<MapData> {
    #[repr(C)]
    struct ObjGetAttr {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }
    const BPF_OBJ_GET: libc::c_long = 7;
    const BPF_F_RDONLY: u32 = 1 << 3;
    // The plain "no such file" when the sensor has never run.
    fs::symlink_metadata(path)?;
    let name = CString::new(path.as_os_str().as_bytes())?;
    let attr = ObjGetAttr {
        pathname: name.as_ptr() as u64,
        bpf_fd: 0,
        file_flags: BPF_F_RDONLY,
    };
    // SAFETY: `attr` and the path it points at live for the call, and the
    // size passed is the struct's.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET,
            &raw const attr,
            size_of::<ObjGetAttr>() as u32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new fd nobody else owns; an fd fits in an i32.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    MapData::from_fd(fd).map_err(io::Error::other)
}

/// A process that has ended meanwhile has none.
fn lineage_of(map: &TaskStorageMap, pid: u32) -> io::Result<Option<TaskLineage>> {
    // SAFETY: plain syscall; a valid return is a new fd nobody else owns.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.cast_signed(), 0) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ESRCH) => Ok(None),
            _ => Err(e),
        };
    }
    // SAFETY: as above; an fd fits in an i32.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    map.get(fd.as_raw_fd())
}

/// One row per process. `environ` is never opened.
fn processes(
    ctx: &Ctx,
    sink: &Sink,
    lineage: &dyn Fn(u32) -> Result<Option<TaskLineage>, String>,
) -> Result<(), String> {
    let boot_s: i64 = read_small(&ctx.root.join("proc/stat"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
        })
        .unwrap_or(0);
    for pid in pids(ctx)? {
        let dir = ctx.root.join(format!("proc/{pid}"));
        // Gone since the listing.
        let Ok(stat) = read_small(&dir.join("stat")) else {
            continue;
        };
        // The name is in parentheses and may hold any byte, `)` included.
        let Some((head, tail)) = stat.rsplit_once(')') else {
            continue;
        };
        let comm = head.split_once('(').map_or("", |(_, c)| c);
        let fields: Vec<&str> = tail.split_whitespace().collect();
        let field = |n: usize| fields.get(n - 3).copied();
        let started = field(22)
            .and_then(|t| t.parse::<u64>().ok())
            .and_then(|t| i64::try_from(t.saturating_mul(ns_per_tick()) / 1_000_000_000).ok())
            .and_then(|s| Timestamp::from_second(boot_s.saturating_add(s)).ok());
        let uid = read_small(&dir.join("status")).ok().and_then(|s| {
            let l = s.lines().find_map(|l| l.strip_prefix("Uid:"))?;
            l.split_whitespace().next()?.parse::<u32>().ok()
        });
        let exe = fs::read_link(dir.join("exe")).ok();
        let tags = lineage(pid).unwrap_or_else(|e| {
            sink.note(&format!("lineage of pid {pid}: {e}"));
            None
        });
        let row = json!({
            "pid": pid,
            "ppid": field(4).and_then(|p| p.parse::<u32>().ok()),
            "uid": uid,
            "state": field(3),
            "started": started.map(|t| t.to_string()),
            "comm": comm,
            "exe": exe.map(|p| p.to_string_lossy().into_owned()),
            "args": arguments(&dir),
            "lineage": tags.map(|l| lineage_json(&l)),
        });
        if !sink.row(row) {
            break;
        }
    }
    Ok(())
}

/// The argument vector, masked before it is cut: half a secret would no
/// longer look like one.
fn arguments(dir: &Path) -> Vec<String> {
    let raw = read_small(&dir.join("cmdline")).unwrap_or_default();
    // A kernel thread has none.
    if raw.is_empty() {
        return Vec::new();
    }
    let args: Vec<String> = raw
        .trim_end_matches('\0')
        .split('\0')
        .map(str::to_owned)
        .collect();
    let mut cut = raw.len() as u64 >= FILE_CAP;
    let mut left = ARGS_CAP;
    let mut out = Vec::new();
    for a in redact::redact_args(&args) {
        let kept: String = a.chars().take(left).collect();
        cut |= kept.len() < a.len();
        left -= kept.chars().count();
        out.push(kept);
        if left == 0 {
            break;
        }
    }
    if cut {
        out.push("[cut]".to_owned());
    }
    out
}

fn lineage_json(l: &TaskLineage) -> Value {
    let session =
        |s: SessionRef| (s.root_tgid != 0).then(|| format!("{}:{}", s.root_tgid, s.root_start_ns));
    json!({
        "tags": Tag::from_bits(l.tags),
        "orphan_of": (l.orphan_of != 0).then_some(l.orphan_of),
        "parent_at_fork": l.parent_tgid_at_fork,
        "agent_session": session(l.agent_session),
        "pkg_session": session(l.pkg_session),
        "web_session": session(l.web_session),
    })
}

/// Which processes hold each socket inode.
fn socket_owners(ctx: &Ctx, sink: &Sink) -> Result<BTreeMap<u64, Vec<Value>>, String> {
    let mut owners: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
    let mut denied = 0;
    for pid in pids(ctx)? {
        let dir = ctx.root.join(format!("proc/{pid}"));
        let fds = match fs::read_dir(dir.join("fd")) {
            Ok(d) => d,
            Err(e) => {
                denied += u32::from(e.kind() == ErrorKind::PermissionDenied);
                continue;
            }
        };
        let mut inodes: Vec<u64> = fds
            .filter_map(|e| {
                let link = fs::read_link(e.ok()?.path()).ok()?;
                let inode = link.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
                inode.parse().ok()
            })
            .collect();
        if inodes.is_empty() {
            continue;
        }
        inodes.sort_unstable();
        inodes.dedup();
        let comm = read_small(&dir.join("comm")).unwrap_or_default();
        let owner = json!({ "pid": pid, "comm": comm.trim_end_matches('\n') });
        for i in inodes {
            owners.entry(i).or_default().push(owner.clone());
        }
    }
    if denied > 0 {
        sink.note(&format!(
            "the open files of {denied} processes could not be read, so owners are missing"
        ));
    }
    Ok(owners)
}

/// Listening and established TCP and UDP sockets.
fn sockets(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    sink.note("only this network namespace; sockets inside containers are not listed");
    let owners = socket_owners(ctx, sink)?;
    let mut read = 0;
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        let path = ctx.root.join("proc/net").join(proto);
        let file = match File::open(&path) {
            Ok(f) => f,
            // No IPv6 on this host.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                sink.note(&format!("reading {}: {e}", path.display()));
                continue;
            }
        };
        read += 1;
        for line in BufReader::new(file).lines().skip(1) {
            let line = named(&path, line)?;
            let f: Vec<&str> = line.split_whitespace().collect();
            let [_, local, remote, state, _, _, _, uid, _, inode, ..] = f[..] else {
                continue;
            };
            let state = match (state, proto.starts_with("udp")) {
                ("01", _) => "established",
                ("0A", false) => "listen",
                ("07", true) => "bound",
                _ => continue,
            };
            let inode = inode.parse::<u64>().unwrap_or(0);
            let more = sink.row(json!({
                "proto": proto,
                "state": state,
                "local": socket_address(local),
                "remote": socket_address(remote),
                "uid": uid.parse::<u32>().ok(),
                "inode": inode,
                "owners": owners.get(&inode).cloned().unwrap_or_default(),
            }));
            if !more {
                return Ok(());
            }
        }
    }
    if read == 0 {
        return Err("no socket table could be read".to_owned());
    }
    Ok(())
}

/// `0100007F:1F90`: each 32-bit word of the address in host byte order,
/// the port as a number.
fn socket_address(s: &str) -> Option<String> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::new();
    for word in addr.as_bytes().chunks(8) {
        let word = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
        bytes.extend(word.to_ne_bytes());
    }
    let ip = match <[u8; 4]>::try_from(&bytes[..]) {
        Ok(v4) => Ipv4Addr::from(v4).into(),
        Err(_) => Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..]).ok()?).into(),
    };
    Some(SocketAddr::new(ip, port).to_string())
}

/// `event.action` of every event that can be an alert. The store indexes
/// this, not `event.kind`.
const ALERT_ACTIONS: &[&str] = &[
    "policy_match",
    "sigma_match",
    "web_burst",
    "launch_guard",
    "self_protection",
    "egress_match",
    "file_change",
    "av_match",
    "av_hit",
    "av_quarantine",
    "av_restore",
    "av_purge",
    "kill_lineage",
    "freeze_lineage",
    "thaw_lineage",
    "isolate_host",
    "release_host",
];

/// The alerts of the window, oldest first; the newest are kept.
fn alerts(ctx: &Ctx, sink: &Sink) -> Result<(), String> {
    let reader = StoreReader::from_config(&ctx.cfg).map_err(|e| e.to_string())?;
    let mut unread = 0;
    let stats = reader
        .scan(ctx.since, ctx.until, ALERT_ACTIONS, &mut |row| {
            let Ok(v) = serde_json::from_str::<Value>(row) else {
                unread += 1;
                return;
            };
            // An allow rule's match is stored as an alert and is not one.
            let allow = serde_json::from_str::<Event>(row).is_ok_and(|e| !forward::wanted(&e));
            if v["event"]["kind"] == "alert" && !allow {
                sink.row(v);
            }
        })
        .map_err(|e| e.to_string())?;
    if unread > 0 {
        sink.note(&format!("{unread} stored events do not parse"));
    }
    for e in stats.days.iter().filter_map(|d| d.error.as_ref()) {
        sink.note(e);
    }
    Ok(())
}
