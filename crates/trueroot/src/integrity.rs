//! Hook-site integrity (item 8 E-user): what the kernel's own views say
//! about the functions a rootkit hooks to blind a BPF sensor.
//!
//! The parsers here are pure: each takes the text of one kernel view
//! (`enabled_functions`, `kprobes/list`), a reader over one too large to
//! hold (`/proc/kallsyms`) or the names under the livepatch tree, and
//! never opens a file itself. [`assess`]
//! turns one set of views into checks, each `clean`, `finding` or
//! `unknown` (its view was unreadable: never read as clean), and into
//! tamper when a view is filtered.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use trueroot_events::{IntegrityCheck, IntegrityCoverage, Tamper};

use crate::btf;
use crate::clock::Clock;

/// Kernel functions on the path from a BPF program to its consumer: a hook
/// on one of them can suppress or alter what the sensor sees. An entry
/// that ends in `*` matches by prefix, any other by exact name.
pub const WATCH: &[&str] = &[
    "bpf_trace_run*",
    "trace_call_bpf",
    "___bpf_prog_run",
    "__bpf_prog_enter*",
    "__bpf_prog_exit*",
    "bpf_iter_run_prog",
    "bpf_seq_write",
    "bpf_seq_printf",
    "bpf_ringbuf_*",
    "bpf_map_lookup_elem",
    "bpf_map_update_elem",
    "array_map_update_elem",
    "perf_event_output",
    "perf_trace_run_bpf_submit",
    "__x64_sys_bpf",
    "__ia32_sys_bpf",
    "__arm64_sys_bpf",
];

/// Whether `func` is on the [`WATCH`] list.
pub fn watched(func: &str) -> bool {
    WATCH.iter().any(|w| match w.strip_suffix('*') {
        Some(prefix) => func.starts_with(prefix),
        None => func == *w,
    })
}

/// One traced function and who traces it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtraceEntry {
    pub func: String,
    /// The callback the function is redirected to (`bpf_trampoline_…`,
    /// `function_trace_call`, a module's thunk), `kprobe` for a kprobe, or
    /// `unknown` when the listing names none.
    pub owner: String,
    /// The module a `[module]` in the entry names.
    pub module: Option<String>,
}

/// `sym+0x0/0x61` or `sym+0x0` to `sym`.
fn symbol_of(text: &str) -> &str {
    let token = text.split_ascii_whitespace().next().unwrap_or("");
    token.split_once("+0x").map_or(token, |(sym, _)| sym)
}

/// The last `[module]` in `text`.
fn module_of(text: &str) -> Option<String> {
    let open = text.rfind('[')?;
    let rest = &text[open + 1..];
    let name = &rest[..rest.find(']')?];
    (!name.is_empty()).then(|| name.to_owned())
}

/// Parses tracefs `enabled_functions`. A line that does not start with
/// whitespace starts an entry: its first token is the function, and its
/// owner is the `(callback)` after `tramp:` or, without one, a
/// ` ->callback` token. A `direct-->X` or `direct(jmp)-->X` continuation
/// line (a BPF trampoline or another direct caller) sets the owner to `X`.
pub fn parse_enabled_functions(text: &str) -> Vec<FtraceEntry> {
    let mut out: Vec<FtraceEntry> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with(|c: char| c.is_ascii_whitespace()) {
            let Some(entry) = out.last_mut() else {
                continue;
            };
            let cont = line.trim_start();
            if cont.starts_with("direct")
                && let Some((_, target)) = cont.split_once("-->")
            {
                entry.owner = symbol_of(target).to_owned();
            }
            if let Some(module) = module_of(cont) {
                entry.module = Some(module);
            }
            continue;
        }
        let func = line.split_ascii_whitespace().next().unwrap_or("");
        let callback = line
            .split_once("tramp:")
            .and_then(|(_, tramp)| tramp.split_once('('))
            .map(|(_, callback)| callback)
            .or_else(|| line.split_once(" ->").map(|(_, callback)| callback));
        out.push(FtraceEntry {
            func: func.to_owned(),
            owner: callback
                .map(symbol_of)
                .filter(|owner| !owner.is_empty())
                .unwrap_or("unknown")
                .to_owned(),
            module: module_of(line),
        });
    }
    out
}

/// Parses debugfs `kprobes/list` (`<addr>  <k|r>  <symbol>+0x<off> …`).
/// Each probe's `func` is its symbol and its `owner` is `kprobe`: the list
/// does not say who registered it.
pub fn parse_kprobes(text: &str) -> Vec<FtraceEntry> {
    text.lines()
        .filter_map(|line| {
            let func = symbol_of(line.split_ascii_whitespace().nth(2)?);
            (!func.is_empty()).then(|| FtraceEntry {
                func: func.to_owned(),
                owner: "kprobe".to_owned(),
                module: None,
            })
        })
        .collect()
}

/// The functions under a livepatch, from the `<func>,<sympos>` directory
/// names of `/sys/kernel/livepatch/<patch>/<object>/`.
pub fn livepatched(entries: &[String]) -> BTreeSet<String> {
    entries
        .iter()
        .map(|e| e.split_once(',').map_or(e.as_str(), |(func, _)| func))
        .filter(|func| !func.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The longest kallsyms line that is read as one: the kernel's symbol
/// names end at `KSYM_NAME_LEN` (512). A longer line names no symbol.
const KALLSYMS_LINE_MAX: usize = 4096;

/// Of `wanted`, the names a `/proc/kallsyms` view lists as the kernel's
/// own: a line's third field, cut at the first `.` (so `add_taint.cold`
/// and `f.isra.0` count as `add_taint` and `f`), module lines left out.
/// Addresses are not read, so a view with every address zeroed
/// (`kptr_restrict`) gives the same set.
///
/// The view is read a line at a time and never held: a RHEL 9 kernel's is
/// 12 MB and 279,000 lines, and holding it and a set of its names cost the
/// daemon over 20 MB at every run, the first of them at start.
pub fn kallsyms_listed(
    mut view: impl BufRead,
    wanted: &BTreeSet<String>,
) -> io::Result<BTreeSet<String>> {
    let mut listed = BTreeSet::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let limit = KALLSYMS_LINE_MAX as u64;
        if view.by_ref().take(limit).read_until(b'\n', &mut line)? == 0 {
            return Ok(listed);
        }
        if line.len() == KALLSYMS_LINE_MAX && line.last() != Some(&b'\n') {
            view.skip_until(b'\n')?;
            continue;
        }
        let mut f = line
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let (Some(_addr), Some(_kind), Some(sym), None) = (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let name = sym.split(|&b| b == b'.').next().unwrap_or(sym);
        if let Some(name) = str::from_utf8(name).ok().and_then(|n| wanted.get(n)) {
            listed.insert(name.clone());
        }
    }
}

/// The kallsyms sentinel: of the kernel BTF's function names, those a
/// rootkit's keyword filter on `/proc/kallsyms` would hide.
pub fn sentinel_names<'a>(funcs: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
    funcs
        .filter(|f| {
            ["hook", "taint", "kallsyms_lookup_name"]
                .iter()
                .any(|k| f.contains(k))
        })
        .map(str::to_owned)
        .collect()
}

/// The kernel views of one run, each `None` when it could not be read.
#[derive(Clone, Debug, Default)]
pub struct Inputs {
    /// tracefs `enabled_functions`.
    pub enabled_functions: Option<String>,
    /// debugfs `kprobes/list`; `None` also while debugfs is not mounted.
    pub kprobes: Option<String>,
    /// The `<func>,<sympos>` names under `/sys/kernel/livepatch/*/*/`;
    /// `None` on a kernel without livepatch.
    pub livepatch: Option<Vec<String>>,
    /// The sentinel names `/proc/kallsyms` lists ([`kallsyms_listed`]).
    pub kallsyms: Option<BTreeSet<String>>,
    /// `/proc/sys/net/core/bpf_jit_enable`.
    pub jit_enable: Option<String>,
}

/// One run's verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntegrityReport {
    pub checks: Vec<IntegrityCheck>,
    pub tamper: Vec<Tamper>,
}

fn check(name: &str, state: &str, detail: impl Into<String>) -> IntegrityCheck {
    IntegrityCheck {
        name: name.to_owned(),
        state: state.to_owned(),
        detail: detail.into(),
    }
}

/// Assesses one set of views. `sites` are the functions the daemon's own
/// trampolines are attached to (they must be in `enabled_functions`);
/// `sentinel` is [`sentinel_names`] of the kernel's BTF (they must be in
/// kallsyms). The checks, in order:
///
/// - `watch_list`: a `finding` naming each traced or kprobed [`WATCH`]
///   function and its owner. A legitimate tracer produces it, so it is
///   never tamper. A livepatched function is named and is not a finding.
/// - `self_sentinel`: a `finding` and [`Tamper::TraceViewFiltered`] when a
///   site is missing from the listing.
/// - `kallsyms_sentinel`: a `finding` and [`Tamper::SymbolViewFiltered`]
///   when a sentinel name is missing from kallsyms.
/// - `kprobes`: whether the kprobe list was readable (its findings are in
///   `watch_list`).
/// - `interpreter`: a `finding` while the BPF JIT is off.
pub fn assess(inp: &Inputs, sites: &[String], sentinel: &BTreeSet<String>) -> IntegrityReport {
    let mut r = IntegrityReport::default();
    let enabled = inp
        .enabled_functions
        .as_deref()
        .map(parse_enabled_functions);
    let kprobes = inp.kprobes.as_deref().map(parse_kprobes);

    let patched = livepatched(inp.livepatch.as_deref().unwrap_or_default());
    let mut found = Vec::new();
    let mut downgraded = BTreeSet::new();
    for e in enabled.iter().chain(&kprobes).flatten() {
        if !watched(&e.func) {
            continue;
        }
        if patched.contains(&e.func) {
            downgraded.insert(e.func.as_str());
            continue;
        }
        found.push(match &e.module {
            Some(module) => format!("{} by {} [{module}]", e.func, e.owner),
            None => format!("{} by {}", e.func, e.owner),
        });
    }
    let mut detail = found.join("; ");
    if !downgraded.is_empty() {
        if !detail.is_empty() {
            detail.push_str("; ");
        }
        detail.push_str("livepatched: ");
        detail.push_str(&downgraded.into_iter().collect::<Vec<_>>().join(", "));
    }
    r.checks.push(if !found.is_empty() {
        check("watch_list", "finding", detail)
    } else if enabled.is_none() {
        check("watch_list", "unknown", "enabled_functions is unreadable")
    } else {
        check("watch_list", "clean", detail)
    });

    r.checks.push(match &enabled {
        _ if sites.is_empty() => check(
            "self_sentinel",
            "unknown",
            "no trampoline site of the daemon's own to look for",
        ),
        None => check(
            "self_sentinel",
            "unknown",
            "enabled_functions is unreadable",
        ),
        Some(entries) => {
            let listed: HashSet<&str> = entries.iter().map(|e| e.func.as_str()).collect();
            let missing: Vec<&str> = sites
                .iter()
                .map(String::as_str)
                .filter(|site| !listed.contains(site))
                .collect();
            if missing.is_empty() {
                check("self_sentinel", "clean", "")
            } else {
                r.tamper.push(Tamper::TraceViewFiltered);
                check(
                    "self_sentinel",
                    "finding",
                    format!(
                        "{} of {} attached sites not in enabled_functions: {}",
                        missing.len(),
                        sites.len(),
                        missing.join(", ")
                    ),
                )
            }
        }
    });

    r.checks.push(match &inp.kallsyms {
        None => check("kallsyms_sentinel", "unknown", "kallsyms is unreadable"),
        _ if sentinel.is_empty() => check(
            "kallsyms_sentinel",
            "unknown",
            "no sentinel function names (kernel BTF unreadable)",
        ),
        Some(listed) => {
            let missing: Vec<&str> = sentinel
                .iter()
                .filter(|name| !listed.contains(*name))
                .map(String::as_str)
                .collect();
            if missing.is_empty() {
                check("kallsyms_sentinel", "clean", "")
            } else {
                r.tamper.push(Tamper::SymbolViewFiltered);
                let first: Vec<&str> = missing.iter().copied().take(5).collect();
                check(
                    "kallsyms_sentinel",
                    "finding",
                    format!(
                        "{} of {} BTF functions not in kallsyms: {}",
                        missing.len(),
                        sentinel.len(),
                        first.join(", ")
                    ),
                )
            }
        }
    });

    r.checks.push(match &kprobes {
        None => check(
            "kprobes",
            "unknown",
            "kprobes/list is unreadable (debugfs not mounted?)",
        ),
        Some(_) => check("kprobes", "clean", ""),
    });

    r.checks
        .push(match inp.jit_enable.as_deref().map(str::trim) {
            None => check("interpreter", "unknown", "bpf_jit_enable is unreadable"),
            // 2 is the JIT with its debug output on.
            Some("1" | "2") => check("interpreter", "clean", ""),
            Some(_) => check(
                "interpreter",
                "finding",
                "BPF interpreter in use: one hook on ___bpf_prog_run blinds every program",
            ),
        });
    r
}

/// Reads the views under `root` (`/` in production). tracefs is read at
/// `sys/kernel/tracing`, else where debugfs shows it. The livepatch list
/// is empty on a kernel with livepatch and no patch, `None` without
/// livepatch. Of kallsyms, only which `sentinel` names it lists is kept.
pub fn read_inputs(root: &Path, sentinel: &BTreeSet<String>) -> Inputs {
    let read = |rel: &str| fs::read_to_string(root.join(rel)).ok();
    let dirs = |dir: &Path| -> Vec<PathBuf> {
        fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect()
    };
    let livepatch = root.join("sys/kernel/livepatch");
    Inputs {
        enabled_functions: read("sys/kernel/tracing/enabled_functions")
            .or_else(|| read("sys/kernel/debug/tracing/enabled_functions")),
        kprobes: read("sys/kernel/debug/kprobes/list"),
        livepatch: livepatch.is_dir().then(|| {
            dirs(&livepatch)
                .iter()
                .flat_map(|patch| dirs(patch))
                .flat_map(|object| dirs(&object))
                .filter_map(|func| Some(func.file_name()?.to_str()?.to_owned()))
                .collect()
        }),
        kallsyms: File::open(root.join("proc/kallsyms"))
            .and_then(|f| kallsyms_listed(BufReader::new(f), sentinel))
            .ok(),
        jit_enable: read("proc/sys/net/core/bpf_jit_enable"),
    }
}

/// The latest run and when it finished; `None` until the first one has.
pub type Latest = Arc<Mutex<Option<(Timestamp, IntegrityReport)>>>;

/// `status.json` `integrity` and this tick's tamper, from the latest run.
pub fn latest(l: &Latest) -> (Option<IntegrityCoverage>, Vec<Tamper>) {
    match &*l.lock().unwrap_or_else(PoisonError::into_inner) {
        Some((at, r)) => (
            Some(IntegrityCoverage {
                checked_at: *at,
                checks: r.checks.clone(),
            }),
            r.tamper.clone(),
        ),
        None => (None, Vec::new()),
    }
}

/// Starts the integrity thread: one run at once and one every `interval`
/// until `stop`, off the heartbeat thread (a run reads all of kallsyms,
/// a line at a time).
/// `sentinel` is the loader's, from the kernel BTF it read; without a load
/// it is read here, once, from the kernel's real BTF whatever `root` is.
/// Without BTF it is empty and `kallsyms_sentinel` is `unknown`.
pub fn spawn(
    root: PathBuf,
    sites: Vec<String>,
    sentinel: Option<BTreeSet<String>>,
    interval: Duration,
    clock: Arc<dyn Clock>,
    stop: &'static AtomicBool,
) -> (Latest, JoinHandle<()>) {
    let latest = Latest::default();
    let out = latest.clone();
    let handle = thread::spawn(move || {
        let sentinel = sentinel.unwrap_or_else(|| {
            btf::kernel_btf()
                .map(|b| sentinel_names(b.func_names()))
                .unwrap_or_default()
        });
        let mut shown = IntegrityReport::default();
        while !stop.load(Ordering::Relaxed) {
            let report = assess(&read_inputs(&root, &sentinel), &sites, &sentinel);
            if report != shown {
                for c in report.checks.iter().filter(|c| c.state == "finding") {
                    log::warn!("hook-site integrity: {}: {}", c.name, c.detail);
                }
                shown.clone_from(&report);
            }
            *out.lock().unwrap_or_else(PoisonError::into_inner) = Some((clock.now_utc(), report));
            let next = Instant::now() + interval;
            while !stop.load(Ordering::Relaxed) && Instant::now() < next {
                sleep(Duration::from_millis(100));
            }
        }
    });
    (latest, handle)
}
