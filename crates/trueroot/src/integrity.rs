//! Hook-site integrity (item 8 E-user): what the kernel's own views say
//! about the functions a rootkit hooks to blind a BPF sensor.
//!
//! The parsers here are pure: each takes the text of one kernel view
//! (`enabled_functions`, `kprobes/list`, `/proc/kallsyms`) or the names
//! under the livepatch tree, and never reads a file itself.

use std::collections::{BTreeSet, HashSet};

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

/// The kernel's own symbol names in a `/proc/kallsyms` text: the third
/// field, cut at the first `.` (so `add_taint.cold` and `f.isra.0` count
/// as `add_taint` and `f`), module lines left out. Addresses are not
/// read, so a view with every address zeroed (`kptr_restrict`) gives the
/// same set.
pub fn kallsyms_names(text: &str) -> HashSet<&str> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_ascii_whitespace();
            let (_addr, _kind, sym) = (f.next()?, f.next()?, f.next()?);
            if f.next().is_some() {
                return None;
            }
            Some(sym.split_once('.').map_or(sym, |(name, _)| name))
        })
        .collect()
}
