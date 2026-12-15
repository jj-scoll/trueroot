//! The YARA-X engine. The only file that names a `yara_x` item.
//!
//! Read in `yara-x-1.24.0/src` (not recalled):
//! - `Compiler::new_namespace(&str)` then `Compiler::add_source(&str)` puts
//!   the rules of that source in the namespace (`compiler/mod.rs:795`, `:628`);
//!   `Compiler::build()` gives `Rules` (`:825`).
//! - `Scanner::scan(&[u8])` scans a slice in place (`scanner/mod.rs:342`,
//!   `ScannedData::Slice`); `use_mmap` only concerns `scan_file` (`:295`),
//!   which this file never calls, so a scan here never maps a file.
//! - `Scanner::set_timeout(Duration)` (`:214`) rounds up to whole seconds
//!   and, on the first scan with a timeout, starts one heartbeat thread for
//!   the process (`scanner/context.rs:688`). A scan past it returns
//!   `ScanError::Timeout`.
//! - `ScanResults::matching_rules()` yields `Rule`s with `identifier()`,
//!   `namespace()` and `metadata()`, an iterator of `(&str, MetaValue)`
//!   (`models.rs:34`, `:39`, `:44`, `:194`). Private rules are left out.
//! - `Rules::iter()` yields every rule in compile order (`compiler/rules.rs:502`).

use std::collections::HashMap;
use std::time::Duration;

/// What a match is reported with. A scan result names rules by their index
/// in [`Engine::rules`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMeta {
    pub identifier: String,
    pub namespace: String,
    pub author: Option<String>,
    pub license: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanOutcome {
    Clean,
    /// Indices into [`Engine::rules`], ascending.
    Match(Vec<u32>),
    Timeout,
    Error(String),
}

pub struct Engine {
    rules: yara_x::Rules,
    meta: Vec<RuleMeta>,
    /// (namespace, identifier) to index in `meta`.
    index: HashMap<(String, String), u32>,
}

/// The marker every test rule looks for. Never EICAR, never a real sample.
pub const TEST_MARKER: &str = "TRUEROOT-AV-TEST-MARKER";

impl Engine {
    /// Compiles `sources`, each `(namespace, text)`. The error is the
    /// compiler's message, which quotes the source: show it to the operator
    /// who supplied the file, never write it to an event or the daemon log.
    pub fn compile(sources: &[(String, String)]) -> Result<Engine, String> {
        let mut compiler = yara_x::Compiler::new();
        for (namespace, text) in sources {
            compiler.new_namespace(namespace);
            compiler
                .add_source(text.as_str())
                .map_err(|e| e.to_string())?;
        }
        let rules = compiler.build();
        let mut meta = Vec::new();
        let mut index = HashMap::new();
        for r in rules.iter() {
            let text = |key: &str| {
                r.metadata().find_map(|(k, v)| match v {
                    yara_x::MetaValue::String(s) if k == key => Some(s.to_owned()),
                    _ => None,
                })
            };
            let m = RuleMeta {
                identifier: r.identifier().to_owned(),
                namespace: r.namespace().to_owned(),
                author: text("author"),
                license: text("license"),
            };
            let i = u32::try_from(meta.len()).map_err(|_| "too many rules".to_owned())?;
            index.insert((m.namespace.clone(), m.identifier.clone()), i);
            meta.push(m);
        }
        Ok(Engine { rules, meta, index })
    }

    pub fn rules(&self) -> &[RuleMeta] {
        &self.meta
    }

    /// Scans `data` in place. `timeout` is rounded up to whole seconds.
    pub fn scan(&self, data: &[u8], timeout: Duration) -> ScanOutcome {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(timeout);
        match scanner.scan(data) {
            Ok(results) => {
                let mut hits: Vec<u32> = results
                    .matching_rules()
                    .filter_map(|r| {
                        self.index
                            .get(&(r.namespace().to_owned(), r.identifier().to_owned()))
                            .copied()
                    })
                    .collect();
                if hits.is_empty() {
                    ScanOutcome::Clean
                } else {
                    hits.sort_unstable();
                    ScanOutcome::Match(hits)
                }
            }
            Err(yara_x::ScanError::Timeout) => ScanOutcome::Timeout,
            Err(e) => ScanOutcome::Error(e.to_string()),
        }
    }
}

/// `trueroot scan-worker --self-test`: one rule, one buffer with the marker
/// and one without.
pub fn self_test() -> Result<(), String> {
    let rule = format!("rule t {{ strings: $a = \"{TEST_MARKER}\" condition: $a }}");
    let engine = Engine::compile(&[("selftest".to_owned(), rule)])?;
    let timeout = Duration::from_secs(10);
    let with = format!("xx{TEST_MARKER}xx");
    match engine.scan(with.as_bytes(), timeout) {
        ScanOutcome::Match(hits) if hits == [0] => {}
        other => return Err(format!("marker buffer: {other:?}")),
    }
    match engine.scan(b"nothing to see", timeout) {
        ScanOutcome::Clean => Ok(()),
        other => Err(format!("clean buffer: {other:?}")),
    }
}
