//! `trueroot sigs list | add | remove`: the antivirus rule store. The
//! running daemon notices a change by itself and reloads.

use std::io;
use std::path::Path;

use super::{EXIT_ERROR, EXIT_PERMISSION, sanitize};
use crate::av::rules::{BUNDLED_NAMESPACE, RuleError, RuleStore};
use crate::config::Config;

/// `sigs`: a rule file that does not compile, a bad name or licence.
pub const EXIT_BAD_RULES: u8 = 2;

fn io_exit(e: &io::Error) -> u8 {
    eprintln!("trueroot: {e}");
    if e.kind() == io::ErrorKind::PermissionDenied {
        EXIT_PERMISSION
    } else {
        EXIT_ERROR
    }
}

fn rule_exit(e: &RuleError) -> u8 {
    match e {
        RuleError::Io(e) => io_exit(e),
        // The compiler's message quotes the file the operator just named.
        e => {
            eprintln!("trueroot: {e}");
            EXIT_BAD_RULES
        }
    }
}

pub fn list(cfg: &Config) -> u8 {
    let store = match RuleStore::load(&cfg.sigs_dir()) {
        Ok(s) => s,
        Err(e) => return io_exit(&e),
    };
    println!("rules epoch {}", store.epoch());
    println!("{BUNDLED_NAMESPACE}  MIT  (built in)");
    for s in store.list() {
        println!(
            "{}  {}  sha256:{}  imported {}  from {}",
            sanitize(&s.name),
            sanitize(&s.license),
            sanitize(&s.sha256),
            s.imported_at,
            sanitize(&s.origin),
        );
    }
    0
}

pub fn add(cfg: &Config, path: &Path, licence: &str) -> u8 {
    let mut store = match RuleStore::open(&cfg.sigs_dir()) {
        Ok(s) => s,
        Err(e) => return io_exit(&e),
    };
    match store.add(path, licence) {
        Ok(s) => {
            println!(
                "added {} (rules epoch {})",
                sanitize(&s.name),
                store.epoch()
            );
            0
        }
        Err(e) => rule_exit(&e),
    }
}

pub fn remove(cfg: &Config, name: &str) -> u8 {
    let mut store = match RuleStore::open(&cfg.sigs_dir()) {
        Ok(s) => s,
        Err(e) => return io_exit(&e),
    };
    match store.remove(name) {
        Ok(()) => {
            println!("removed {} (rules epoch {})", sanitize(name), store.epoch());
            0
        }
        Err(e) => rule_exit(&e),
    }
}
