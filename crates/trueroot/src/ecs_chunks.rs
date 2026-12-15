//! Chunk naming and retention planning for the ECS JSON-lines feed.
//!
//! A day's feed is split into numbered chunks `events-YYYY-MM-DD.N.jsonl` so a
//! size cap can drop whole files instead of rewriting one. The pre-chunking
//! name `events-YYYY-MM-DD.jsonl` is still recognised and sorts as chunk `-1`
//! of its day, so upgrades age out old files without special cases.
//!
//! Everything here is a pure function of names, sizes and dates except
//! [`list_chunks`], which only reads directory metadata.

use std::io;
use std::path::{Path, PathBuf};

use jiff::ToSpan;
use jiff::civil::Date;

const PREFIX: &str = "events-";
const SUFFIX: &str = ".jsonl";

/// Identity and sort order of a chunk: day first, then `n` numerically
/// (`.10` after `.9`). The legacy single-file-per-day name is `n = -1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkKey {
    pub day: Date,
    pub n: i64,
}

/// A chunk file found on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub key: ChunkKey,
    pub path: PathBuf,
    pub bytes: u64,
}

/// File name for a new chunk. Legacy names (`n < 0`) are never created.
pub fn chunk_name(key: ChunkKey) -> String {
    assert!(key.n >= 0, "legacy chunk names are never created");
    format!("{PREFIX}{}.{}{SUFFIX}", key.day, key.n)
}

/// Parse a chunk or legacy file name; anything else (including zero-padded or
/// signed indices and trailing suffixes such as `.tmp`) is `None`.
pub fn parse_chunk_name(name: &str) -> Option<ChunkKey> {
    let mid = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    let (day_str, n) = match mid.split_once('.') {
        None => (mid, -1),
        Some((day, digits)) => {
            let ok = !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && (digits == "0" || !digits.starts_with('0'));
            if !ok {
                return None;
            }
            (day, digits.parse::<i64>().ok()?)
        }
    };
    if day_str.len() != 10 {
        return None;
    }
    Some(ChunkKey {
        day: day_str.parse().ok()?,
        n,
    })
}

/// Chunks in `dir`, sorted by key. Only regular files with parsable names
/// count: symlinks, directories and foreign files are never considered, so a
/// sweep can never be steered at something that is not ours.
pub fn list_chunks(dir: &Path) -> io::Result<Vec<Chunk>> {
    let mut chunks = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Some(key) = entry.file_name().to_str().and_then(parse_chunk_name) else {
            continue;
        };
        let path = entry.path();
        // A file can vanish between readdir and stat; skip it.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        chunks.push(Chunk {
            key,
            path,
            bytes: meta.len(),
        });
    }
    chunks.sort_by_key(|c| c.key);
    Ok(chunks)
}

/// Chunks to delete, oldest first: first every non-open chunk whose day is
/// before `today - retention_days`, then the oldest remaining non-open chunks
/// until the total of what remains is at most `max_bytes`. The open chunk is
/// never planned, even when it alone exceeds the cap. Future-dated chunks
/// (clock set back) are not aged out but are eligible for the cap pass.
pub fn plan_sweep(
    chunks: &[Chunk],
    open: ChunkKey,
    today: Date,
    retention_days: u32,
    max_bytes: u64,
) -> Vec<ChunkKey> {
    let cutoff = today.saturating_sub(i64::from(retention_days).days());
    let mut sorted: Vec<&Chunk> = chunks.iter().collect();
    sorted.sort_by_key(|c| c.key);

    let mut plan = Vec::new();
    let mut remaining: Vec<&Chunk> = Vec::new();
    for c in sorted {
        if c.key != open && c.key.day < cutoff {
            plan.push(c.key);
        } else {
            remaining.push(c);
        }
    }

    let mut total: u64 = remaining.iter().map(|c| c.bytes).sum();
    for c in remaining {
        if total <= max_bytes {
            break;
        }
        if c.key == open {
            continue;
        }
        plan.push(c.key);
        total -= c.bytes;
    }
    plan
}

/// The oldest chunk that is not the open one, if any.
pub fn oldest_evictable(chunks: &[Chunk], open: ChunkKey) -> Option<ChunkKey> {
    chunks.iter().map(|c| c.key).filter(|k| *k != open).min()
}
