//! ECS JSON-lines sink: one event per line in size-capped chunk files
//! `events-YYYY-MM-DD.N.jsonl`.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use jiff::civil::Date;
use trueroot_events::Event;

use crate::clock::{Clock, RetentionClock, day_of};
use crate::config::EcsLimits;
use crate::ecs_chunks::{Chunk, ChunkKey, chunk_name, list_chunks, plan_sweep};
use crate::pipeline::EventSink;
use crate::store::is_telemetry;
use crate::token_bucket::TokenBucket;

/// Writes events as `\n`-terminated JSON lines to any writer, keeping the
/// stream parseable after a failed write.
///
/// `write_all` on an append-only file can write a prefix and then fail
/// (ENOSPC, EIO, EDQUOT). The next line must not be glued onto that
/// fragment, or two events become one unparseable line; so after any error
/// the next call starts with a `\n`, which ends the fragment on its own
/// line (a reader skips it; the following line parses).
pub struct JsonLines<W: Write> {
    out: W,
    after_error: bool,
}

impl<W: Write> JsonLines<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            after_error: false,
        }
    }

    pub fn get_ref(&self) -> &W {
        &self.out
    }

    pub fn replace(&mut self, out: W) {
        self.out = out;
        self.after_error = false;
    }

    pub fn write_event(&mut self, event: &Event) -> io::Result<()> {
        self.write_line(&encode_line(event)?)
    }

    /// Writes one already-encoded line (see [`encode_line`]) with a single
    /// `write_all`, preceded by `\n` if the previous write failed.
    pub fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        let r = if self.after_error {
            let mut buf = Vec::with_capacity(line.len() + 1);
            buf.push(b'\n');
            buf.extend_from_slice(line);
            self.out.write_all(&buf)
        } else {
            self.out.write_all(line)
        };
        self.after_error = r.is_err();
        r
    }
}

/// `event` as one `\n`-terminated JSON line.
pub fn encode_line(event: &Event) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(event).map_err(io::Error::other)?;
    line.push(b'\n');
    Ok(line)
}

/// Live view of the ECS sink for the status file. Task-owned counters are
/// plain relaxed atomics: they are read for display only.
#[derive(Default, Debug)]
pub struct EcsStats {
    /// A chunk is open and writes reach it.
    pub open: AtomicBool,
    /// Set by the most recent write that ended in ENOSPC/EDQUOT (also a
    /// rotation that could not open the next chunk), cleared only by a
    /// successful write.
    pub last_write_full: AtomicBool,
    /// Total size of all chunks in the directory, as of the last sweep plus
    /// what has been written since.
    pub bytes: AtomicU64,
    pub chunks_deleted: AtomicU64,
    pub dropped_rate: AtomicU64,
    pub dropped_full: AtomicU64,
    pub dropped_closed: AtomicU64,
    /// Lines that the queue in front of the sink had no room for, because a
    /// write was stuck or the sink too slow (see
    /// [`crate::sink_queue::QueuedSink`]).
    pub dropped_queue: AtomicU64,
    /// Coverage events lost the same way; in no other counter.
    pub dropped_coverage: AtomicU64,
    pub write_errors: AtomicU64,
    /// The queue filled up faster than the sink writes, and events have been
    /// dropped since. Cleared once half of it is written, or all of it when
    /// the sink may not hold the pipeline back any more.
    pub behind: AtomicBool,
    /// When the write under way began. `None` between writes, and for a sink
    /// without a queue.
    pub writing_since: Mutex<Option<Instant>>,
    /// Secrets masked in the lines written; see [`EcsSink::redacting`].
    pub redacted: AtomicU64,
    /// Why the sink is closed, when it is.
    pub error: Mutex<Option<String>>,
}

struct OpenChunk {
    key: ChunkKey,
    out: JsonLines<File>,
    bytes: u64,
}

/// Appends events to size-capped chunk files under one directory.
///
/// Chunks are named `events-YYYY-MM-DD.N.jsonl` (see [`crate::ecs_chunks`]).
/// The day comes from [`Clock::now_utc`] at write time, not from the event's
/// own `@timestamp`. A new chunk starts when the UTC day changes (the day's
/// highest chunk is resumed if it has room, so a clock set back does not
/// scatter files) or when the line would push the open chunk past
/// `chunk_bytes`; a single line larger than a chunk is still written whole.
/// After every rotation, and at construction, chunks older than the
/// retention window are deleted, then the oldest others until the total fits
/// `max_bytes`. The open chunk is never deleted, so the total can exceed the
/// cap by up to one chunk. In the first hour after a start or a clock step no
/// chunk is old (see [`RetentionClock`]), so the first write `sweep_every`
/// after the last sweep looks for old chunks again.
///
/// Each event is a single `write_all` of one `\n`-terminated JSON line to an
/// `O_APPEND` file (see [`JsonLines`] for what a failed write does to the
/// next line).
///
/// **Ownership and mode.** The log is root-only: files are created `0600`,
/// owned by the daemon's euid with its egid; there is deliberately no reader
/// group (no config key for one), so the log is not readable by unprivileged
/// users or by whatever group a directory is setgid to. An existing chunk
/// is accepted only if it is a regular file owned by the daemon's euid, and
/// is `fchmod`ed to `0600`. It is opened `O_NOFOLLOW | O_NONBLOCK`, so a
/// symlink or a FIFO planted at a chunk's name is an error, not a redirect or
/// a hang. The directory is prepared with `secure::ensure_unlisted_dir`, which refuses
/// a symlink or a directory owned by someone else.
///
/// **Closed state.** [`EcsSink::new`] never fails. If the directory or a
/// chunk cannot be opened the sink is closed (`stats().open == false`,
/// `stats().error` says why) and its writes return `Ok` without writing,
/// counting each non-coverage line in `dropped_closed`. A write retries the
/// open at most every `reopen_every`.
///
/// **Limits.** Telemetry (exec/exit) is rate limited by a token bucket;
/// alerts and coverage bypass it (the forward feed selects alerts instead;
/// see [`EcsSink::with_filters`]). When a write fails with ENOSPC/EDQUOT the
/// sink deletes the oldest chunks past the cap (at most one pass per
/// `full_sweep_every`), rotating the open chunk away if it is all that is
/// left, and retries. The same applies when opening a chunk fails with
/// ENOSPC/EDQUOT, at rotation (the open chunk stays open) and at startup or
/// reopen (the sink is still closed if nothing evictable remains). A line that still cannot be written is counted
/// (`dropped_full`). Every counted drop returns `Ok`; coverage events are
/// never counted in a drop counter.
pub struct EcsSink {
    dir: PathBuf,
    owner: u32,
    clock: Arc<dyn Clock>,
    limits: EcsLimits,
    stats: Arc<EcsStats>,
    cur: Option<OpenChunk>,
    bucket: TokenBucket,
    last_reopen: Option<Instant>,
    last_full_sweep: Option<Instant>,
    last_sweep: Instant,
    ages: RetentionClock,
    /// Test hook: `(kind, once)`; see [`EcsSink::inject_write_error_for_test`].
    inject: Option<(io::ErrorKind, bool)>,
    /// Test hook for chunk opens: see [`EcsSink::inject_open_error_for_test`].
    inject_open: Option<(io::ErrorKind, bool)>,
    /// The last close reason that was logged, so a failing reopen is logged
    /// once per distinct error rather than every `reopen_every`.
    logged_close: Option<String>,
    /// See [`EcsSink::with_filters`].
    keep: EventFilter,
    rate_limited: EventFilter,
    /// See [`EcsSink::redacting`].
    redact: bool,
}

/// Selects events by content; see [`EcsSink::with_filters`].
pub type EventFilter = fn(&Event) -> bool;

fn is_full(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
}

fn injected_error(kind: io::ErrorKind) -> io::Error {
    if kind == io::ErrorKind::StorageFull {
        io::Error::from_raw_os_error(libc::ENOSPC)
    } else {
        io::Error::from(kind)
    }
}

fn today(clock: &dyn Clock) -> Date {
    day_of(clock.now_utc())
}

/// Opens (creating if needed) the chunk file for appending; returns it with
/// its current size.
pub(crate) fn open_chunk(dir: &Path, key: ChunkKey) -> io::Result<(File, u64)> {
    let path = dir.join(chunk_name(key));
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    let md = f.metadata()?;
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if !md.file_type().is_file() || md.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a regular file owned by uid {euid}; refusing to use it",
                path.display()
            ),
        ));
    }
    if md.mode() & 0o7777 != 0o600 {
        f.set_permissions(Permissions::from_mode(0o600))?;
    }
    Ok((f, md.len()))
}

impl EcsSink {
    /// Prepares `dir` (owned by `owner`), sweeps what is already there, and
    /// opens today's (UTC) highest chunk, or the next one if it is full.
    /// Never fails; see the closed state above.
    pub fn new(dir: &Path, owner: u32, clock: Arc<dyn Clock>, limits: EcsLimits) -> Self {
        Self::new_inner(dir, owner, clock, limits, None)
    }

    /// Test hook: like [`EcsSink::new`], but the startup chunk open fails
    /// with `kind` first (`StorageFull` maps to `ENOSPC`); with `once` only
    /// the first open fails, otherwise every open does until cleared by
    /// [`EcsSink::inject_open_error_for_test`]. No effect unless called.
    #[doc(hidden)]
    pub fn new_with_open_error_for_test(
        dir: &Path,
        owner: u32,
        clock: Arc<dyn Clock>,
        limits: EcsLimits,
        kind: io::ErrorKind,
        once: bool,
    ) -> Self {
        Self::new_inner(dir, owner, clock, limits, Some((kind, once)))
    }

    fn new_inner(
        dir: &Path,
        owner: u32,
        clock: Arc<dyn Clock>,
        limits: EcsLimits,
        inject_open: Option<(io::ErrorKind, bool)>,
    ) -> Self {
        let now = Instant::now();
        let mut sink = Self {
            dir: dir.to_owned(),
            owner,
            ages: RetentionClock::new(clock.clone(), "ECS sink"),
            clock,
            bucket: TokenBucket::new(limits.rate_bytes_per_s, limits.burst_bytes, now),
            limits,
            stats: Arc::new(EcsStats::default()),
            cur: None,
            last_reopen: Some(now),
            last_full_sweep: None,
            last_sweep: now,
            inject: None,
            inject_open,
            logged_close: None,
            keep: |_| true,
            rate_limited: is_telemetry,
            redact: false,
        };
        sink.open_dir();
        sink
    }

    /// Prepares the directory, opens today's chunk and sweeps; closes the
    /// sink on failure.
    fn open_dir(&mut self) {
        if let Err(e) = crate::secure::ensure_unlisted_dir(&self.dir, self.owner) {
            self.close(format!("preparing {}: {e}", self.dir.display()));
            return;
        }
        let day = today(&*self.clock);
        let key = self.resume_key(day);
        self.open_key(key);
        self.sweep(self.limits.max_bytes);
    }

    /// Test hook: while `Some`, every file write fails with `kind`
    /// (`StorageFull` maps to `ENOSPC`); `None` clears it. No effect unless
    /// called.
    #[doc(hidden)]
    pub fn inject_write_error_for_test(&mut self, kind: Option<io::ErrorKind>) {
        self.inject = kind.map(|k| (k, false));
    }

    /// Test hook: the next file write fails with `kind`, then it clears.
    #[doc(hidden)]
    pub fn inject_write_error_once_for_test(&mut self, kind: io::ErrorKind) {
        self.inject = Some((kind, true));
    }

    /// Test hook: while `Some`, every chunk open fails with `kind`
    /// (`StorageFull` maps to `ENOSPC`); `None` clears it. No effect unless
    /// called.
    #[doc(hidden)]
    pub fn inject_open_error_for_test(&mut self, kind: Option<io::ErrorKind>) {
        self.inject_open = kind.map(|k| (k, false));
    }

    /// Test hook: the next chunk open fails with `kind`, then it clears.
    #[doc(hidden)]
    pub fn inject_open_error_once_for_test(&mut self, kind: io::ErrorKind) {
        self.inject_open = Some((kind, true));
    }

    pub fn stats(&self) -> Arc<EcsStats> {
        self.stats.clone()
    }

    /// Writes only events `keep` accepts; an event it rejects is neither
    /// written nor counted, even while the sink is closed. The rate limit
    /// applies to events `rate_limited` selects instead of exec/exit. The
    /// defaults (no call) keep everything and limit exec/exit.
    pub fn with_filters(mut self, keep: EventFilter, rate_limited: EventFilter) -> Self {
        self.keep = keep;
        self.rate_limited = rate_limited;
        self
    }

    /// Masks the secrets [`crate::redact`] recognises before a line is
    /// written, for a directory whose content leaves the host.
    pub fn redacting(mut self) -> Self {
        self.redact = true;
        self
    }

    fn close(&mut self, why: String) {
        if self.logged_close.as_deref() != Some(&why) {
            log::error!("ECS sink closed: {why}");
            self.logged_close = Some(why.clone());
        }
        self.cur = None;
        self.stats.open.store(false, Ordering::Relaxed);
        *self.stats.error.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
    }

    /// The chunk to append to for `day`: its highest if that has room, else
    /// the one after it, else `.0`. A listing failure is not fatal: start at
    /// `.0` (appending, never truncating).
    fn resume_key(&self, day: Date) -> ChunkKey {
        let chunks = match list_chunks(&self.dir) {
            Ok(c) => c,
            Err(e) => {
                log::warn!("listing {}: {e}", self.dir.display());
                return ChunkKey { day, n: 0 };
            }
        };
        match chunks
            .iter()
            .filter(|c| c.key.day == day && c.key.n >= 0)
            .max_by_key(|c| c.key.n)
        {
            None => ChunkKey { day, n: 0 },
            Some(c) if c.bytes < self.limits.chunk_bytes => c.key,
            Some(c) => ChunkKey {
                day,
                n: c.key.n + 1,
            },
        }
    }

    /// Opens `key` as the current chunk, or closes the sink. An
    /// ENOSPC/EDQUOT open evicts first (see [`EcsSink::evict_for_open`]); any
    /// other error closes at once.
    fn open_key(&mut self, key: ChunkKey) {
        let r = match self.try_open(key) {
            Ok(()) => return,
            Err(e) => self.evict_for_open(key, Instant::now(), e),
        };
        if let Err(e) = r {
            let what = if is_full(&e) {
                "storage full, opening chunk"
            } else {
                "opening chunk"
            };
            self.close(format!("{what}: {e}"));
        }
    }

    /// Opens `key` as the current chunk; on error the current chunk is left
    /// as it was.
    fn try_open(&mut self, key: ChunkKey) -> io::Result<()> {
        let injected = match self.inject_open {
            Some((kind, once)) => {
                if once {
                    self.inject_open = None;
                }
                Some(kind)
            }
            None => None,
        };
        let r = match injected {
            Some(kind) => Err(injected_error(kind)),
            None => open_chunk(&self.dir, key),
        };
        match r {
            Ok((f, bytes)) => {
                self.cur = Some(OpenChunk {
                    key,
                    out: JsonLines::new(f),
                    bytes,
                });
                self.stats.open.store(true, Ordering::Relaxed);
                *self.stats.error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                if self.logged_close.take().is_some() {
                    log::info!("ECS sink reopened: {}", self.dir.display());
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Switches to `key` for a rotation. If the open fails with
    /// ENOSPC/EDQUOT the current chunk stays open and the open is retried
    /// after evicting (see [`EcsSink::evict_for_open`]). Returns the last
    /// open error if it never succeeds; the caller decides between "full" and
    /// "closed".
    fn rotate_to(&mut self, key: ChunkKey, now: Instant) -> io::Result<()> {
        match self.try_open(key) {
            Ok(()) => Ok(()),
            Err(e) => self.evict_for_open(key, now, e),
        }
    }

    /// `err` is why opening `key` failed. If it is ENOSPC/EDQUOT then, at most
    /// once per `full_sweep_every`, the oldest chunks are deleted one by one,
    /// retrying the open after each. Never deletes `key` or the currently
    /// open chunk, and only chunk-pattern files are candidates. Returns
    /// `Ok` once the open succeeds, else the last open error.
    fn evict_for_open(
        &mut self,
        key: ChunkKey,
        now: Instant,
        mut err: io::Error,
    ) -> io::Result<()> {
        let may_sweep = self
            .last_full_sweep
            .is_none_or(|t| now.saturating_duration_since(t) >= self.limits.full_sweep_every);
        if !is_full(&err) || !may_sweep {
            return Err(err);
        }
        self.last_full_sweep = Some(now);
        let open = self.cur.as_ref().map(|c| c.key);
        let Ok(chunks) = list_chunks(&self.dir) else {
            return Err(err);
        };
        for victim in chunks
            .iter()
            .filter(|c| c.key != key && Some(c.key) != open)
        {
            if self.delete_chunk(&victim.path, "storage full").is_err() {
                return Err(err);
            }
            match self.try_open(key) {
                Ok(()) => return Ok(()),
                Err(e) if is_full(&e) => err = e,
                Err(e) => return Err(e),
            }
        }
        Err(err)
    }

    /// Deletes one chunk, logged and counted. One that is already gone is
    /// `Ok`; a failure is logged.
    fn delete_chunk(&self, path: &Path, why: &str) -> io::Result<()> {
        match fs::remove_file(path) {
            Ok(()) => {
                log::info!("ECS sink: deleted {}: {why}", path.display());
                self.stats.chunks_deleted.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                log::warn!("deleting {}: {e}", path.display());
                Err(e)
            }
        }
    }

    /// Deletes expired chunks and what is over `max_bytes` (never the open
    /// one) and refreshes `stats.bytes`. A listing failure skips the sweep.
    fn sweep(&mut self, max_bytes: u64) {
        self.last_sweep = Instant::now();
        let Some(cur) = &self.cur else { return };
        let chunks = match list_chunks(&self.dir) {
            Ok(c) => c,
            Err(e) => {
                log::warn!("sweeping {}: {e}", self.dir.display());
                return;
            }
        };
        let retention_days = self.limits.retention_days;
        let expired = self.ages.expired(retention_days);
        let plan = plan_sweep(&chunks, cur.key, &expired, max_bytes);
        let mut total: u64 = chunks.iter().map(|c| c.bytes).sum();
        for key in plan {
            let Some(Chunk { path, bytes, .. }) = chunks.iter().find(|c| c.key == key) else {
                continue;
            };
            let why = if expired(key.day) {
                format!("older than {retention_days} days")
            } else {
                format!("over the limit of {max_bytes} bytes")
            };
            if self.delete_chunk(path, &why).is_ok() {
                total -= bytes;
            }
        }
        self.stats.bytes.store(total, Ordering::Relaxed);
    }

    /// Counts one drop of `counter` and logs the first and every 1024th.
    fn note_drop(&self, counter: &AtomicU64, why: &str) {
        let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
        if n == 1 || n.is_multiple_of(1024) {
            log::warn!("ECS sink dropped line ({why}); {n} so far");
        }
    }

    /// One `write_all` of `line` to the open chunk. Afterwards `cur.bytes`
    /// matches the file: a failed write may still have put a prefix on disk.
    fn attempt(&mut self, line: &[u8]) -> io::Result<()> {
        let injected = match self.inject {
            Some((kind, once)) => {
                if once {
                    self.inject = None;
                }
                Some(kind)
            }
            None => None,
        };
        let cur = self
            .cur
            .as_mut()
            .ok_or_else(|| io::Error::other("ECS sink is closed"))?;
        let r = match injected {
            Some(kind) => Err(injected_error(kind)),
            None => cur.out.write_line(line),
        };
        match &r {
            Ok(()) => cur.bytes += line.len() as u64,
            Err(_) => {
                if let Ok(md) = cur.out.get_ref().metadata() {
                    cur.bytes = md.len();
                }
            }
        }
        r
    }

    /// Re-derives `stats.bytes` from the directory.
    fn refresh_bytes(&self) {
        if let Ok(chunks) = list_chunks(&self.dir) {
            let total: u64 = chunks.iter().map(|c| c.bytes).sum();
            self.stats.bytes.store(total, Ordering::Relaxed);
        }
    }

    /// Counts a line dropped because the sink is closed (never coverage).
    fn note_closed_drop(&self, coverage: bool) {
        if !coverage {
            self.note_drop(&self.stats.dropped_closed, "sink closed");
        }
    }

    /// Frees space after ENOSPC/EDQUOT and retries `line`: deletes the oldest
    /// chunks one by one, then rotates the open chunk away. `Ok` means the
    /// line landed.
    fn recover_full(&mut self, line: &[u8]) -> io::Result<()> {
        let mut last = io::Error::from_raw_os_error(libc::ENOSPC);
        let Some(open) = self.cur.as_ref().map(|c| c.key) else {
            return Err(last);
        };
        // One listing, sorted oldest first; the open chunk is never a victim.
        let Ok(chunks) = list_chunks(&self.dir) else {
            return Err(last);
        };
        for victim in chunks.iter().filter(|c| c.key != open) {
            if self.delete_chunk(&victim.path, "storage full").is_err() {
                return Err(last);
            }
            match self.attempt(line) {
                Ok(()) => return Ok(()),
                Err(e) if is_full(&e) => last = e,
                Err(e) => return Err(e),
            }
        }
        // Only the open chunk is left: start the next one and drop the old.
        let Some(cur) = &self.cur else {
            return Err(last);
        };
        if cur.bytes == 0 {
            return Err(last);
        }
        let old = cur.key;
        let new = ChunkKey {
            day: old.day,
            n: old.n + 1,
        };
        match open_chunk(&self.dir, new) {
            Ok((f, bytes)) => {
                self.cur = Some(OpenChunk {
                    key: new,
                    out: JsonLines::new(f),
                    bytes,
                });
                let _ = self.delete_chunk(&self.dir.join(chunk_name(old)), "storage full");
            }
            Err(e) => {
                log::warn!("rotating after ENOSPC: {e}");
                return Err(last);
            }
        }
        self.attempt(line)
    }

    /// Writes one line. Order: event filter (not counted), closed sink
    /// (reopen attempt or counted drop), rate limit, rotation, write, ENOSPC
    /// recovery. A filtered event, a closed sink or a counted drop returns
    /// `Ok`.
    pub fn write(&mut self, event: &Event) -> io::Result<()> {
        if !(self.keep)(event) {
            return Ok(());
        }
        let mut redacted = 0;
        let line = if self.redact {
            let mut masked = event.clone();
            redacted = crate::redact::event(&mut masked);
            encode_line(&masked)?
        } else {
            encode_line(event)?
        };
        let coverage = event.event.action == "coverage";
        let now = Instant::now();

        if self.cur.is_none() {
            let due = self
                .last_reopen
                .is_none_or(|t| now.saturating_duration_since(t) >= self.limits.reopen_every);
            if due {
                self.last_reopen = Some(now);
                self.open_dir();
            }
            if self.cur.is_none() {
                self.note_closed_drop(coverage);
                return Ok(());
            }
        }

        if (self.rate_limited)(event) && !self.bucket.take(line.len() as u64, now) {
            self.note_drop(&self.stats.dropped_rate, "rate limit");
            return Ok(());
        }

        let day = self.ages.today();
        let Some(cur) = &self.cur else {
            return Ok(());
        };
        let next = if day != cur.key.day {
            Some(self.resume_key(day))
        } else if cur.bytes > 0 && cur.bytes + line.len() as u64 > self.limits.chunk_bytes {
            Some(ChunkKey {
                day,
                n: cur.key.n + 1,
            })
        } else {
            None
        };
        if let Some(key) = next {
            match self.rotate_to(key, now) {
                Ok(()) => self.sweep(self.limits.max_bytes),
                Err(e) if is_full(&e) => {
                    // The old chunk stays open; the feed is full, not closed.
                    self.refresh_bytes();
                    self.stats.last_write_full.store(true, Ordering::Relaxed);
                    if !coverage {
                        self.note_drop(&self.stats.dropped_full, "storage full");
                    }
                    return Ok(());
                }
                Err(e) => {
                    self.close(format!("opening chunk: {e}"));
                    self.last_reopen = Some(now);
                    self.note_closed_drop(coverage);
                    return Ok(());
                }
            }
        } else if now.saturating_duration_since(self.last_sweep) >= self.limits.sweep_every {
            // For age only: the size limit is kept at rotation.
            self.sweep(u64::MAX);
        }

        let err = match self.attempt(&line) {
            Ok(()) => {
                self.stats.last_write_full.store(false, Ordering::Relaxed);
                self.stats
                    .bytes
                    .fetch_add(line.len() as u64, Ordering::Relaxed);
                self.stats.redacted.fetch_add(redacted, Ordering::Relaxed);
                return Ok(());
            }
            Err(e) => e,
        };

        if is_full(&err) {
            let may_sweep = self
                .last_full_sweep
                .is_none_or(|t| now.saturating_duration_since(t) >= self.limits.full_sweep_every);
            let r = if may_sweep {
                self.last_full_sweep = Some(now);
                let r = self.recover_full(&line);
                self.refresh_bytes();
                r
            } else {
                Err(err)
            };
            match r {
                Ok(()) => {
                    self.stats.last_write_full.store(false, Ordering::Relaxed);
                    self.stats.redacted.fetch_add(redacted, Ordering::Relaxed);
                }
                Err(e) if is_full(&e) => {
                    self.stats.last_write_full.store(true, Ordering::Relaxed);
                    if !coverage {
                        self.note_drop(&self.stats.dropped_full, "storage full");
                    }
                }
                Err(e) => self.write_error(&e, coverage),
            }
        } else {
            self.write_error(&err, coverage);
        }
        Ok(())
    }

    fn write_error(&self, e: &io::Error, coverage: bool) {
        if !coverage {
            self.note_drop(&self.stats.write_errors, &format!("write error: {e}"));
        }
    }
}

impl EventSink for EcsSink {
    fn write(&mut self, event: &Event) -> io::Result<()> {
        EcsSink::write(self, event)
    }
}
