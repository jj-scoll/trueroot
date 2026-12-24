//! A watched file that is written more often than the settle time.

use super::*;

/// How often the busy file is touched: far below the settle time.
const TOUCH_EVERY: Duration = Duration::from_millis(100);
/// A busy file is judged after five settle times, ten seconds here.
const JUDGED_WITHIN: Duration = Duration::from_secs(20);

/// Opens for writing and closes; writes nothing.
fn touch(path: &str) -> Result<()> {
    fs::OpenOptions::new()
        .append(true)
        .open(path)
        .map(drop)
        .with_context(|| format!("opening {path}"))
}

/// A file is changed, kept busy, and put back before it was ever quiet: the
/// change is reported while the file is busy, once.
pub(super) fn is_still_judged(ctx: &Ctx) -> Result<()> {
    clean()?;
    let other = put("r/other", b"one\n")?;
    let busy = put("r/busy", b"one\n")?;
    // The default settle time: 200 ms would leave quiet gaps on a slow leg.
    let d = begin(ctx, NO_RESCAN, &capture_watch())?;

    fs::write(&busy, b"changed\n")?;
    let (began, mut last) = (Instant::now(), Instant::now());
    let mut widest = Duration::ZERO;
    let mut other_done = false;
    while began.elapsed() < JUDGED_WITHIN {
        touch(&busy)?;
        widest = widest.max(last.elapsed());
        last = Instant::now();
        if !other_done && began.elapsed() > Duration::from_secs(5) {
            fs::write(&other, b"changed\n")?;
            other_done = true;
        }
        sleep(TOUCH_EVERY);
    }
    let during = ctx.events_matching(hooked(&busy));
    let quiet_one = ctx.events_matching(hooked(&other));
    println!(
        "widest gap {widest:?}; while busy: {:?}; the other file: {:?}",
        during.iter().map(summary).collect::<Vec<_>>(),
        quiet_one.iter().map(summary).collect::<Vec<_>>(),
    );
    ensure!(
        widest < Duration::from_millis(1900),
        "not a busy file: it was left alone for {widest:?}"
    );
    ensure!(quiet_one.len() == 1, "the other file waited, or came twice");
    ensure!(
        during.len() == 1,
        "{} changes reported in {JUDGED_WITHIN:?} of a busy file, want 1",
        during.len()
    );
    let changed = hash_of(&during[0]).context("no hash")?.to_owned();
    ensure!(
        hash_of(&quiet_one[0]) == Some(changed.as_str()),
        "not the hash of the changed content: {}",
        summary(&during[0])
    );

    // Put back, and left alone: that is seen as well.
    fs::write(&busy, b"one\n")?;
    let back = ctx
        .wait_event(
            |e| hooked(&busy)(e) && hash_of(e) != Some(changed.as_str()),
            settle(),
        )
        .context("putting it back was not reported")?;
    println!("put back: {}", summary(&back));
    stop(d)?;
    clean()
}

/// Only one inode is pending: the journal needs a line for it, however often
/// it is written, and the next start reads little back.
pub(super) fn journal_is_bounded(ctx: &Ctx) -> Result<()> {
    /// Hard stop: the disk image grows on the host too.
    const STOP: u64 = 8 << 20;
    const OK: u64 = 1 << 20;
    let journal = format!("{FIM_DIR}/journal.jsonl");
    let len = || fs::metadata(&journal).map_or(0, |m| m.len());

    clean()?;
    let busy = put("r/busy", b"one\n")?;
    let mut d = begin(ctx, NO_RESCAN, &capture_watch())?;
    let began = Instant::now();
    let (mut opens, mut peak) = (0u64, 0);
    while began.elapsed() < Duration::from_secs(20) && peak < STOP {
        // About 2,500 a second: the worker's queue does not overflow.
        for _ in 0..25 {
            touch(&busy)?;
            opens += 1;
        }
        peak = peak.max(len());
        sleep(Duration::from_millis(10));
    }
    println!(
        "{opens} opens in {:?}: at most {peak} bytes",
        began.elapsed()
    );
    ensure!(opens > 5_000, "only {opens} opens: not enough to tell");
    ensure!(
        peak > 0 && peak < OK,
        "the journal reached {peak} bytes for one pending file"
    );
    d.sigkill();
    let (d, _) = start(ctx, NO_RESCAN)?;
    stop(d)?;
    clean()
}
