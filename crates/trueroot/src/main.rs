use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use trueroot::config::{self, Config};
use trueroot::response::sock::Command;
use trueroot::{cli, daemon, watchdog};

// Not the static build's libc malloc: under the daemon's churn it fragments.
// In a 42-minute soak (300 execs/s plus an apt reinstall every 5 min) its
// RssAnon grew 4 -> 497 MB while the live bytes stayed at 54-76 MB; jemalloc
// held 155-184 MB. SQLite calls `malloc` itself, so jemalloc is built without
// a symbol prefix (Cargo.toml) and replaces that as well.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const STATUS_EXIT: &str = "\
Exit codes:
  0   daemon alive at tier T2 with a fresh heartbeat
      (with --expect-tier: at that tier or better)
  1   daemon alive but below T2 (with --expect-tier: below that tier, or before
      its first heartbeat), or its heartbeat is older than heartbeat_timeout_s,
      or the policy asked for last is not in force, or the canary has not
      come back for 10 rounds in a row, or a part that is turned on is not
      working (an imported antivirus rule set whose file is gone counts), or
      work of the daemon is stuck, or a directory that the catalogue looks in
      does not answer
  3   daemon not running (no status file, or its pid is dead)
  70  other error (unreadable or corrupt status file)
  77  permission denied reading the status file";

const COVERAGE_EXIT: &str = "\
Exit codes:
  0   a coverage event was printed
  4   no data: the store does not exist or holds no coverage event
  70  other error (corrupt store)
  77  permission denied: the store is root-only, run with sudo";

const EXPLAIN_EXIT: &str = "\
Exit codes:
  0   event explained
  2   malformed event id (not a UUID v7)
  4   no data: unknown id, or the store does not exist
  70  other error (corrupt store)
  77  permission denied: the store is root-only, run with sudo";

const BUNDLE_EXIT: &str = "\
Secrets are masked by pattern, which can miss one: look through a bundle
before sharing it.

Exit codes:
  0   written, with every section complete
  1   written, but a section failed, ran out of time or is incomplete: cut to
      its size limit, or something could not be read (see manifest.json)
  2   --since is not a duration
  70  the output exists, or writing it failed and left it empty
  77  permission denied creating the output";

const PLAN_EXIT: &str = "\
Exit codes:
  0   replayed, and all of these hold (whatever the replay would deny):
      - at least two coverage reports span the window, all at tier T2,
        with no gap and no degraded store, none with tamper or with a
        failed hook of a deny rule's class, and no rise in a counter that
        can stand for a lost match (kernel_drops policy_match, seq_gap,
        scratch_miss, tgid_map_full, argv_truncated, exec_skipped;
        userspace_drops alerts, and telemetry less
        detection.unevaluated);
      - each report lists the signature of every deny rule of the policy:
        the policy then in force had a rule with the same tags or decoy
        paths, suffix_only and except_openers, on a class with the same
        hooks and suffixes, and the same id, paths, names and exclusions
        for every class (with the same [web] roots and policy version);
      - every stored record was read and placed in the policy;
      - every except_openers entry names a file today, and wherever one
        could change an answer, the recorded opener is the file its
        executable's path names today;
      - every file of a deny rule's class was watched for the whole
        window: none was replaced, made or renamed into the class after
        an apply of the policy that did not find it, by the list the daemon
        writes at each apply, all of them fit the kernel map, and every
        directory that a wildcard searches could be read.
      Not checked, so exit 0 does not cover them: a file that came and
      went between two applies or got its old inode number back or was
      made between a boot and the daemon's start, one that did not fit
      the kernel map and is gone, one on a file system mounted below a
      directory of a class, one outside that a link in such a directory
      leads to,
      what an except_openers name resolved to then, the
      daemon's own files, the second hook or second name (link, rename)
      of an operation, of which a record holds one, a catalogue change
      in the window (it changes who is tagged, so earlier opens left no
      record), files below the kernel's directory walk bound
      (dir_walk_truncated, not counted), and an inode in two classes
      neither of which had a deny rule then
  1   replayed, but one of those does not hold (the output says which);
      also the result of any change to any class or to [web] roots a
      class uses, and on a store written before coverage reports carried
      these signatures or the daemon wrote that list
  2   the candidate policy is invalid, or --since is not a duration
  4   no data: the store does not exist
  70  other error (corrupt store)
  77  permission denied: the store is root-only, run with sudo";

#[derive(Parser)]
#[command(name = "trueroot", version = trueroot::VERSION, about = "Lineage-aware Linux desktop EDR")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent in the foreground (systemd runs this).
    Daemon {
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
        /// VM tests only: load a program the verifier rejects for this hook.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, value_parser = clap::builder::PossibleValuesParser::new(trueroot::loader::TEST_REJECT_HOOKS))]
        test_reject_program: Option<String>,
        /// VM tests only: the ring-buffer reader sleeps this long before it
        /// drains, so the kernel counts drops.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, default_value_t = 0)]
        test_pause_consumer_ms: u64,
        /// VM tests only: the decoder sleeps this long before its first
        /// record, so the pipeline queue fills while the ring is still read.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, default_value_t = 0)]
        test_pause_decoder_ms: u64,
        /// VM tests only: the main loop stops for good this long after it
        /// began, and nothing else does.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, default_value_t = 0)]
        test_hang_main_loop_after_s: u64,
        /// VM tests only: the daemon waits this long before it attaches each
        /// program of the core and lsm groups.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, default_value_t = 0)]
        test_slow_attach_ms: u64,
        /// VM tests only: exec and exit records are swallowed in the decoder,
        /// no loss counted, standing in for kernel-side blinding (item 8 D).
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_blind_exec: bool,
        /// VM tests only: the fork program is not attached, as if the kernel
        /// skipped every run of it.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_no_fork_program: bool,
        /// VM tests only: the exec program is not attached, as if the kernel
        /// skipped every run of it.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_no_exec_program: bool,
        /// VM tests only: the inherit-only program and its twin are not
        /// attached.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_no_inherit_program: bool,
        /// VM tests only: a few seconds after start, allocate memory until
        /// the cgroup's OOM killer ends the daemon. Never use outside a
        /// memory-limited test unit.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_alloc_balloon: bool,
        /// VM tests only: the detection thread sleeps this long per exec
        /// event, so its queue overflows and `dropped_input` is counted.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, default_value_t = 0)]
        test_sigma_delay_ms: u64,
        /// VM tests only: the scanner crashes its worker on a file that
        /// starts with the test crash marker.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_av_crash_marker: bool,
        /// VM tests only: treat this optional offset or LSM argument global
        /// as if the kernel lacked it.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, value_name = "GLOBAL")]
        test_unresolve_offset: Option<String>,
        /// VM tests only: the launch guard is told `page_offset_base` could
        /// not be read.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_withhold_page_offset: bool,
        /// VM tests only: the launch guard reads the direct-map base from
        /// the wrong kernel variable, so its self-test fails.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_corrupt_page_offset: bool,
        /// VM tests only: the kernel check says `affected`, whatever the
        /// kernel.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true)]
        test_affected_kernel: bool,
        /// VM tests only: stands in for the boot id.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, value_name = "ID")]
        test_boot_id: Option<String>,
        /// VM tests only: a second program on `bprm_check_security`,
        /// attached before or after trueroot's.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, value_parser = ["before", "after"])]
        test_extra_bprm: Option<String>,
        /// VM tests only: the hook-site integrity checks read the kernel's
        /// views (`proc/kallsyms`, `sys/kernel/tracing/enabled_functions`,
        /// ...) under this directory instead of `/`.
        #[cfg(feature = "vm-tests")]
        #[arg(long, hide = true, value_name = "DIR")]
        test_integrity_root: Option<PathBuf>,
    },
    /// Unpin trueroot's links if the daemon is dead and its heartbeat stale;
    /// report and resume a daemon that is frozen.
    Watchdog {
        /// Run one pass and exit (the systemd timer's mode; the only mode).
        #[arg(long, required = true)]
        once: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Show the running daemon's tier and counters.
    #[command(after_help = STATUS_EXIT)]
    Status {
        #[arg(long)]
        json: bool,
        /// Exit 0 at this tier or better, instead of only at T2.
        #[arg(long, value_name = "TIER")]
        expect_tier: Option<ExpectTier>,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Show the latest coverage report from the event store (needs root).
    #[command(after_help = COVERAGE_EXIT)]
    Coverage {
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Explain one event: its rule, lineage chain and tags (needs root).
    #[command(after_help = EXPLAIN_EXIT)]
    Explain {
        /// The event id (UUID v7), as in the ECS log's `event.id`.
        event_id: String,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Collect a support and triage bundle: agent and host facts, processes,
    /// sockets, units and recent alerts (needs root; reads only, sends
    /// nothing).
    #[command(after_help = BUNDLE_EXIT)]
    Bundle {
        /// The file to create, mode 0600; it must not exist. Default:
        /// `trueroot-bundle-<UTC time>.tar.gz` in the current directory.
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// How far back the alerts and the journal go: 90s, 15m, 4h or 7d.
        #[arg(long, default_value = "24h")]
        since: String,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Replay recorded policy matches against a policy and list what it
    /// would have denied (needs root; reads only).
    #[command(after_help = PLAN_EXIT)]
    Plan {
        /// How far back to replay: 90s, 15m, 4h or 7d.
        #[arg(long, default_value = "7d")]
        since: String,
        /// The candidate policy, evaluated as written. Without it: the
        /// policy in force, with every deny rule promoted to enforce.
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Validate or load a policy file.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// The boot assessment of configured enforcement.
    Enforce {
        #[command(subcommand)]
        cmd: EnforceCmd,
    },
    /// Add `bpf` to the kernel's LSM list (Ubuntu GRUB only; a dry run
    /// unless --apply). Prints the parameter to add by hand elsewhere.
    #[command(name = "enable-bpf-lsm", after_help = ENABLE_LSM_EXIT)]
    EnableBpfLsm {
        /// Write /etc/default/grub.d/99-trueroot-lsm.cfg and run update-grub.
        #[arg(long, conflicts_with = "revert")]
        apply: bool,
        /// Remove that file and run update-grub.
        #[arg(long)]
        revert: bool,
    },
    /// The launch guard's load-time self-test helper: the daemon runs it,
    /// the guard reads its argv; it exits at once.
    #[command(name = "guard-selftest", hide = true)]
    GuardSelftest {
        #[allow(dead_code)]
        marker: String,
    },
    /// The canary child (blinding detection, item 8 D): the daemon runs it
    /// every `canary_interval_s` and waits for its exec record; it exits at
    /// once, before any config read.
    #[command(name = "canary", hide = true)]
    Canary {
        #[allow(dead_code)]
        nonce: String,
    },
    /// Check a directory of Sigma rules.
    Sigma {
        #[command(subcommand)]
        cmd: SigmaCmd,
    },
    /// The antivirus scan worker; the daemon starts it.
    #[command(hide = true)]
    ScanWorker {
        /// Compile one rule, scan two buffers, print the result and exit.
        #[arg(long)]
        self_test: bool,
        /// The uid and gid to drop to when started as root.
        #[arg(long, default_value_t = 65534)]
        uid: u32,
        #[arg(long, default_value_t = 65534)]
        gid: u32,
    },
    /// Does what may never return; the daemon starts it.
    #[command(hide = true)]
    Helper {
        #[arg(long)]
        task: trueroot::helper::Task,
    },
    /// List, import or remove antivirus rule files.
    Sigs {
        #[command(subcommand)]
        cmd: SigsCmd,
    },
    /// List, add, restore or purge quarantined files.
    Quarantine {
        #[command(subcommand)]
        cmd: QuarantineCmd,
    },
    /// File integrity: findings, the watch set and the baseline.
    Fim {
        #[command(subcommand)]
        cmd: FimCmd,
    },
    /// Kill every process of an agent session.
    #[command(after_help = RESPONSE_EXIT)]
    KillLineage {
        /// The session id (`lineage.agent_session` of any member's event).
        #[arg(required_unless_present = "pid", conflicts_with = "pid")]
        session: Option<String>,
        /// The session of this process.
        #[arg(long)]
        pid: Option<u32>,
        /// Report what would be done; change nothing.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Freeze every process of an agent session.
    #[command(after_help = RESPONSE_EXIT)]
    Freeze {
        #[arg(required_unless_present = "pid", conflicts_with = "pid")]
        session: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        /// The lease: 90, 90s, 15m, 4h.
        #[arg(long = "for", value_name = "DURATION", value_parser = cli::response::parse_duration)]
        lease: Option<u64>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Thaw a frozen agent session.
    #[command(after_help = RESPONSE_EXIT)]
    Thaw {
        #[arg(required_unless_present = "pid", conflicts_with = "pid")]
        session: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Isolate the host from the network, renew the isolation or release it.
    #[command(after_help = RESPONSE_EXIT)]
    Isolate {
        /// The lease: 90, 90s, 15m, 4h.
        #[arg(long = "for", value_name = "DURATION", value_parser = cli::response::parse_duration)]
        lease: Option<u64>,
        /// Extend the running isolation.
        #[arg(long, conflicts_with_all = ["release", "dry_run"])]
        renew: bool,
        /// End the isolation.
        #[arg(long, conflicts_with_all = ["lease", "dry_run"])]
        release: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
}

const RESPONSE_EXIT: &str = "\
Exit codes:
  0   done (or, with response disabled or --dry-run, what would be done)
  1   refused (the reason is printed), or the action did not finish
  3   daemon not running
  70  other error
  77  permission denied: run as root";

const SIGMA_CHECK_EXIT: &str = "\
Exit codes:
  0   every rule file loaded, was skipped (not linux process_creation) or is
      unsupported
  2   a rule file failed, or the directory (or an ancestor) was refused
  70  other error";

#[derive(Subcommand)]
enum SigmaCmd {
    /// Load a rules directory as the daemon would, owned by the caller
    /// instead of root, and report each file and what the hook could
    /// express.
    #[command(after_help = SIGMA_CHECK_EXIT)]
    Check {
        dir: PathBuf,
        /// One JSON object instead of text.
        #[arg(long)]
        json: bool,
    },
}

const FIM_STATUS_EXIT: &str = "\
Exit codes:
  0   printed
  3   daemon not running
  70  other error
  77  permission denied reading the status file";

const FIM_FINDINGS_EXIT: &str = "\
Exit codes:
  0   printed (with --exit-code: and no finding is open)
  1   with --exit-code: a finding is open
  70  other error (unreadable baseline)
  77  permission denied: the baseline is root-only, run with sudo";

const FIM_ACCEPT_EXIT: &str = "\
Each finding is named by its event id, or one package transaction by its id.
There is no way to accept every finding at once.

Exit codes:
  0   accepted
  1   the daemon refused (the reason is printed)
  2   malformed event id, or not exactly one of: event ids, --txn,
      --rebuild-baseline-after-break
  3   daemon not running
  4   an id is not an open finding; nothing was accepted
  70  other error
  77  permission denied: run as root";

const FIM_CHECK_EXIT: &str = "\
Exit codes:
  0   the watch file is valid on this host
  2   it is not; the first error is on stderr as <file>: <error>
  70  other error (unreadable file)";

const FIM_APPLY_EXIT: &str = "\
Exit codes:
  0   applied: newly watched paths are adopted, paths no longer watched are forgotten
  1   the daemon refused (the reason is printed)
  2   the watch file is invalid (as for `fim check`)
  3   daemon not running
  70  other error
  77  permission denied: run as root";

const FIM_SCAN_EXIT: &str = "\
Exit codes:
  0   scanned
  1   the daemon refused (the reason is printed)
  3   daemon not running
  70  other error
  77  permission denied: run as root";

const FIM_VERIFY_EXIT: &str = "\
Exit codes:
  0   the baseline's hash chain verifies
  70  it does not (the break is printed), or it cannot be read
  77  permission denied: the baseline is root-only, run with sudo";

/// The tiers `status --expect-tier` takes. Tx is not one: nothing runs there.
#[derive(Clone, Copy, clap::ValueEnum)]
enum ExpectTier {
    #[value(name = "T0")]
    T0,
    #[value(name = "T1")]
    T1,
    #[value(name = "T2")]
    T2,
}

impl From<ExpectTier> for trueroot::probe::Tier {
    fn from(t: ExpectTier) -> Self {
        match t {
            ExpectTier::T0 => Self::T0,
            ExpectTier::T1 => Self::T1,
            ExpectTier::T2 => Self::T2,
        }
    }
}

#[derive(Subcommand)]
enum FimCmd {
    /// The file-integrity worker's state, as the running daemon reports it.
    #[command(after_help = FIM_STATUS_EXIT)]
    Status {
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// List the findings the baseline holds (needs root).
    #[command(after_help = FIM_FINDINGS_EXIT)]
    Findings {
        /// Only findings nobody accepted.
        #[arg(long)]
        open: bool,
        /// Exit 1 while a finding is open.
        #[arg(long)]
        exit_code: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Accept named findings, or one package transaction's.
    #[command(
        after_help = FIM_ACCEPT_EXIT,
        group(clap::ArgGroup::new("form").required(true).multiple(false)
            .args(["event_ids", "txn", "rebuild_baseline_after_break"]))
    )]
    Accept {
        /// The `event.id` of each finding to accept.
        event_ids: Vec<String>,
        /// Accept every open finding of this package transaction.
        #[arg(long, value_name = "TXN")]
        txn: Option<String>,
        /// Restart a broken baseline; names the `fim.baseline_broken`
        /// finding's event id.
        #[arg(long, value_name = "EVENT_ID")]
        rebuild_baseline_after_break: Option<String>,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Validate a watch file without loading it.
    #[command(after_help = FIM_CHECK_EXIT)]
    Check {
        file: PathBuf,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Check a watch file and make the running daemon use it.
    #[command(after_help = FIM_APPLY_EXIT)]
    Apply {
        file: PathBuf,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Make the running daemon scan the watch set, or one set, now.
    #[command(after_help = FIM_SCAN_EXIT)]
    Scan {
        /// Only this set.
        #[arg(long)]
        set: Option<String>,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Verify the baseline's hash chain (needs root).
    #[command(after_help = FIM_VERIFY_EXIT)]
    VerifyBaseline {
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// VM tests only: what the truth sources say about a file as it is now.
    #[command(hide = true)]
    TruthCheck { path: PathBuf },
}

const SIGS_EXIT: &str = "\
Exit codes:
  0   done
  2   the rule file does not compile (the compiler's message is on stderr),
      or the name or licence is not usable
  70  other error
  77  permission denied on state_dir/sigs: run as root";

#[derive(Subcommand)]
enum SigsCmd {
    /// Print the rules epoch and each rule set with its licence.
    List {
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Import a YARA rule file; its file name becomes the rule set's name.
    #[command(after_help = SIGS_EXIT)]
    Add {
        path: PathBuf,
        /// The rule file's licence, as an SPDX identifier.
        #[arg(long, alias = "license")]
        licence: String,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Remove an imported rule set.
    #[command(after_help = SIGS_EXIT)]
    Remove {
        name: String,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
}

const QUARANTINE_EXIT: &str = "\
Exit codes:
  0   done
  1   restore: the rescan still matches or failed (use --force)
  2   refused: the trueroot binary, a symlink, a non-regular file, an
      allow-listed hash, or a restore onto an existing file
  4   no quarantine item with that id
  70  other error, or the event could not be spooled (the action stands)
  77  permission denied on state_dir: run as root";

#[derive(Subcommand)]
enum QuarantineCmd {
    /// Print each item: id, original path, rules, time, size.
    #[command(after_help = QUARANTINE_EXIT)]
    List {
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Quarantine a file now: deny, kill its holders, move it away.
    #[command(after_help = QUARANTINE_EXIT)]
    Add {
        path: PathBuf,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Put an item back after a rescan in a sandboxed worker.
    #[command(after_help = QUARANTINE_EXIT)]
    Restore {
        id: String,
        /// Restore into this directory instead of the original one.
        #[arg(long)]
        to: Option<PathBuf>,
        /// Restore even if the rescan matches or fails.
        #[arg(long)]
        force: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Delete an item, or every item with --all.
    #[command(after_help = QUARANTINE_EXIT)]
    Purge {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
}

const POLICY_CHECK_EXIT: &str = "\
Exit codes:
  0   the policy parses, checks and compiles on this host
  2   it does not; errors on stderr as <file>:<line>:<col>: <error>
      (or <file>: <error> when the error has no position)
  70  other error (unreadable file, unreadable mount table)";

const POLICY_APPLY_EXIT: &str = "\
Exit codes:
  0   applied; prints the new generation
  1   the daemon did not apply it (prints status.json policy.last_error)
  2   the policy is invalid (as for `policy check`)
  3   daemon not running
  70  other error
  77  permission denied writing state_dir/policy: run as root";

const ENABLE_LSM_EXIT: &str = "\
Exit codes:
  0   bpf already active, dry run printed, applied or reverted
  1   the kernel is built without BPF-LSM, or this host is refused
      (not Ubuntu GRUB, or another file already sets lsm=)
  70  other error
  77  permission denied: run as root";

#[derive(Subcommand)]
enum EnforceCmd {
    /// Clear the observe-only latch and the unconfirmed-boot count; the next
    /// daemon start arms enforcement again.
    Rearm {
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Parse, check and compile a policy file without loading it.
    #[command(after_help = POLICY_CHECK_EXIT)]
    Check {
        file: PathBuf,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Check a policy file and make the running daemon load it.
    #[command(after_help = POLICY_APPLY_EXIT)]
    Apply {
        file: PathBuf,
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
}

/// Logs to stderr with sd-daemon priority prefixes (`<3>` error ... `<7>`
/// debug), which journald turns into the record's priority; in a terminal
/// the level word stays readable.
struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::max_level()
    }

    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let prio = match r.level() {
            log::Level::Error => 3,
            log::Level::Warn => 4,
            log::Level::Info => 6,
            log::Level::Debug | log::Level::Trace => 7,
        };
        // One write per line so concurrent lines do not interleave.
        let line = format!("<{prio}>{} {}\n", r.level(), r.args());
        let _ = std::io::stderr().lock().write_all(line.as_bytes());
    }

    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

/// Loads the config, then runs a read-only command that returns its exit code.
fn run_cli(config: &std::path::Path, f: impl FnOnce(&Config) -> u8) -> ExitCode {
    match Config::load(config) {
        Ok((cfg, _)) => ExitCode::from(f(&cfg)),
        Err(e) => {
            eprintln!("trueroot: {e}");
            ExitCode::from(cli::EXIT_ERROR)
        }
    }
}

fn response_cli(
    config: &std::path::Path,
    cmd: Command,
    session: Option<String>,
    pid: Option<u32>,
    lease_s: Option<u64>,
    dry_run: bool,
    json: bool,
) -> ExitCode {
    run_cli(config, |c| {
        cli::response::run(
            c,
            cli::response::Args {
                cmd,
                session,
                pid,
                lease_s,
                dry_run,
                json,
            },
        )
    })
}

fn main() -> ExitCode {
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(log::LevelFilter::Info);
    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::GuardSelftest { .. } | Cmd::Canary { .. } => return ExitCode::SUCCESS,
        Cmd::Status {
            json,
            expect_tier,
            config,
        } => {
            return run_cli(&config, |c| {
                cli::status::run(c, json, expect_tier.map(Into::into))
            });
        }
        Cmd::Coverage { json, config } => {
            return run_cli(&config, |c| cli::coverage::run(c, json));
        }
        Cmd::Explain { event_id, config } => {
            return run_cli(&config, |c| cli::explain::run(c, &event_id));
        }
        // Not `run_cli`: a config that does not load must not stop it.
        Cmd::Bundle {
            output,
            since,
            config,
        } => return ExitCode::from(cli::bundle::run(&config, output, &since)),
        Cmd::Plan {
            since,
            policy,
            json,
            config,
        } => {
            return run_cli(&config, |c| {
                cli::plan::run(c, &since, policy.as_deref(), json)
            });
        }
        // `check` needs no config; it is accepted for symmetry with `apply`.
        Cmd::Sigma {
            cmd: SigmaCmd::Check { dir, json },
        } => return ExitCode::from(cli::sigma::check(&dir, json)),
        Cmd::Policy {
            cmd: PolicyCmd::Check { file, config: _ },
        } => return ExitCode::from(cli::policy::check(&file)),
        Cmd::Policy {
            cmd: PolicyCmd::Apply { file, config },
        } => return run_cli(&config, |c| cli::policy::apply(c, &file)),
        Cmd::Enforce {
            cmd: EnforceCmd::Rearm { config },
        } => return run_cli(&config, cli::enforce::rearm),
        Cmd::EnableBpfLsm { apply, revert } => {
            return ExitCode::from(cli::enable_lsm::run(apply, revert));
        }
        Cmd::Helper { task } => return trueroot::helper::run(task),
        Cmd::ScanWorker {
            self_test,
            uid,
            gid,
        } => {
            if !self_test {
                return trueroot::av::worker::run(trueroot::av::worker::SOCK_FD, uid, gid);
            }
            return match trueroot::av::engine::self_test() {
                Ok(()) => {
                    println!("scan-worker self-test: ok");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("scan-worker self-test: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Cmd::Sigs { cmd } => {
            return match cmd {
                SigsCmd::List { config } => run_cli(&config, cli::sigs::list),
                SigsCmd::Add {
                    path,
                    licence,
                    config,
                } => run_cli(&config, |c| cli::sigs::add(c, &path, &licence)),
                SigsCmd::Remove { name, config } => {
                    run_cli(&config, |c| cli::sigs::remove(c, &name))
                }
            };
        }
        Cmd::Quarantine { cmd } => {
            use cli::quarantine as q;
            return match cmd {
                QuarantineCmd::List { config } => run_cli(&config, q::list),
                QuarantineCmd::Add { path, config } => run_cli(&config, |c| q::add(c, &path)),
                QuarantineCmd::Restore {
                    id,
                    to,
                    force,
                    config,
                } => run_cli(&config, |c| q::restore(c, &id, to.as_deref(), force)),
                QuarantineCmd::Purge { id, all, config } => {
                    run_cli(&config, |c| q::purge(c, id.as_deref(), all))
                }
            };
        }
        Cmd::Fim { cmd } => {
            use cli::fim::{self, AcceptForm};
            return match cmd {
                FimCmd::Status { json, config } => run_cli(&config, |c| fim::status(c, json)),
                FimCmd::Findings {
                    open,
                    exit_code,
                    json,
                    config,
                } => run_cli(&config, |c| fim::findings(c, open, exit_code, json)),
                FimCmd::Accept {
                    event_ids,
                    txn,
                    rebuild_baseline_after_break,
                    config,
                } => {
                    // clap's group leaves exactly one form.
                    let form = match (txn, rebuild_baseline_after_break) {
                        (Some(t), _) => AcceptForm::Txn(t),
                        (None, Some(id)) => AcceptForm::RebuildAfterBreak(id),
                        (None, None) => AcceptForm::Events(event_ids),
                    };
                    run_cli(&config, |c| fim::accept(c, form))
                }
                FimCmd::Check { file, config: _ } => ExitCode::from(fim::check(&file)),
                FimCmd::Apply { file, config } => run_cli(&config, |c| fim::apply(c, &file)),
                FimCmd::Scan { set, config } => run_cli(&config, |c| fim::scan(c, set)),
                FimCmd::VerifyBaseline { config } => run_cli(&config, fim::verify_baseline),
                FimCmd::TruthCheck { path } => ExitCode::from(fim::truth_check(&path)),
            };
        }
        Cmd::KillLineage {
            session,
            pid,
            dry_run,
            json,
            config,
        } => {
            return response_cli(
                &config,
                Command::KillLineage,
                session,
                pid,
                None,
                dry_run,
                json,
            );
        }
        Cmd::Freeze {
            session,
            pid,
            lease,
            dry_run,
            json,
            config,
        } => {
            return response_cli(
                &config,
                Command::FreezeLineage,
                session,
                pid,
                lease,
                dry_run,
                json,
            );
        }
        Cmd::Thaw {
            session,
            pid,
            json,
            config,
        } => {
            return response_cli(
                &config,
                Command::ThawLineage,
                session,
                pid,
                None,
                false,
                json,
            );
        }
        Cmd::Isolate {
            lease,
            renew,
            release,
            dry_run,
            json,
            config,
        } => {
            let cmd = match (renew, release) {
                (true, _) => Command::RenewHost,
                (_, true) => Command::ReleaseHost,
                _ => Command::IsolateHost,
            };
            return response_cli(&config, cmd, None, None, lease, dry_run, json);
        }
        #[cfg(feature = "vm-tests")]
        Cmd::Daemon {
            config,
            test_reject_program,
            test_pause_consumer_ms,
            test_pause_decoder_ms,
            test_hang_main_loop_after_s,
            test_slow_attach_ms,
            test_blind_exec,
            test_no_fork_program,
            test_no_exec_program,
            test_no_inherit_program,
            test_alloc_balloon,
            test_av_crash_marker,
            test_unresolve_offset,
            test_withhold_page_offset,
            test_corrupt_page_offset,
            test_affected_kernel,
            test_boot_id,
            test_extra_bprm,
            test_sigma_delay_ms,
            test_integrity_root,
        } => daemon::run(
            &config,
            &trueroot::loader::TestSwitches {
                reject_program: test_reject_program,
                pause_consumer_ms: test_pause_consumer_ms,
                pause_decoder_ms: test_pause_decoder_ms,
                hang_main_loop_after_s: test_hang_main_loop_after_s,
                slow_attach_ms: test_slow_attach_ms,
                blind_exec: test_blind_exec,
                no_fork_program: test_no_fork_program,
                no_exec_program: test_no_exec_program,
                no_inherit_program: test_no_inherit_program,
                alloc_balloon: test_alloc_balloon,
                unresolve_offset: test_unresolve_offset,
                withhold_page_offset: test_withhold_page_offset,
                corrupt_page_offset: test_corrupt_page_offset,
                boot_id: test_boot_id,
                affected_kernel: test_affected_kernel,
                extra_bprm: test_extra_bprm,
                sigma_delay_ms: test_sigma_delay_ms,
                av_crash_marker: test_av_crash_marker,
                integrity_root: test_integrity_root,
            },
        ),
        // Without `vm-tests` (a release build) the switches do not parse and
        // the daemon starts as it does without them.
        #[cfg(not(feature = "vm-tests"))]
        Cmd::Daemon { config } => daemon::run(&config, &trueroot::loader::TestSwitches::default()),
        Cmd::Watchdog { once: _, config } => Config::load(&config)
            .map_err(anyhow::Error::from)
            .and_then(|(cfg, _)| Ok(watchdog::run_once(&cfg)?))
            .map(|action| println!("watchdog: {action:?}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    /// Whether `p` is in one of jemalloc's arenas.
    fn in_jemalloc(mut p: *mut std::ffi::c_void) -> bool {
        let (mut arena, mut len) = (0u32, size_of::<u32>());
        // SAFETY: `arenas.lookup` reads a pointer and writes an unsigned.
        let rc = unsafe {
            tikv_jemalloc_sys::mallctl(
                c"arenas.lookup".as_ptr(),
                (&raw mut arena).cast(),
                &mut len,
                (&raw mut p).cast(),
                size_of_val(&p),
            )
        };
        rc == 0
    }

    /// `#[global_allocator]` covers Rust only. SQLite is C and calls libc's
    /// `malloc`, which must be jemalloc too.
    #[test]
    fn sqlite_allocates_from_jemalloc() {
        let b = Box::new([0u8; 100]);
        assert!(in_jemalloc((&raw const *b).cast_mut().cast()));
        // SAFETY: a fresh allocation, freed once.
        let found = unsafe {
            let p = rusqlite::ffi::sqlite3_malloc(4_104);
            assert!(!p.is_null());
            let found = in_jemalloc(p);
            rusqlite::ffi::sqlite3_free(p);
            found
        };
        assert!(found, "SQLite's memory is not jemalloc's");
    }
}
