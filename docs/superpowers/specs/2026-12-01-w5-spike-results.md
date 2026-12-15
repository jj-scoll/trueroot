# W5 response: spike results (S1–S4)

Reader: whoever writes the W5 implementation plan. Type: spike report. Out of scope: production code, the W5 plan itself.

Answers the four spikes in `2026-12-01-w5-response-design.md` (lines 249–252).

Labels: **Observed** = printed by the experiment on that kernel (raw output in `spikes/w5/raw/<leg>-<spike>.txt`). **Read** = read in source, path given. **Inferred** = concluded, not run.

| Spike | Kernels tested | Verdict | Consequence for the W5 design |
|---|---|---|---|
| S1 | alma9 5.14, fedora 7.2 | go | Drop the [G] on design line 75. Thread creation is denied too and surfaces as `EAGAIN` |
| S2 | alma9 5.14, fedora 7.2 | go | Drop the [G] on line 134. The eBPF side is hand-written: aya-ebpf has no iterator macro or context |
| S3 | alma9 5.14, fedora 7.2 | go | Use `bpf_skb_cgroup_id` on ingress, never `bpf_get_current_cgroup_id`. Egress drops return `EPERM` to UDP senders |
| S4 | alma9 5.14, fedora 7.2 | partial: yes it continues members, no `task_kill` does not see it | Freeze option D cannot prevent kernel thaws, only detect them. A thawed member that does not ignore SIGHUP dies. Owner decision needed (Open item 3) |

Both kernels gave the same answer for every spike, so the middle legs (debian12 6.1, ubuntu2404 6.8) were not run, as the brief allowed. `ubuntu2404-nolsm` was not run: S1 and S4 need BPF LSM, which that leg lacks by design.

## Where the spike code is

- `spikes/w5/` is a standalone Cargo workspace (`ebpf/`, `runner/`). It is not a member of the product workspace and nothing in the product crates, the flake or the daemon changed. No program was added to `crates/trueroot-ebpf`; the test-only switch was not needed.
- The runner reuses `trueroot::btf::RawBtf` and `trueroot::task_storage::TaskStorageMap` by path dependency, and embeds its own eBPF object.
- The source committed here differs from the binary that ran by `cargo fmt`, one clippy fix (`*name` → `name` in `runner/src/main.rs`) and, for the fedora runs, four lines at the end of S2 part B that kill the fixture sleeps. None changes what a spike measures.

## How every spike was run

```
cd spikes/w5 && nix develop -c cargo zigbuild --release --target x86_64-unknown-linux-musl -p w5spike
TRUEROOT_VM_TAG=w5s nix develop -c cargo xtask vmtest --distro <alma9|fedora> --scenario smoke --keep
nix develop -c spikes/w5/run-leg.sh <alma9|fedora> w5s s1 s2 s3 s4
nix develop -c limactl delete -f trueroot-<leg>-w5s
```

`run-leg.sh` copies the static binary into the instance and runs `sudo /usr/local/bin/w5spike <s1 | s2 --daemon | s3 | s4>`. The `vmtest --keep` run is the existing harness; it creates the instance and installs `/usr/local/bin/trueroot`, which S2 starts.

Kernels (Observed, banner of every run):

```
kernel: 5.14.0-687.61.1.el9_8.x86_64     lsm: lockdown,capability,landlock,yama,selinux,bpf
kernel: 7.2.11-300.fc45.x86_64           lsm: lockdown,capability,yama,selinux,bpf,landlock,ipe,ima,evm
```

---

## S1. `lsm/task_alloc` deny and `bpf_send_signal(SIGKILL)`

**Question.** Does `lsm/task_alloc` attach on T2 legs including 5.14, does an error return fail the fork, and is `bpf_send_signal(SIGKILL)` accepted there?

**Experiment.** `w5spike s1` (`runner/src/s1.rs`, programs `w5_ta_deny`, `w5_ta_kill`, `w5_bprm_kill` in `ebpf/src/main.rs`). Each program is loaded and attached on its own. A child is forked, its tgid optionally put in a hash map, and it then forks, creates a thread, or execs `/bin/true`. The programs return `-EPERM` for a marked `current` tgid; the `_kill` variants also call `bpf_send_signal(9)` and store its return value.

**Observed, identical on 5.14 and 7.2** (trimmed):

```
load w5_ta_deny (lsm/task_alloc): OK
load w5_ta_kill (lsm/task_alloc): OK
load w5_bprm_kill (lsm/bprm_check_security): OK
[deny attached, child NOT marked] Fork: child said "fork() succeeded errno=0"; child exited 0
[deny attached, child marked] Fork: child said "fork() failed errno=1"; child exited 0
[deny attached, child marked] Thread: child said "thread create failed: Resource temporarily unavailable (os error 11)"; child exited 0
[deny+SIGKILL attached, child marked] Fork: child said "<nothing>"; child killed by signal 9
    stats delta: ... ta_kill denied +1 ...; last send_signal rc: task_alloc=0
[deny+SIGKILL attached, child marked] Thread: child said "<nothing>"; child killed by signal 9
[bprm deny+SIGKILL attached, child NOT marked] Exec: child said "<nothing>"; child exited 0
[bprm deny+SIGKILL attached, child marked] Exec: child said "<nothing>"; child killed by signal 9
    stats delta: ... bprm denied +1; last send_signal rc: ... bprm=0
[control, all detached again] Fork: child said "fork() succeeded errno=0"; child exited 0
```

- The verifier accepted `bpf_send_signal` in both LSM hooks, and the helper returned 0.
- With deny only, `fork()` fails with `EPERM` (errno 1) and the caller keeps running.
- With deny + SIGKILL the caller never reaches its next user-space instruction: it wrote nothing after the failed fork or exec and was reaped as killed by signal 9.
- Unmarked tasks were unaffected while the programs were attached.

**Read.** `security_task_alloc` is called from `copy_process` and its error unwinds the fork (`kernel/fork.c:2101` at v5.14). LSM programs fall through to the tracing helper set (`kernel/bpf/bpf_lsm.c:124-125`), which includes `BPF_FUNC_send_signal` (`kernel/trace/bpf_trace.c:1024`). The helper refuses kernel threads and exiting tasks and sends to `current` (`bpf_trace.c:766-805`).

**Verdict: go.**

**What the W5 design must change.**

- Line 75: the [G] becomes verified on 5.14 and 7.2.
- `task_alloc` also covers thread creation (`clone` with `CLONE_THREAD`). A denied thread shows up in the caller as `EAGAIN` from the thread library, not `EPERM`. Any user-facing text or test that expects `EPERM` must allow for this.
- Not tested: the 6.1 and 6.8 legs; `clone3`/`vfork` entry points (Inferred: same hook, they all go through `copy_process`); a sleepable LSM variant; how the three programs already ruled onto `bprm_check_security` order against a fourth. The spike attached one program per hook at a time.

---

## S2. `iter/task` through aya 0.16 reading `TASK_LINEAGE`

**Question.** Does an `iter/task` program load through aya 0.16 and read `TASK_LINEAGE` on 5.14?

**Experiment.** `w5spike s2 --daemon` (`runner/src/s2.rs`, program `w5_iter_task`).

- Part A: the spike's own task-storage map, one row seeded for the runner from user space, then one iterator pass.
- Part B: start the real daemon (`/usr/local/bin/trueroot daemon`, catalogue tagging `lt-agent` as AGENT), start an agent session of five processes and one untagged control, load the spike object with its `TASK_LINEAGE` pointed at the daemon's pin `/sys/fs/bpf/trueroot/maps/TASK_LINEAGE`, run one pass, and compare the records whose `agent_session.root_tgid` is the agent with the agent's `/proc` descendants.

The program calls `bpf_task_storage_get(&TASK_LINEAGE, task, 0, 0)` and writes a 40-byte record with `bpf_seq_write` for each task that has storage.

**Observed, 5.14** (7.2 is the same apart from pids and times):

```
kernel BTF: bpf_iter__task.meta at offset 0
kernel BTF: bpf_iter__task.task at offset 8
kernel BTF: bpf_iter_meta.seq at offset 0
--- part A: spike-owned TASK_LINEAGE map, one seeded row
  load w5_iter_task (iter/task): OK
  runner pid 2873; iterator returned 1 record(s):
    Rec { pid: 2873, tgid: 2873, start_ns: 120319263286, exit_state: 0, tags: 1, session_tgid: 2873, session_start_ns: 42 }
  tasks visited 187, with storage 1, seq_write failures 0
--- part B: the daemon's pinned TASK_LINEAGE
  daemon pid 2874 up; status.json tier: "T2",
  load w5_iter_task (iter/task): OK
  iterator pass took 247.374µs; 5 record(s) with storage; tasks visited 199, with storage 5, seq_write failures 0
    pid 2880 tgid 2880 tags 0x1 exit_state 0 start_ns 124035281647 (/10^7 = 12403; /proc starttime ticks 12403) ...
  /proc descendants of 2880: {2880, 2882, 2883, 2884, 2885}
  iterator session members:   {2880, 2882, 2883, 2884, 2885}
  sets equal: true
  untagged control pid 2881: in iterator output at all: false
```

Fedora 7.2: `iterator pass took 234.033µs; ... tasks visited 182, with storage 5`, `sets equal: true`.

The pass time is one sample per kernel, measured in the runner around link create + iterator create + read to EOF, on an idle VM with under 200 tasks. It is not a benchmark.

**Read (aya, `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`).**

- User space: `aya-0.16.0/src/programs/iter.rs` has `Iter::load(iter_type, &btf)` (line 68), `attach()` (78) and `IterLink::into_file()` (115). `aya-obj-0.6.0/src/obj.rs:397` maps section kind `iter` to `ProgramSection::Iter`.
- eBPF side: `aya-ebpf-macros-0.4.0/src/` has no iterator macro and aya-ebpf 0.3 has no iterator context. The spike writes `#[unsafe(link_section = "iter/task")]` on a plain `extern "C" fn(*mut IterTaskCtx) -> i32` and declares `bpf_iter__task` and `bpf_iter_meta` by hand. The layout matches `kernel/bpf/task_iter.c:82-85` and `include/linux/bpf.h:1419-1423` at v5.14, and the offsets printed from kernel BTF above.
- Kernel 5.14 offers `bpf_task_storage_get` to tracing programs (`kernel/trace/bpf_trace.c:1054`) and `bpf_seq_write` to iterator programs (`bpf_trace.c:1463`).

**Verdict: go.**

**What the W5 design must change.**

- Line 134: the [G] becomes verified on 5.14 and 7.2. The fallback to `LINEAGE_BY_TGID` stays as a fallback, not the expected path on these kernels.
- The plan must budget a hand-written section attribute and context struct in `trueroot-ebpf` (small; the spike's is in `spikes/w5/ebpf/src/main.rs`), and should resolve or assert the two context offsets from BTF at load, as the repo already does for other structs.
- `TASK_LINEAGE` is an aya-unsupported map type; a second object can share the daemon's pinned map with `EbpfLoader::allow_unsupported_maps()` + `map_pin_path`. Observed working on both kernels. (Inferred: inside the daemon the iterator would simply live in the same object.)
- Inferred, not checked against a process count: the iterator walks tasks (threads, kernel threads included), not processes; it visited 187 on alma9. The record needs `pid` and `tgid`, and the consumer must fold threads. The fixtures were all single-threaded, so this was not exercised.
- Not tested: multi-threaded session members; a pass over thousands of tasks; output larger than one seq-file page; exited-but-unreaped members (`exit_state` was 0 for all records); middle legs.

---

## S3. `cgroup_skb` link on the root cgroup

**Question.** Does a `cgroup_skb` link on the root cgroup pin, survive the daemon, apply to sockets opened before the attach, and give the socket's cgroup id on ingress?

**Experiment.** `w5spike s3` (`runner/src/s3.rs`). Only loopback ports 47990–47993 are touched.

1. Open UDP and TCP sockets, confirm delivery.
2. Spawn `w5spike s3-attach 30` as a separate process: it writes a 30 s lease (`bpf_ktime_get_boot_ns` deadline) into a map, attaches one egress and five ingress programs to `/sys/fs/cgroup` with `CgroupSkb::attach(.., CgroupAttachMode::default())`, pins every link and map under `/sys/fs/bpf/w5spike/`, and exits.
3. Re-test the pre-attach sockets, a new socket, and a port not listed.
4. Put a receiver in cgroup `w5spike-rx` and a sender in `w5spike-tx`, send one datagram, and compare what four observer programs recorded with the cgroup directory inodes.
5. Wait past the lease, re-test, remove the link pins, re-test.

**Observed, 5.14** (7.2 is the same apart from pids and inode numbers):

```
/sys/fs/cgroup filesystem type: cgroup2fs
  attach w5_egress to /sys/fs/cgroup: OK, link pinned      (and the five ingress programs likewise)
    attacher 2732 exit status: 0; /proc/2732 exists: false
--- attacher gone: sockets opened BEFORE the attach
    udp -> 47990 (egress drop): send error: Operation not permitted (os error 1)
    udp -> 47991 (ingress drop): not delivered (700 ms)
    tcp -> 47990 (egress drop): not delivered (700 ms)
    tcp -> 47991 (ingress drop): not delivered (700 ms)
--- sockets opened AFTER the attach, and a port that is not listed
    udp (new socket) -> 47990: send error: Operation not permitted (os error 1)
    udp -> 47993 (not a test port): DELIVERED
--- cgroup id seen on ingress (one UDP datagram to port 47992)
    cgroup directory inodes: receiver 5010, sender 5066, root 1; runner's cgroup: 0::/user.slice/user-1000.slice/session-5.scope
    bpf_skb_cgroup_id(skb): packets 1, id 5010 = RECEIVER cgroup; current tgid at the hook 2735
    bpf_sk_cgroup_id(skb->sk): packets 1, id 5010 = RECEIVER cgroup
    bpf_sk_cgroup_id(bpf_sk_fullsock(skb->sk)): packets 1, id 5010 = RECEIVER cgroup
    bpf_get_current_cgroup_id(): packets 1, id 5066 = sender cgroup; current tgid at the hook 2735
--- lease: ... waiting for 32 s in total   (no spike process holds a program or link fd; only bpffs pins)
    udp -> 47990: DELIVERED      udp -> 47991: DELIVERED
    tcp -> 47990: DELIVERED (2 byte(s))      tcp -> 47991: DELIVERED (1 byte(s))
    stats after lease end: egress dropped 10, egress passed-lease-over 2, ingress dropped 10, ingress passed-lease-over 3
--- removing the link pins detaches
    egress passed-lease-over counter moved by 0 (0 means the program no longer runs)
```

- The links are real BPF links, pinned, and keep enforcing after the attaching process is gone.
- Sockets opened before the attach are covered in both directions, UDP and TCP, including an established TCP connection.
- Programs on the root cgroup ran for sockets owned by processes in descendant cgroups (the runner sat in a systemd session scope; the probe pair in two new cgroups).
- On ingress, `bpf_skb_cgroup_id`, `bpf_sk_cgroup_id(skb->sk)` and the `bpf_sk_fullsock` form all returned the receiving socket's cgroup. `bpf_get_current_cgroup_id` returned the sender's, because on loopback the receive path runs in the sender's context.
- The in-program lease ended enforcement with no user-space process alive: the same pinned programs ran and passed packets.
- Six links, five of them on ingress, coexisted on the root cgroup.
- Removing the pins detached the programs.

**Read.** aya uses `bpf_link_create` for `CgroupSkb::attach` on kernels 5.7 and later (`aya-0.16.0/src/programs/cgroup_skb.rs`); pinning is `FdLink::pin`. Kernel 5.14 offers `skb_cgroup_id`, `sk_cgroup_id` and `sk_fullsock` to `cgroup_skb` programs under `CONFIG_SOCK_CGROUP_DATA` (`net/core/filter.c:7211-7233`).

**Verdict: go.**

**What the W5 design must change.**

- Choice H stands. Attribute ingress packets with `bpf_skb_cgroup_id(skb)`. State in the design that `bpf_get_current_cgroup_id` is wrong on ingress.
- A dropped egress UDP send returns `EPERM` to the application; TCP is silently retransmitted. Isolation is therefore visible to the isolated workload, and K-ISO tests should expect `EPERM`, not a timeout, for UDP.
- A TCP connection that was established before isolation resumed by itself after the lease (retransmit, within 22 s here). Isolation does not reset connections; if the design wants them dead it must say how.
- The overlap flagged in the rulings (W4 DNS learning and W5 isolation both on root-cgroup `cgroup_skb` ingress) is not a kernel-level conflict: several link-attached ingress programs coexist on 5.14 and 7.2. Not tested: the real W4 program next to it, or ordering between them. (Inferred from `kernel/bpf/cgroup.c:239-252` at v5.14: a link attach fails if something else already holds the root cgroup hook without `BPF_F_ALLOW_MULTI`. The design should treat that as a reportable attach failure.)
- Not tested: IPv6; forwarded traffic (Open item 4); a daemon restart re-adopting the pinned link (the spike only removed pins); a socket created before its process moved cgroup; cgroup v1 or hybrid hosts (both legs are cgroup2); pins do not survive a reboot or a bpffs remount (Inferred).

---

## S4. Terminal hangup against a SIGSTOPped session

**Question.** Does closing the controlling terminal of a SIGSTOPped session continue its members, and does `task_kill` see that signal?

**Experiment.** `w5spike s4` (`runner/src/s4.rs`). `lsm/task_kill` and `tp_btf/signal_generate` both log every signal aimed at a watched pid; neither denies anything. A signal that appears in the tracepoint log and not in the LSM log is one the LSM hook was never asked about. Each case builds a session leader with a pty as controlling terminal and four members: SIGHUP default or ignored, in the leader's process group or in their own. All five are sent SIGSTOP with `kill(2)`, then:

- case 1: the pty master is closed; the leader has default SIGHUP.
- case 2: the pty master is closed; the leader ignores SIGHUP.
- case 3: no terminal; the stopped leader alone is sent SIGKILL.

**Observed, identical on 5.14 and 7.2** (5.14 shown, trimmed; SIGSTOP phase omitted, where every `kill(2)` SIGSTOP appeared in both logs).

Case 1, leader does not ignore SIGHUP:

```
1.5 s after the pty master was closed:
  pid 2581 state Z DEAD                 leader (SIGHUP default)
  pid 2582 state - DEAD                 member, leader's pgrp (SIGHUP default)
  pid 2583 state S RUNNING (continued)  member, leader's pgrp (SIGHUP ignored)
  pid 2584 state - DEAD                 member, own pgrp (SIGHUP default)
  pid 2585 state S RUNNING (continued)  member, own pgrp (SIGHUP ignored)
signals to members during the hangup: 12
  tp/signal_generate  SIGHUP   -> pid 2581 (tgid 2581), current tgid 2580, SEND_SIG_PRIV (kernel)
  tp/signal_generate  SIGCONT  -> pid 2581 (tgid 2581), current tgid 2580, SEND_SIG_PRIV (kernel)
  tp/signal_generate  SIGHUP   -> pid 2583 (tgid 2583), current tgid 2581, SEND_SIG_PRIV (kernel)
  ... (SIGHUP and SIGCONT to every member, all SEND_SIG_PRIV, sent in the dying leader's context)
```

No `lsm/task_kill` line in those 12.

Case 2, leader ignores SIGHUP:

```
1.5 s after the pty master was closed:
  pid 2586 state S RUNNING (continued)  leader (SIGHUP ignored)
  pid 2587..2590 state T STOPPED        (all four members)
signals to members during the hangup: 2
  tp/signal_generate  SIGHUP   -> pid 2586, current tgid 2580, SEND_SIG_PRIV (kernel)
  tp/signal_generate  SIGCONT  -> pid 2586, current tgid 2580, SEND_SIG_PRIV (kernel)
```

Case 3, no terminal, SIGKILL to the stopped leader only:

```
1.5 s after SIGKILL to the leader only:
  pid 2591 state Z DEAD                 leader
  pid 2592 state T STOPPED              member, leader's pgrp (SIGHUP default)
  pid 2593 state T STOPPED              member, leader's pgrp (SIGHUP ignored)
  pid 2594 state - DEAD                 member, own pgrp (SIGHUP default)
  pid 2595 state S RUNNING (continued)  member, own pgrp (SIGHUP ignored)
signals to members during the leader's death: 6
  lsm/task_kill       SIGKILL  -> pid 2591, current tgid 2580, siginfo si_code=0x0
  tp/signal_generate  SIGKILL  -> pid 2591, current tgid 2580, siginfo si_code=0x0
  tp/signal_generate  SIGHUP   -> pid 2594, current tgid 2591, SEND_SIG_PRIV (kernel)
  tp/signal_generate  SIGCONT  -> pid 2594, current tgid 2591, SEND_SIG_PRIV (kernel)
  tp/signal_generate  SIGHUP   -> pid 2595 ...      SIGCONT -> pid 2595 ...
```

Summary of what was observed:

- A hangup always continues the stopped session leader. The kernel sends it SIGHUP then SIGCONT.
- If the leader dies of that SIGHUP, every other member is sent SIGHUP + SIGCONT as well. Members with default SIGHUP die; members that ignore SIGHUP run again.
- If the leader ignores SIGHUP, it runs again and the other members stay stopped.
- With no terminal at all, killing a stopped parent continues stopped children in other process groups of the session (orphaned process group), again as SIGHUP + SIGCONT.
- `lsm/task_kill` saw none of these kernel signals on either kernel. It saw every `kill(2)` signal. `tp_btf/signal_generate` saw all of them.

**Read (v5.14).** `check_kill_permission` returns before `security_task_kill` when the signal is not from user space (`kernel/signal.c:849-850`, `si_fromuser` at 815-819). The hangup path sends with `SEND_SIG_PRIV` through `__group_send_sig_info`, which does no permission check at all (`drivers/tty/tty_jobctrl.c:218-219`). The orphaned-group path does the same through `__kill_pgrp_info` (`kernel/exit.c:333-338`).

**Verdict: partial.** The mechanism the design guessed (line 81) is confirmed: kernel SIGCONT undoes SIGSTOP and bypasses `task_kill`. Option D's LSM deny can only stop SIGCONT from user-space senders.

**What the W5 design must change.**

- Line 81: replace [G] with verified, and state plainly that under D a kernel thaw cannot be prevented, only detected by the per-tick check and re-stopped. Between the thaw and the next tick the member runs. (Inferred: the hold mark still denies its fork and exec, per S1, so the exposure is what an already-running image can do without forking.)
- New fact the design does not have: a frozen member that does not ignore SIGHUP is killed by the same event. A "reversible" freeze is not reversible across a terminal hangup or the death of a parent. The same hangup would also kill it unfrozen, but the design should say that thaw may find members gone.
- `tp_btf/signal_generate` sees the kernel SIGCONT at the moment it is sent, with the target task. It is an event-driven alternative or addition to the per-tick check, and it loaded and attached on 5.14 and 7.2.
- Open item 3 (D / E / F) can now be decided; see below.
- Not tested: an LSM `task_kill` program that actually denies a user-space SIGCONT (the spike only observed); a job-control shell whose foreground process group differs from the leader's; `vhangup(2)` and leader exit with a live terminal (the `exit_session`/`on_exit` paths at `tty_jobctrl.c:234,280-297`); `cgroup.freeze` (option E) under the same events; middle legs.

---

## For the owner

1. **Freeze mechanism (Open item 3).** S4 shows D is detect-and-re-stop, not prevent, and that hangup can kill frozen members. Options: keep D with that written down and `signal_generate` added as the thaw detector; switch to E (`cgroup.freeze`), which this spike did not test; or F. Not decided here.
2. **Whether to spend a second round on E.** If E is a live option, the S4 harness can be pointed at a frozen cgroup with small changes.

## What could not be tested, and why

- debian12 and ubuntu2404: skipped on purpose, alma9 and fedora agree on every point.
- Anything involving the real W4 or W5 programs: they do not exist yet.
- Suspend/resume, VPN, Wi-Fi: not available in the CI VMs.

---

## S5. The cgroup v2 freezer (`cgroup.freeze`) as the freeze mechanism (option E)

Second round, run after the owner read S4.

**Question.** Does a session moved into a cgroup and frozen with `cgroup.freeze` stay frozen through the events that thaw a SIGSTOPped session, what can still kill or thaw it, can new tasks escape the move, and what does the move do to systemd and logind?

**Experiment.**

```
cd spikes/w5 && nix develop -c cargo zigbuild --release --target x86_64-unknown-linux-musl -p w5spike
TRUEROOT_VM_TAG=w5s nix develop -c cargo xtask vmtest --distro <alma9|fedora> --scenario smoke --keep
nix develop -c spikes/w5/run-s5.sh <alma9|fedora> w5s
nix develop -c limactl delete -f trueroot-<leg>-w5s
```

`run-s5.sh` runs two things in the guest:

- `sudo w5spike s5` (`runner/src/s5.rs`). The session is a session leader with a pty as controlling terminal (a stand-in for a login shell, not a real shell) and six children: the four S4 members (SIGHUP default or ignored, leader's process group or own), one member with three threads, one member blocked in `read(2)` on a pipe. Every member bumps a counter in shared memory every 5 ms and has a SIGUSR1 handler that bumps another, so "ran" means a counter moved. The S4 signal log is attached. Each case creates `/sys/fs/cgroup/w5s5-<case>`, writes each pid to `cgroup.procs`, writes 1 to `cgroup.freeze`, and waits for `frozen 1` in `cgroup.events`.
- `sudo systemd-run --wait --collect --unit=w5s5-driver /usr/local/bin/s5-systemd.sh` (`spikes/w5/s5-systemd.sh`): the same moves against a transient service and against the real logind session of an ssh login, run from a root system service.

Raw output: `spikes/w5/raw/<leg>-s5.txt` and `<leg>-s5-systemd.txt`. With every number masked, the two kernels' `s5` outputs differ only in the banner and in one state letter (`R` for `S` on a running member).

The spike was run three times on alma9 and twice on fedora as cases were added. `raw/` holds the last run of each, and every quote below is from those files. Numbers from the earlier runs are given only where they differ and are marked as such; their output was overwritten.

### 1. Freeze and thaw

**Observed, 5.14** (7.2 the same):

```
leader's cgroup before: 0::/user.slice/user-1000.slice/session-5.scope
leader's cgroup after the move: 0::/w5s5-basic; cgroup.procs 7, cgroup.threads 9
wrote 1 to cgroup.freeze; cgroup.events: populated 1 frozen 1 after 118.098µs
frozen (window 1s):
  pid 2816 state S did not run counter +0    cpu ticks +0 SigPnd 0 ShdPnd 0  leader (SIGHUP default)
  ... (all seven members: did not run, counter +0)
wrote 3 bytes to the pipe the blocked reader is reading
frozen, data waiting in the pipe (window 500ms):
  pid 2824 state S did not run counter +0    ...  member, blocked in read(2) (SIGHUP ignored)
bytes the blocked reader has read, still frozen: 0
wrote 0 to cgroup.freeze; cgroup.events: populated 1 frozen 0 after 115.547µs
thawed (window 500ms):
  pid 2821 state S RAN         counter +291  ...  member, 3 threads (SIGHUP ignored)
  pid 2824 state S did not run counter +0    ...  member, blocked in read(2) (SIGHUP ignored)
bytes the blocked reader has read, after the thaw: 3
```

- All seven processes and nine threads stopped running; `/proc` shows them as `S`, not `T`.
- The member that was inside `read(2)` when it was moved and frozen did not complete the read while frozen, although the data arrived: 0 bytes read while frozen, 3 after the thaw. Its `counter +0` in the thawed window is not a contradiction. (Inferred: the reader's counter is its byte count, and it finished the read between the thaw and the start of the 500 ms window; in the first alma9 run, where the thaw took 244 µs, the same line read `RAN counter +3`.)

### 2. The S4 events against a frozen session

**Terminal hangup, leader does not ignore SIGHUP. Observed, 5.14** (7.2 the same):

```
frozen, 1.5 s after the pty master was closed (window 1.5s):
  pid 2825 state Z DEAD                                        leader (SIGHUP default)
  pid 2826 state - DEAD                                        member, leader's pgrp (SIGHUP default)
  pid 2827 state S did not run counter +0    ... ShdPnd 0  member, leader's pgrp (SIGHUP ignored)
  pid 2828 state S did not run counter +0    ... ShdPnd 0  member, own pgrp (SIGHUP default)
  pid 2829 state S did not run counter +0    ... ShdPnd 0  member, own pgrp (SIGHUP ignored)
  pid 2830 state S did not run counter +0    ...           member, 3 threads (SIGHUP ignored)
  pid 2831 state S did not run counter +0    ...           member, blocked in read(2) (SIGHUP ignored)
cgroup.events: populated 1 frozen 1
signals to members during the hangup, still frozen: 12   (all tp/signal_generate, SEND_SIG_PRIV; none seen by lsm/task_kill)
1 s after the thaw (window 1s):
  pid 2827 state S RAN  counter +195 ...   pid 2828 state S RAN  counter +195 ...   (the four counting survivors run; the reader stays blocked in read(2))
signals to members during the thaw: 0
```

**Leader ignores SIGHUP:** the kernel sent the leader SIGHUP and SIGCONT; nobody ran, nobody died, and after the thaw all seven were alive and the six counting members ran (the seventh is the reader, which has nothing to read in this case and stays blocked).

**No terminal, SIGKILL to the frozen leader only:** the leader died while frozen. No SIGHUP or SIGCONT was generated for the other process groups at all (2 signals logged, both the SIGKILL), nobody else ran or died, and after the thaw the other six were alive and the five counting ones ran.

**User-space signals from root, outside the cgroup:**

```
frozen, after kill(SIGCONT) to every member (window 1s):       all seven: did not run, counter +0
frozen, after kill(SIGUSR1) to every member (each has a handler) (window 1s):
  pid 2852 state S did not run counter +0    cpu ticks +0 SigPnd 0 ShdPnd 200  leader (SIGHUP default)   (and the rest alike)
SIGUSR1 handler runs so far: 0 (7 signals sent)
frozen, after kill(SIGKILL) to pids 2857 (3 threads) and 2854 (window 1s):
  pid 2854 state Z DEAD   ...   pid 2857 state Z DEAD
cgroup.events: populated 1 frozen 1; cgroup.procs 5, cgroup.threads 5
SIGUSR1 handler runs after the thaw: 5 (5 members left alive)
```

What this shows, on both kernels:

- No event made a frozen member run. Kernel SIGCONT, user-space SIGCONT and a caught signal all left every counter at +0.
- Signals whose action is to terminate are acted on while frozen. The hangup's SIGHUP killed the leader and the SIGHUP-default member of the foreground process group without a thaw. SIGKILL kills a frozen member, all threads included (item 3: yes).
- Ignored signals are discarded while frozen (`ShdPnd 0`). A caught signal stays pending (`ShdPnd 200`) and its handler runs after the thaw.
- Fewer members die than under SIGSTOP. In S4 the SIGHUP-default member in its own process group died on hangup and on the leader's death; here it survived both. (Read: the orphaned-process-group rule only fires for groups with job-control-stopped members, `has_stopped_jobs`, `kernel/exit.c:299-309` and `333-338` at v5.14; a cgroup-frozen task is not job-control stopped.)

(Read, v5.14: the freezer parks a task in the signal-delivery path, `do_freezer_trap` at `kernel/signal.c:2477`, called from `get_signal` at 2666-2667; a task that leaves the trap while its cgroup is still frozen is re-trapped before it can return to user space, `cgroup_leave_frozen`, `kernel/cgroup/freezer.c:131-149`.)

### 4. Escape checks

**Sibling with the members' uid, outside the cgroup. Observed, both kernels:**

```
sibling uid 65534:
write 0 to /sys/fs/cgroup/w5s5-unpriv/cgroup.freeze -> open for write: Permission denied (os error 13)
move pid 2863 to the root cgroup -> open for write: Permission denied (os error 13)
move pid 2863 to /sys/fs/cgroup/w5s5-owned (owned by uid 65534) -> write: Permission denied (os error 13)
kill(2863, SIGCONT) -> rc 0 errno 0
frozen, after the sibling's attempts (window 1s):    all seven: did not run
--- 4a'. root moves frozen pid 2863 out to the root cgroup (no thaw written)
  pid 2863 state S RAN         counter +194 ...
```

An unprivileged process with the same uid could signal the members but could not thaw or move them, even into a cgroup it owns. Root can thaw one task without touching `cgroup.freeze`, by moving it to an unfrozen cgroup.

**Fork racing the move.** One member forks every 2 ms; children live 1.5 s. Each pass lists the session from `/proc`, moves what is not yet in the cgroup, then compares.

```
alma9,  move then freeze:  pass 1 at 47.1 ms: snapshot 600 session pids, 600 to move (6 already gone); afterwards session 598 pids, in cgroup 594, OUTSIDE 4
                           pass 2 at 82.2 ms: 4 to move; in cgroup 598, OUTSIDE 0        forks in the next 500 ms: 0
alma9,  freeze then move:  pass 1 at 28.9 ms: snapshot 556 ..., OUTSIDE 4;   pass 2 at 55.0 ms: OUTSIDE 0   forks in the next 500 ms: 0
fedora, move then freeze:  pass 1 at 42.1 ms: snapshot 613 ..., OUTSIDE 2;   pass 2 at 66.0 ms: OUTSIDE 0   forks in the next 500 ms: 0
fedora, freeze then move:  pass 1 at 25.9 ms: snapshot 632 ..., OUTSIDE 2;   pass 2 at 36.9 ms: OUTSIDE 0   forks in the next 500 ms: 0
```

- One pass is not enough: 2 to 4 children forked between the listing and their parent's move stayed outside in these runs, and 1 to 5 across all five runs (earlier runs, output overwritten: alma9 3 and 1, then 3 and 5; fedora 2 and 3). No first pass caught everything.
- Once the forking parent is in the frozen cgroup it stops forking, and a second pass caught the rest. Freezing the empty cgroup first means each task stops as it arrives.
- The stragglers in this test did not fork themselves. (Inferred: a tree where every child forks needs the passes repeated to a fixed point, or the fork deny from S1 held across the move. Not tested.)

**Task moved in the middle of a syscall:** the blocked reader in part 1. It was moved and frozen while inside `read(2)`; the cgroup still reported `frozen 1`; the syscall completed only after the thaw.

### 5. Practicalities

**Privileges.** (Read) `nix/module.nix:138-147` gives the daemon unit an `ExecStart` and no `User=`, capability or `Protect*` setting: it runs as root with every capability. (Observed) the systemd part ran as exactly that kind of service (`driver: euid 0, cgroup 0::/system.slice/w5s5-driver.service`, `CapEff: 000001ffffffffff`) and every mkdir, move and freeze succeeded on both kernels. (Observed, alma9 only) with `ProtectControlGroups=yes` the same mkdir fails: `mkdir: cannot create directory '/sys/fs/cgroup/w5s5-pcg': Read-only file system`. On fedora that check did not run (`Failed to set unit properties: Bad message` from systemd 262).

**systemd and logind. Observed, alma9 (systemd 252) and fedora (systemd 262), same result:**

```
--- A. a service's main process moved out [to /w5s5-sd], frozen, thawed, moved back
frozen (frozen 1): MainPID=4898 ControlGroup=/system.slice/w5s5svc.service ActiveState=active SubState=running
      Tasks: 0 (limit: 24469)
moved back: 0::/system.slice/w5s5svc.service
after:            ... ActiveState=active SubState=running
--- A2. the same with a child cgroup INSIDE the service's cgroup
moved pid 4928: 0::/system.slice/w5s5svc3.service/w5s5-child
frozen (frozen 1): ... ActiveState=active SubState=running        Tasks: 1
moved back, child removed
--- B. systemctl stop while the main process is away and frozen (TimeoutStopSec=5)
stop returned after 0 s: MainPID=0 ControlGroup= ActiveState=inactive SubState=dead ; pid 4947 gone; frozen 1
--- C. a login session (logind scope)
- C1. move only the sleep, freeze 2 s, thaw, move back           scope active/running throughout, moved back
- C1b. a child cgroup INSIDE the scope: move every process of the scope into it, freeze, daemon-reload, thaw, move back
scope cgroup.subtree_control: ''
frozen (frozen 1): ControlGroup=/user.slice/user-1000.slice/session-5.scope ActiveState=active SubState=running
after daemon-reload:    ... ActiveState=active SubState=running ; child procs: 1551 1554 4842 4885 4800 ; frozen 1
child removed
after:                  ... ActiveState=active SubState=running ; scope procs: 1551 1554 4842 4885 4800
- C2. move every process of the scope [to /w5s5-sd], freeze 3 s, thaw, move back
frozen:                 ControlGroup= ActiveState=inactive SubState=dead
frozen, logind:         Scope=session-5.scope Leader=1551 Active=yes State=active
scope cgroup dir exists: no
moved back 0 of 5 processes
```

The excerpt is alma9's. The `Tasks:` lines are in the alma9 file only. (Inferred, not checked: the script keeps the first lines of `systemctl status`, and systemd 262 prints more lines above `Tasks:`.) Every other line has its counterpart in the fedora file.

- Moving some of a unit's processes to a cgroup at the root is invisible to systemd and reversible.
- Moving all of a scope's processes out empties its cgroup. systemd then marks the scope dead and removes the cgroup directory, so there is nothing to move back to. logind kept reporting the session as active with a scope that no longer existed. This is not reversible.
- A service whose only process was moved out stayed `active (running)` (with `Tasks: 0`, alma9) and could be moved back.
- A child cgroup created inside the unit's own cgroup avoids all of that: the unit stayed active (task count intact, `Tasks: 1`, alma9), survived a `systemctl daemon-reload` still frozen, and the processes moved back cleanly. Neither unit had controllers enabled for children (`cgroup.subtree_control` empty), which is what lets a cgroup with processes also have a child.
- `systemctl stop` on a unit whose main process was away and frozen returned at once and the process was gone while the cgroup was still frozen: systemd's stop signals are terminating signals and act on frozen tasks.

**cgroup v1 or hybrid legs.** `spikes/w5/cgroup-type.sh`, on a freshly booted instance of each image (`spikes/w5/raw/cgroup-types.txt`):

| Leg | Kernel | `/sys/fs/cgroup` | v1 mounts |
|---|---|---|---|
| alma9 | 5.14.0-687.61.1.el9_8 | cgroup2fs (Observed) | 0 |
| debian12 | 6.1.0-54-cloud-amd64 | cgroup2fs (Observed) | 0 |
| ubuntu2404-nolsm | 6.8.0-147-generic | cgroup2fs (Observed) | 0 |
| ubuntu2404 | same image as -nolsm | Inferred the same: the LSM provisioning step does not touch the cgroup setup | |
| fedora | 7.2.11-300.fc45 | cgroup2fs (Observed) | 0 |

No leg is v1 or hybrid. A v1 or hybrid host has no `cgroup.freeze`; the design needs a stated behaviour there (refuse freeze, or fall back to D).

### 6. Timing

Measured in the runner on a session of 7 processes / 9 threads, 20 freeze + thaw cycles per kernel, idle VM. Freeze is from before the write of `1` to the first read of `cgroup.events` showing `frozen 1`; thaw is to `frozen 0`, and separately to the first member counter moving.

| Last run (in `raw/`) | alma9 5.14 | fedora 7.2 |
|---|---|---|
| freeze, median (min – max) | 126 µs (64 – 199 µs) | 142 µs (98 – 197 µs) |
| thaw to `frozen 0`, median (min – max) | 153 µs (96 – 220 µs) | 146 µs (98 – 222 µs) |
| thaw to first counter move, median (max) | 158 µs (228 µs) | 151 µs (227 µs) |

Earlier runs were slower and had millisecond outliers; their output was overwritten, so these survive only here:

| Earlier runs | alma9 run 1 | alma9 run 2 | fedora run 1 |
|---|---|---|---|
| freeze, median (min – max) | 541 µs (177 µs – 3.59 ms) | 126 µs (62 µs – 2.62 ms) | 334 µs (111 µs – 2.83 ms) |
| thaw to `frozen 0`, median | 292 µs | 125 µs | 291 µs |
| thaw to first counter move, median (max) | 306 µs (1.66 ms) | 142 µs (281 µs) | 302 µs (475 µs) |

Across the five runs: freeze median 126 to 541 µs, worst single freeze 3.59 ms. (Inferred: the spread is VM scheduling noise; nothing was done to pin or isolate the runner.)

The move itself is not in these numbers. In the fork-race case, the first pass (list the session from `/proc`, move it, re-list) finished 26 to 47 ms after the start for 556 to 632 processes in the last runs, and at up to 119 ms in the earlier ones; the second pass finished at 37 to 82 ms.

**Verdict: go.** `cgroup.freeze` holds through every event that thawed SIGSTOP in S4, on 5.14 and 7.2, with no LSM program and no re-stop loop.

**What the W5 design must change if E is chosen.**

- Replace choice D's SIGSTOP, `task_kill` SIGCONT deny and per-tick re-stop with: move members into a frozen cgroup, verify `frozen 1`, thaw by writing `0` and moving back.
- Create the frozen cgroup as a child of each member's current cgroup, not at the root. A root-level cgroup destroys the scope of any unit it empties (C2). Members spread over several cgroups need one child each. Record the original cgroup per member for the thaw.
- Freeze the empty cgroup first, then move, then re-list and repeat until no session member is outside. Keep the hold mark (fork and exec deny, S1) across the move so the loop terminates against a forking tree.
- "Frozen" does not mean "cannot die": terminating signals, including a terminal hangup's SIGHUP, `systemctl stop` and SIGKILL, act on frozen members. The report after a thaw must list members that are gone. Kill-while-frozen works without a thaw, which the kill action can rely on.
- Anything that can write the cgroup's files or the destination's `cgroup.procs` can thaw: root, and any service manager that decides to migrate processes. State this as a limit; same-uid unprivileged processes cannot.
- If the daemon unit ever gains `ProtectControlGroups=`, freeze stops working; the hardening plan must exclude it.
- Dead-daemon case is unchanged from D: a frozen cgroup stays frozen until someone writes `0`. The cgroup path is at least discoverable (`cgroup.events`) for the watchdog.

**Not tested.**

- A real interactive shell with job control, a container's cgroup namespace, or a unit with `Delegate=yes` or controllers enabled in `cgroup.subtree_control` (Inferred: there the "no internal processes" rule forbids a child cgroup beside processes, so the child-cgroup approach needs a different placement).
- A user-manager unit (`user@.service` children, desktop app scopes); only a system service and an ssh session scope were tried.
- ptrace of a frozen task, `cgroup.kill`, and `SIGSTOP` combined with the freezer.
- A tree in which every straggler forks; freeze of a session with thousands of tasks; tasks in uninterruptible sleep (Inferred: a task in a long uninterruptible syscall keeps `frozen 0` until it returns).
- systemd's own freezer use (`systemctl freeze`, user-session freeze on suspend) acting on the same unit at the same time.
- debian12 and ubuntu2404: only the cgroup type was checked.

### D versus E

| | D: SIGSTOP + detect and re-stop | E: `cgroup.freeze` |
|---|---|---|
| Can be thawed by a hangup | Yes. Kernel SIGCONT continues members and bypasses `task_kill` (Observed, S4) | No. No member ran after hangup, orphaning or any SIGCONT (Observed, S5) |
| Members can die while frozen | Yes: every SIGHUP-default member the kernel signals, including ones in their own process group (Observed, S4) | Yes, but fewer: the leader and the SIGHUP-default member of the foreground group died; the own-group member survived. SIGKILL and other terminating signals also act (Observed, S5) |
| New-task race | Per-pid signalling races forks; the hold mark denies fork and exec (S1 Observed; the combination Inferred) | Children of a moved task are born frozen in the cgroup. 1–5 stragglers per first pass, 0 after a second (Observed). Needs the loop, and the hold mark for forking stragglers (Inferred) |
| Effect on systemd / logind | None expected: no cgroup change (Inferred, not run) | None with a child cgroup inside the unit. A root-level cgroup that empties a scope kills the scope irreversibly (Observed, systemd 252 and 262) |
| Kernels supported | Any T2 kernel; needs BPF LSM for the SIGCONT deny (S4 ran on 5.14 and 7.2) | Any cgroup v2 host; needs no LSM. Ran on 5.14 and 7.2; all checked legs are cgroup v2. Not available on cgroup v1 or hybrid hosts |

**Recommendation.** E, with the child-cgroup placement and the move loop above, and D's hold mark kept. D remains only as the stated fallback for a host without cgroup v2, if the owner wants one at all.
