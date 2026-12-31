# Failure table (P2)

What trueroot does when each part of it fails, and the VM scenario that
proves it. `cargo xtask failure-table-check` (CI) fails when a `Test` cell
names a scenario that `trueroot-vmtest list` does not know, so a row can't
outlive its test. Only the rows for later work packages (W2, W5) may say
`pending:W2` / `pending:W5`.

| Condition | Resulting state | Test |
|---|---|---|
| Agent crash (`kill -9`) | Pinned links keep enforcing until `heartbeat_timeout_s`. In-kernel fail-open follows, then the watchdog unpins (loud ERR). What the daemon had read and not written is lost, uncounted: the first coverage event of the next daemon has `after_crash` and reads `degraded`, and `trueroot status` says it | `k1_denials_continue_after_sigkill`, `crash_is_said_by_the_next_daemon` |
| Agent OOM | Same as a crash. At the unit's own memory cap the kernel ends the daemon at once, or with swap as soon as that is full: its program is locked in memory, so there is none of it to take back first and read again. Where the kernel refuses the lock, the journal says so, and the daemon can stand still before the kill, also for longer than `heartbeat_timeout_s`: nothing is then enforced until the next one beats | `agent_oom_same_as_crash`, `kill_at_the_cap_comes_at_once`, `program_stays_in_memory` |
| Host out of memory | The kernel ends other processes first (`OOMScoreAdjust=-999`) and leaves the daemon's unit up to 256 MB (`MemoryMin=`, on the unit and on its slice). In the test a daemon that runs went on beating, with 82 to 123 MB in its unit; above 256 MB nothing is promised. One that dies meanwhile for another reason is the crash row. The kernel leaves systemd up to 64 MB too (`MemoryMin=` of `init.scope`), so that it can start the next one: in the tests that one beat again within 8 s. Without that setting, or if systemd needs much more, the next one can take longer than `heartbeat_timeout_s` to beat: until then the host fails open, and, if the watchdog has removed the links of the dead one, until the next one has attached the programs that refuse, after its first beat and the seeding | `host_oom_spares_the_daemon`, `host_oom_daemon_is_back_in_time` |
| Daemon frozen (SIGSTOP, its cgroup, or held by a tracer) | Pinned links keep enforcing until `heartbeat_timeout_s`, then in-kernel fail-open, as after a crash; the daemon is alive, so the watchdog does not unpin. A stopped daemon, or one with any thread in a frozen cgroup v2: the next watchdog pass logs an ERROR, writes a coverage event with `tamper: daemon_frozen` to the ECS and forward feeds, thaws the cgroup and sends SIGCONT; stopped again after 3 resumes in 10 minutes, it is killed for a restart, at most once an hour. A traced or hung one is slower (see Notes) | `watchdog_resumes_frozen_daemon` |
| Main loop hangs, the rest of the daemon runs | The heartbeat is the loop's own and ends with it: pinned links keep enforcing until `heartbeat_timeout_s`, then in-kernel fail-open. `trueroot status` says `NOT CURRENT` and exits 1, and the watchdog logs an ERROR | `hung_main_loop_ends_enforcement` |
| Daemon slow to start: it takes longer than `heartbeat_timeout_s` to attach its programs | It beats from its first moment on, as long as it gets further (where the kernel gives it no procfs of its own, that can begin late), and the pinned links of the last daemon keep enforcing until its own replace them: no gap in the denies, if it starts within `heartbeat_timeout_s` of the last beat. When the daemon before it never got as far as its main loop, or was a release before 0.1.0-rc.6, it beats only once its core programs run, so daemons that die one after the other while they load do not keep them enforcing: the crash row. A start in which one step takes longer than 90 s (not the first policy load: see its row) goes silent until that step is done, and fails open `heartbeat_timeout_s` later | `denials_continue_during_slow_start`, `denials_continue_during_slow_core_load` |
| The decoder hangs, its queue is full, and the daemon is stopped | The stop goes on without it after 30 s: the event store and the feeds are written, the journal has the number of the records that found no room, and what the rings still have comes with the next daemon. The denies go on meanwhile | `stop_while_the_decoder_hangs` |
| Daemon crash loop | Restarted for ever, never `failed`: after 1 s at first, up to 15 s between tries (1 s every time before systemd 254). The delay does not go back by itself: from the seventh crash since the last start by hand on, every restart waits 15 s. While it is down for longer than `heartbeat_timeout_s`, the crash row | `crash_loop_backs_off` |
| Daemon started in a pid namespace other than the host's (a container, `unshare --pid`) | Refuses to start, status 1, with the reason in its log, before it writes a file or loads anything: it would guard another process of the host in its own place. A daemon that runs on the host is not touched (from the code) | `other_pid_namespace_refused` |
| Ring-buffer overflow | Verdicts unaffected; drops counted; coverage event within one tick | `ringbuf_overflow_emits_coverage` |
| A kernel alert is raised while the ring buffer is full | Written to a second ring of 1 MiB, `ALERTS`, and delivered in order; the process keeps its tags; coverage degraded for the telemetry lost | `policy_alert_survives_full_ring_tags_kept`, `egress_alert_survives_full_ring` |
| More kernel alerts behind a full ring buffer than `ALERTS` holds | Verdicts unaffected; the newest are dropped, and counted as alerts (`drops.policy_match`, `net.kernel.would_deny_lost`; `kernel_drops.policy_match`); coverage degraded | `alert_overflow_is_counted`, `egress_alert_overflow_is_counted`, `policy_deny_holds_in_full_ring` |
| More records in the ring when the daemon starts reading than its queue takes | Held in memory, at most one ring's size, and delivered in order; past that telemetry is dropped and counted (`pipeline.queue_drops`), and kernel alerts have 1 MiB more | `start_backlog_reaches_the_pipeline` |
| The pipeline queue is full at any other time | Telemetry dropped and counted (`pipeline.queue_drops`); kernel alerts held in memory and delivered in order; coverage degraded | `policy_alert_survives_full_queue` |
| More kernel alerts behind a full queue than the 1 MiB held for them | The newest are dropped, and counted as alerts (`pipeline.queue_dropped_alerts`, `userspace_drops.alerts`); coverage degraded | `alerts_past_the_queue_room_are_counted` |
| Daemon stopped (SIGTERM) with records still in the ring | Delivered before it exits, for at most 10 s and both rings' size; the rest stays in the pinned rings for the next start | `stop_delivers_what_the_ring_holds` |
| Ring records reserved and never delivered (a hook on `bpf_ringbuf_submit` discards them) | Counted in `drops.seq_gap` from each ring's per-CPU sequence within about two checks (2 s each); `tamper: ring_gap`; coverage degraded at once | `ring_gap_detected` |
| Exec telemetry delayed while the canary waits: consumer paused, ring overflow | Canary round `late` (inconclusive), `canary.late` counted; never raises `tamper: canary_missing`, nor takes it back; after 10 rounds in a row without both records `status` exits 1 | `canary_late_under_consumer_pause`, `canary_quiet_under_ring_flood` |
| Exec and exit records stop arriving with no loss counted (exec program detached or replaced, all tracepoint BPF suppressed) | Canary round `missing`; `tamper: canary_missing`; coverage degraded at once | `canary_missing_when_exec_blinded` |
| Healthy sensor: canary execs every `canary_interval_s` | Every round `ok` with `canary.rtt_ms`; canary records dropped before the sinks (none in the ECS file) | `canary_round_trips` |
| Execs succeed that the `sched_process_exec` program never runs for (tracepoint BPF suppressed for some processes, or the exec program detached while its pin remains) | The trampoline exec count runs ahead of the tracepoint program's by 3 or more (5 on `begin_new_exec`) within an hour, for ten readings; `tamper: hook_starved`; `cross_hook.lost_execs` counts them; coverage degraded at once. Fewer in an hour, but 6 (10) in a week: `cross_hook.slow_loss`, coverage degraded | `cross_hook_starved_detected` |
| The `sched_process_exec` program runs for execs the trampoline exec count never sees (trampoline BPF suppressed) | `tamper: trampoline_starved`; coverage degraded at once | `cross_hook_trampoline_starved_detected` |
| Healthy sensor under parallel execs, `#!` scripts and failed execs | The two exec counts stay level but for the runs of the exec program the kernel counts as skipped (`cross_hook.tp_recursion_misses`): `cross_hook.lost_execs` no more than those, no tamper | `cross_hook_balanced` |
| The kernel skips a run of the `sched_process_exec` program | A program on the return of `bprm_execve` is there to record the exec in its place, with its tags and lineage, where that function has one parameter | `skipped_exec_is_recorded`, `preempted_exec_is_recovered` |
| The kernel skips a run of the program that notes which file an exec starts with | The `exec_target` program notes it too, so a `#!` script and its children keep their tags; if both are skipped (not possible where `exec_target` is a BPF-LSM program, Linux 6.1.54 on), `drops.scratch_miss` counts the exec | `preempted_exec_is_recovered` |
| The kernel skips a run of the fork program | The program on `task_alloc` has given the child its lineage; the network programs read it there (Linux 7.0 on), so a connect that is refused to its parent is refused to it; no `except_openers` entry applies to it until it execs | `child_of_a_skipped_fork_keeps_its_rules` |
| A skipped exec that no program records | Counted in `drops.exec_skipped`; coverage degraded. At T2 the process has its tags: the program on `bprm_committed_creds` gave them to it and told the daemon which program they come from. On T1 and T0 the tags can be missing, and with them their `tag_origin` | `exec_burst_recorded_or_counted` |
| The program on `bprm_committed_creds` rejected by the verifier, or a field it reads missing from the kernel's BTF (`linux_binprm.p`, `task_struct.self_exec_id`) | Tier unchanged; hook in `hooks_failed` with the reason; coverage degraded; an exec that is recorded has its tags, one that is not can lack them | `exec_tags_program_rejected_is_reported` |
| The exit program does not run for a process, and a new process of an untagged parent gets its pid | The fork program removes the lineage row that was left; the new process has no tags | `stale_mirror_row_removed_by_fork` |
| The kernel accepts no exec count program on `bprm_execve` (another prototype, a verifier rejection, a field its BTF does not have) | The count attaches to `begin_new_exec`; no hook is reported failed; the two counts stay level under the same load | `cross_hook_fallback_balanced`, `exec_check_is_no_exec` |
| Healthy sensor: hook-site integrity runs every `integrity_interval_s` | Every check `clean` (or `unknown` where a view is unreadable); `self_sentinel` and `kallsyms_sentinel` `clean`; no view-filtered tamper | `integrity_clean` |
| A tracer (kprobe, ftrace, livepatch, another BPF trampoline) sits on a function of the BPF path | `watch_list` check is a `finding` naming the function and owner, in `status.json` `integrity` and a coverage event; not tamper, coverage not degraded by it | `integrity_kprobe_is_finding` |
| The kernel's own views are filtered: the daemon's trampoline sites missing from `enabled_functions`, or BTF keyword functions missing from `/proc/kallsyms` | `tamper: trace_view_filtered` / `symbol_view_filtered`; coverage degraded at once | `integrity_filtered_views_tamper` |
| Verifier rejection after a kernel update | No partial attach of that group; tier drops (T2 → T1); coverage names the program | `verifier_reject_degrades_tier` |
| A W1 file hook fails to attach or verify | Tier stays T2; the hook is in hooks_failed with its reason; its fentry twin records; classes naming it read audit; coverage degraded | `hook_reject_degrades_class`, `optional_offset_unresolved_keeps_tier` |
| Launch-guard argument scan cannot finish | Unattended, non-allowlisted agent launch is denied in enforce and reported in audit; counted in guard_scan_incomplete; coverage degraded | `guard_scan_incomplete` |
| Launch-guard argv not readable at bprm (5-level paging, no page_offset_base, memory encryption, failed self-test) | Guard is audit-only from the exec-time argv window; coverage names the reason; no deny | `guard_argv_unavailable`, `guard_selftest_fails_disarms` |
| Corrupt policy | `check` rejects it, old maps stay live, generation unchanged | `corrupt_policy_keeps_old_maps` |
| The first policy load takes long or hangs | What the policy names has 35 s at most to answer. For what else hangs, like the policy file itself, an error in the log after 90 s, and every minute from then on; the heartbeat goes on, so over a restart the policy of the daemon before stays in force; after a reboot none is, until the load ends | `first_policy_load_that_hangs_is_in_the_log` |
| Daemon restart or upgrade | Links adopted without a gap; tags kept via the pinned maps | `restart_adopts_links_without_gap`, `tags_survive_daemon_restart` |
| Root tamper (untagged root removes the pins) | Daemon detects it within 2 heartbeats, re-attaches and re-pins, and emits coverage `tamper: links_removed` (`links_replaced` for an impostor in a pin's place or in place of `links/`). Gap ≤ 2 s, documented. Not detected: `BPF_LINK_DETACH` by link id, removal of the `maps/` pins, root killing the daemon (see Notes). A tagged root (an agent's or a package install's lineage) is denied every one of these at T2 with enforcement on, and reported with it off (see Notes) | `root_tamper_unpin_detected`, `selfprot_tagged_denied` |
| Daemon tgid stale after a crash | Self-protection covers whatever process reuses the pid for at most heartbeat_timeout_s, then every deny stops (stale heartbeat). When the next daemon starts within that time, it covers it until the core programs of that one run: longer, if that start is slow (its row above) | `selfprot_stale_tgid_expires` |
| Enforcement armed on boots that never confirmed healthy (3 by default) | Daemon runs observe-only, coverage degraded with the reason on every clamped class; cleared only by `trueroot enforce rearm` | `boot_assess_fallback` |
| Store disk full, or the store at `store_max_bytes` (the scenario fills the disk; `tests/store.rs` covers the limit, see [limitations](limitations.md#event-store)) | Telemetry dropped and counted, `store_degraded=true`; verdicts unaffected; the ECS sink is unaffected only when it is on a different filesystem (with the defaults the store and ECS share `/var`, so a full store makes ECS evict its own chunks, by design); daemon alive | `store_disk_full_keeps_running` |
| Event store does not open at the start, or at midnight | Daemon, verdicts and feeds unaffected; events are not stored but counted as dropped; coverage `store_degraded`; `trueroot status` says why, and its exit code does not change; tried again at most every 30 s, without a restart. A corrupt day file is renamed and a new one started; it is the first to be deleted when `store_max_bytes` asks for room, and a day keeps its last nine; `trueroot status` still names the day (`tests/store_start.rs`) | `store_failed_at_start_recovers` |
| Event store is damaged after it opened | Noticed at the first write that SQLite refuses as corrupt: the file is renamed and kept, not repaired, and the events at hand go into a new one. Damaged again within 30 s: nothing is stored for as long, and the events are counted as dropped. `trueroot status` names the kept file and the gap (`tests/store_start.rs`) | `store_damaged_after_open_recovers` |
| Event store's folder, or the open day file, is deleted or replaced | Noticed at the next write: the folder and a new file are made, and that event is in it. The events of the deleted file are gone; `trueroot status` says how many. While it cannot be made again, as for a store that does not open (`tests/store_start.rs`) | `store_deleted_recovers` |
| An old day file cannot be deleted (immutable, or a file system error) when the store is at `store_max_bytes` | Logged and counted in `store.delete_errors`; the next oldest day is deleted in its place, and new events are stored. If what stays leaves no room under the limit, the other days are kept, telemetry stops, and alerts that find no free page in today's file are lost and counted. Tried again when room is needed. The same for a day past its retention. | `store_day_that_stays_stops_nothing` |
| Wall clock steps ahead by more than the retention, for a few seconds | Nothing is deleted for its age until the clock has been steady for an hour; the size limits still apply; a log line names the step. `tests/av_manager.rs` covers quarantined files, `tests/store.rs` and `tests/ecs_sink.rs` a step for good, a step back, a start during a step, a suspend and a start after weeks off | `clock_step_keeps_alerts` |
| ECS disk full or burst | ECS evicts its own oldest chunks (past the cap on ENOSPC), keeps writing the newest events; burst telemetry over the rate limit is dropped and counted; coverage `degraded`; store and verdicts unaffected | `ecs_burst_bounded`, `ecs_disk_full_evicts_past_cap` |
| ECS dir unwritable | Store, hooks and heartbeat unaffected; ECS closed, lines counted in `dropped_closed`, coverage `degraded`, `trueroot status` exits 1; recovers without restart once writable | `ecs_dir_unwritable_store_continues` |
| Sigma rule does not load | That rule is skipped and counted; the others run; a failed reload keeps the previous set; `status` exits 1; coverage shows it (O5) | `sigma_bad_rule_skipped_and_counted` |
| The file system under a feed hangs for some seconds (the scenario freezes the disk of the ECS file during an upgrade, and runs by name only, with two release archives; `tests/pipeline.rs` covers a feed that stays stuck) | The feed can hold the other outputs back for 10 s at most, in which a busy host can lose telemetry for all of them (`pipeline.queue_drops`); then it loses only its own events, counted in its `dropped_queue`; `trueroot status` exits 1 while it is stuck, and 0 again afterwards without a restart; a policy in enforce mode still denies afterwards | `install_upgrade_short_stall` |
| Detection overloaded or its thread dead | Verdicts, store and ECS feed unaffected; unevaluated events counted; coverage `degraded`; `status` exits 1 while the thread is dead | `sigma_overload_counts_unevaluated` |
| Forward feed full, unwritable or over its rate | Store, ECS feed and verdicts unaffected; alert lines dropped and counted; coverage `degraded`; `status` exits 1 while closed | `forward_feed_alerts_only_bounded` |
| Files changed while the agent was down | The start scan reports `fim.offline_change` for each, once; `fim.state = reconciling` (coverage `degraded`) until the scan is done | `fim_offline_change_reported_at_start` |
| FIM state directory full or unwritable | The scan, store, ECS feed and heartbeat continue; the baseline is frozen and findings are still emitted; `fim.state = dirty`, coverage `degraded`; the baseline catches up without a restart once it can be written | `fim_state_full_keeps_running` |
| A watched file is written without a pause | It is judged as it is after ten seconds (with the default `fim_settle_ms`) and again when it is quiet; repeated findings come further and further apart, up to five minutes; other files wait for one read of it at most, and the journal keeps to what is pending | `fim_busy_file_is_still_judged`, `fim_journal_bounded_while_busy` |
| Baseline chain broken or rolled back | One `fim.baseline_broken` finding, `baseline_ok = false`, coverage `degraded`; nothing is re-adopted until `trueroot fim accept --rebuild-baseline-after-break <id>`. Not detected: root rewriting the whole chain consistently | `fim_baseline_break_detected` |
| Scanner-worker crash | The file in flight has no verdict: counted `unscanned.worker_crash`, never clean. The worker is replaced and the file retried once; a second crash on the same file caches `failed` for that cookie and epoch and emits `av_skip`. Hooks, verdict lookups, store and heartbeat are unaffected. With no worker for `av_strict_grace_s`, `state = down`, coverage `degraded` every tick, `status` exits 1, and strict mode drops to audit (`strict_suspended`); known-bad denies stay | `scanner_worker_crash_is_unscanned` |
| The file of an imported rule set is gone, or does not have the sha256 it was imported with, when a scan worker starts | The scanner runs with the remaining rules; `scanner.rules_missing` and `scanner.rules_damaged` name the others, an error line is in the journal, coverage `degraded`, `status` exits 1. A clean scan lifts no deny entry meanwhile. `install.sh` does not undo an upgrade for it. A rule file that is as imported and does not compile leaves the scanner `down`, as in the row above | `scanner_worker_crash_is_unscanned` |
| The rule store cannot be read for a while (the daemon is refused, or is out of file descriptors or memory) | The rules in use stay, with one line in the journal; the manifest is looked at every second and a change is taken once it can be read. A denied file that a scan finds clean meanwhile stays denied, with one `av_skip` (`io_error`), and is tried again after 2 s to 64 s | `av_rule_change_unreadable_at_first_is_seen`, `av_denied_file_opens_once_rules_are_readable` |
| The antivirus `mmap_file` hook fails to attach or verify, or the kernel lacks an offset or the hook prototype it reads | Tier stays T2; `av_mmap_file` is in hooks_failed with its reason; coverage degraded. The scanner still scans and alerts. No deny entry is written, so no mapping is refused, in enforce mode too (fail open) | `av_mmap_hook_unresolved_fails_open` |
| Quarantine of a killed holder | Every process that is found to run the file or to map it executable is killed, in any mount namespace, by the daemon and by `trueroot quarantine add`, also one that starts before the file's name is gone. One that may hold it (the file under an overlay; on an overlay, another file or an earlier content with the same device and inode number) is not killed but named; the quarantine then counts as failed, and the command exits with 70. The same end, but counted in `scanner.quarantine.unsettled` and not in `failed`, if the search does not settle within its 2 s. What it does not find: `docs/limitations.md` | `av_holder_kill_reaches_every_mount`, `av_holder_on_an_overlay_needs_proof`, `av_overlay_holders_under_the_shipped_unit` |
| Isolation-lease expiry | (W5) | `pending:W5` |
| `response` hook (`resp_task_alloc`) rejected by the verifier | Tier unchanged; hook in `hooks_failed`; `response.closure = none`, so kill-lineage falls back to stop-the-world and says `closure: none`; coverage `degraded` and names the hook; `inherit_task_alloc` is attached in its place and gives a new task its lineage | `response_hooks_rejected_degrade` |
| `response` hook rejected and the fork program not run (skipped by the kernel) | Tier unchanged; the inherit-only program (`inherit_task_alloc`) alone gives a child its lineage; nothing denies a fork, so a fork bomb is stopped before it is killed, and it is killed with no survivor; outcome `partial` when the skip count cannot rule a skipped fork out. The scenario requires this of every kill and fails on `pending`. The design does not rule `pending` out (limitations, "there is no closure"); how often it happens has not been measured | `kill_lineage_fork_bomb_inherit_only` |
| No BPF LSM (below T2) and the fork program not run | The fentry twin (`security_task_alloc`) gives a child its lineage; a fork bomb is killed with no survivor, as in the row above and with the same reservation, and failed forks leave no task storage behind (trueroot attaches the twin from Linux 6.4 only, by version number, which below 6.4 one line of `reasons` and of coverage `tier_reasons` says; see limitations) | `response_inherit_twin_below_t2` |
| The inherit-only program (`inherit_task_alloc`) or its fentry twin rejected by the verifier | Tier unchanged; the rejected program in `hooks_failed` with the verifier's reason; coverage `degraded`. At T2 the twin (`security_task_alloc`) attaches in the LSM program's place (not on a kernel older than 6.4). With the twin rejected too, only the fork program gives a child its lineage (`response.inheritance` lists it alone); a kill still ends the session without closure, and is `partial` after any skipped fork | `response_inherit_program_rejected` |
| Daemon dies while a response mark is live | The fork deny keeps refusing that session (and only it) until the mark's lease ends or the watchdog removes the links; an expired mark refuses nothing; the next daemon start removes every mark and zeroes `RESP_ACTIVE` before it attaches the program, with `response_enabled = false` as well | `response_mark_scope` |
| A net program fails to load or attach | File and exec tier unchanged; network state `partial` or `unavailable`; program in `hooks_failed`; coverage `degraded` | `net_attach_failure_is_coverage` |
| Daemon dead and heartbeat stale (network) | The pinned net links keep counting until the watchdog removes them; after that no net program runs and every connect and DNS exchange proceeds (fail open) | `net_fail_open_on_watchdog` |
| Flow map full | The connect or send proceeds; that destination is missing from the flow rows until the next drain empties the map; `net.kernel.flow_full` rises and a coverage event carries `network.drops.flow_full` | `net_flow_map_full_counted` |
| DNS parser rejected by the verifier | Flows and tagged connects are still recorded; `cgroup_skb_ingress` in `hooks_failed`, network state `partial`, `dns_learning` `off`, coverage `degraded`; nothing is learned, so egress reports `dns_unavailable` and denies nothing | `dns_reject_falls_back` |
| DNS-learning map full | The reply reaches the client; its new addresses are not learned (a tagged connect to one reads `never_learned`); `net.kernel.dns_full` rises and a coverage event carries `network.drops.dns_full` | `dns_map_full_counted` |
| Thousands of query sockets within the time a resolver takes to answer | A socket has four places in `DNS_SOCK` (3072 in all), and a new query takes the oldest of its four. A reply to a socket that lost its row reaches the client and is not learned: `net.kernel.dns_sock_full` counts each, and a coverage event carries `network.drops.dns_sock_full`. A socket that stays connected to the resolver keeps its row while it gets replies (`connected_resolver_socket_stays_known`); once lost, the row comes back only with a new connect, and each reply until then is counted. By calculation it loses its row in one of 23 cases when 1000 new sockets ask within one such wait. A rate that leaves each query its reply loses nothing and counts nothing (`dns_queries_on_every_cpu_learned`), also when two CPUs take free places of one group at the same moment (`dns_sockets_of_two_cpus_get_two_rows`). | `dns_sock_flood_keeps_learning` |
| Resolver list empty or unreadable | Every program stays attached and network state stays `active`; `dns_learning` is `off` and a coverage event says so; replies are not parsed. A configured list with no usable address is an empty list, not a fallback to `/etc/resolv.conf` | `dns_reject_falls_back` |

## Notes

**Agent OOM.** `agent_oom_same_as_crash` runs the daemon in a transient
systemd unit with `MemoryMax=256M` and the test-only `--test-alloc-balloon`
flag (in the VM test build only, the `vm-tests` feature), which makes the
daemon allocate memory until the cgroup's OOM killer ends it. A memcg OOM
kill is a SIGKILL, so the outcome is
the crash row's. On a host with `vm.panic_on_oom=2` (the NixOS test VM sets it)
even a cgroup-confined OOM panics the kernel, so the scenario sets it to 1 while
it runs and restores it afterwards. The scenario reads the program file before
the start: where the program is not locked in memory, the kernel can otherwise
spend a minute and more evicting and re-reading its pages at the cap before it
kills. `kill_at_the_cap_comes_at_once` does not read it, drops the page cache,
takes the cap of the shipped unit and leaves the watchdog's timer off, whose
passes end such a standstill: the kill has to come within 2 s.

**Memory cap.** The shipped units set `MemoryMax=1G` (provisional until a
7-day soak). In the test VMs (4 CPUs, 4 GB) a start stays below 140 MiB, about
50 of them for the BPF programs and maps, also on a system that gives huge pages
to every process, which the daemon refuses for itself and its children
(`start_memory_stays_bounded`). With more CPUs it needs more, because some maps
and the allocator keep memory for each CPU; that was not measured. The first
start on a host can add page cache, most of it the program file: 32 and 43 MiB
were measured. Page cache counts towards the cap and is reclaimed first, but for
the daemon's program, about 16 MiB, which it locks in memory
(docs/limitations.md, "The daemon's program stays in memory"). At the cap the kernel's OOM
killer ends a scan worker first, and the daemon only when there is none, and
`OOMPolicy=continue` keeps systemd from stopping the rest: a
scan worker is the scanner-worker row, the daemon is the agent OOM row, and
systemd starts it again. On a host with `vm.panic_on_oom=2`, reaching the cap
panics the kernel; do not combine the two.

**Host out of memory.** `host_oom_spares_the_daemon` fills the memory of
the host for 180 s, and again with 360 MB of page cache in the service's
cgroup. The daemon may not be killed, no heartbeat may get 30 s old, and the
agent may not open its file. Before that the agent tries the control files of
the service's cgroup and of its slice, and the slice is frozen.
`host_oom_daemon_is_back_in_time` kills the daemon four times while the memory
is full. Each time the next one has to beat, and the agent may not open its
file, before the 30 s are over; it is red without the setting for `init.scope`.
`host_oom_restart_reported` promises no time and prints them: it kills the
daemon while the memory is full, and puts more into the cgroup than `MemoryMin=`
keeps. It fails when no daemon comes back that loads and refuses the agent its
file, and when one that has beaten goes silent for 30 s again while it loads. So
it is green when enforcement stopped, as it did in most of its rounds before
systemd had memory of its own: [limitations](limitations.md), "A host that runs
out of memory", has the numbers. The watchdog is not protected: while the memory
is full its passes come late or time out, and `trueroot status` answers late
too, in the tests about when there was memory again. Failing open after
`heartbeat_timeout_s` does not depend on it, the kernel does that.

**Frozen daemon.** The watchdog runs every 10 s. It judges a live daemon only
after watching it for 3 s, and one heartbeat in that time clears it unless it
is stopped, so an old heartbeat after a suspend, a paused VM or a clock jump is
not taken for a freeze. It also leaves a live daemon alone on the first pass
after a suspend.

- *Stopped* (`T`) at both ends of those 3 s: resumed on the first pass,
  however fresh its heartbeat.
- *Its cgroup v2 frozen*, or that of one of its threads
  (`watchdog_thaws_frozen_thread`), by itself or from above: handled as
  stopped. What counts is `cgroup.freeze`, not `frozen` in `cgroup.events`,
  which stays 0 while any task there cannot be frozen
  (`watchdog_thaws_beside_unfreezable`). The pass writes 0 to each
  `cgroup.freeze` that reads 1, from the threads' cgroups up, then sends
  SIGCONT (`watchdog_thaws_daemon_cgroup`). So `systemctl freeze trueroot`
  is undone too, and so is a freeze of `trueroot.slice`: stop the watchdog's
  timer first. A freeze of `system.slice` does not reach the daemon, but it
  stops the watchdog: until it ends, no pass resumes or unpins anything.
- *Its cgroup v2 cannot be read*, because it is gone or something is mounted
  over it: an ERROR on every pass and a coverage event at most once a minute,
  since a freeze would not be seen. Nothing under the mount is written to
  (`watchdog_ignores_covered_cgroup`).
- *Traced, hung or starved of CPU*, with a heartbeat older than
  `heartbeat_timeout_s` (a traced one also when there is no heartbeat to
  read): an ERROR on every pass and a coverage event at most once a minute
  (`tamper: daemon_frozen` only when traced). After 30 such passes in a row,
  about 5 minutes, it is killed for a restart, at most once an hour. A cgroup
  v1 freeze looks like a hang. Only the unit tests of the decision cover this
  case, not a VM scenario.
- *Wrong pid file*: when the pid file does not name the process whose pid is
  in the pinned `CONFIG` map, and that process runs trueroot's executable,
  the pass judges that process and reports `tamper: pid_file_wrong`
  (`watchdog_ignores_wrong_pid_file`). A pid file without the start time
  counts as wrong.
- *Unknown*: the daemon's lock is held, but its pid file names no running
  process, and neither does the map. Normal for a pass or two around a start or an exit; after 30
  passes in a row it is reported like a hang, and nothing is killed.
- *Dead*: unpinned as before; none of the above delays it.

The kill is a SIGKILL, so the links stay pinned for the next daemon to adopt.
It needs a service manager to start one. systemd's `WatchdogSec=` is not
used: it cannot tell a slow daemon from a stopped one and always kills. The
watchdog reads `/proc` through an instance of its own, so a mount over
`/proc/<pid>` does not hide the daemon from it
(`watchdog_sees_past_covered_proc`); where it cannot get one it logs a
warning and reads `/proc`. To debug the daemon, stop `trueroot-watchdog.timer` first; nothing then unpins a
dead daemon's links until it is started again.

**Root tamper: the 2 s gap.** The daemon checks every heartbeat (1 s) that
each of its links is still pinned under `/sys/fs/bpf/trueroot/links/`:
the pin must exist, must not be a symlink, and must open (`BPF_OBJ_GET`) as
the very link the daemon holds (same link id; a map, a program or another
link does not count). A pin that is gone is `links_removed`. Anything else in
its place is `links_replaced`: a symlink, a directory, another BPF object, or
a non-directory where `links/` belongs. bpffs has no regular files, so root
cannot plant one (`EACCES`). In both cases the daemon logs an ERROR, removes
any impostor, pins the link again and emits a coverage event with `tamper`
naming the kind and status `degraded`. That event keeps the tamper even when
the re-pin succeeds. `status.json` (`last_tamper`) and every later coverage
event (`trueroot coverage`: `last tamper: ... at <time>`) keep the latest
tamper until the daemon restarts.

The gap is a gap in the pins, not in the hooks. The daemon holds an fd for
every link it attached, so removing the pins detaches nothing while the
daemon lives. "Re-attach" therefore needs no new attach: the re-pin uses
those same links. What the gap does remove is crash survival. If the daemon
dies in the up-to-2 s window between the removal and the re-pin, nothing pins
the links and the kernel detaches them (fail-open), the same as after the
watchdog unpins. `root_tamper_unpin_detected` checks three things: the
trueroot program count never drops, the pins are back within 2 heartbeats,
and the re-pinned links survive a `kill -9` of the daemon.

An attacker with root can also kill the daemon itself. Tamper detection makes
pin removal visible and short-lived. It does not stop a root attacker.

Still undetected:

- `BPF_LINK_DETACH` on a link by id (`bpftool link detach id N`). This
  detaches the program while the pin and the daemon's fd stay, so the pin
  check passes.
- Removal of the `maps/` pins. Enforcement goes on while the daemon lives,
  but a restarted daemon starts with empty maps (tags lost).
- A tamper that is made and undone between two heartbeats.
- Root killing the daemon. The watchdog and the heartbeat timeout handle that
  (the crash row).

**Self-protection (W1).** At T2, a lineage tagged `AGENT`, `PKG_INSTALL`,
`AGENT_UNSAFE_LAUNCH` or `ORPHAN_OF` (not `PKG_MANAGER` or the web tags;
the self class's rule; the mask also holds `HANDOFF`, which nothing sets
yet, so no test covers it) is refused, with `EPERM`, any signal but 0 to the
daemon or a process it started, a scan worker or a helper (`task_kill`;
`selfprot_covers_a_scan_worker`), any resource limit set on one of them
(`task_setrlimit`; the same scenario), any ptrace access to one of them,
including opens of `/proc/<pid>/mem` (`ptrace_access_check`; that open
fails with `EACCES`),
an open of their `/proc/<pid>/` or `task/<tid>/` `environ`, `maps`, `smaps`,
`smaps_rollup`, `numa_maps`, `pagemap` or `auxv`, or of any of their `/proc`
files for writing (`proc_file_open`, on `file_open`, before the 6.15+
`CAP_PERFMON` read path), an open for writing of a control file of the
daemon's cgroup v2 or one below it, or of one above it except
`cgroup.procs`, `cgroup.threads` and `cgroup.subtree_control`
(`cgroup_file_open`, on `file_open`; `daemon_cgroup_guarded`), an unmount, a
move or a mount onto the bpffs that holds the pins (`sb_umount`, `move_mount`, `sb_mount`), every
read-write `BPF_OBJ_GET` of a pin (`bpf`; a read-only or write-only one
is left to the kernel, which opens a link or program pin only read-write,
and to `bpf_map`), a new fd for the daemon's links (`bpf`), maps
(`bpf_map`) and programs (`bpf_prog`), by id or by pin, so
`bpftool link detach id N` cannot get the link (these three answer
`ENOENT`, not `EPERM`, so a tagged `bpftool prog list` skips trueroot's
objects as if they were gone); a `BPF_PROG_LOAD` of a
program that runs as kernel code (kprobe, tracepoint, perf_event,
raw_tracepoint and its writable form, tracing, struct_ops, ext, lsm) or
that from 6.13 can signal the daemon (sched_cls, xdp, cgroup_skb,
syscall) (`bpf`), and a module or kexec
image from a file (`kernel_read_file`) or from memory (`kernel_load_data`),
or a module autoload such as `ip link add ... type dummy`
(`kernel_module_request`; the `modprobe` the kernel starts is outside the
lineage), so it cannot load kernel code that drops events; and, with
`EACCES`, writes
and namespace changes to the `trueroot.self` class (the pin root, the state
directory, the run directory, `ecs_dir` and `forward_dir`, the config file,
the catalogue, the binary and its unit file, and the tracefs `kprobe_events`, `uprobe_events` and `dynamic_events`),
including a rename over one of those files. Each refusal is a
`self_protection` or `policy_match` record, except that one process
repeating the same refusal (same hook, target and detail; for the three
by-id gets, the same hook, whatever the id) within 10 s of its record makes
no new one: the repeats are counted, every one is still refused, and the
next record after the 10 s carries the count
(`lineage.self_protection.suppressed`). For `file_send_sigiotask` all processes
outside every guarded lineage count as one. A refused `BPF_PROG_LOAD` of at
most 8 instructions with no name, the shape of a libbpf feature probe, is
marked `probe_shaped` and still refused and recorded. With `enforce_enabled = false`
(the shipped default) nothing is refused and every case is reported with
`effective: audit`. Below T2 the sixteen process, `/proc`, cgroup, mount, BPF
and kernel-code hooks are not attached (`self_protection.state` is `off` with
the reason); the file class still reports through the inode twins. At T2 it is
`enforce` or `audit`, or `partial`, with the reason and `degraded` coverage,
when the by-id guard does not know all of trueroot's own objects. A restart keeps that guard complete
(`selfprot_own_ids_after_restarts`), and its new maps and links are guarded
from the start (`selfprot_new_objects_while_seeding`). Any
lineage, tagged or not, is refused a signal that the kernel would send the
daemon, a scan worker or a helper for a file (`F_SETOWN` with `O_ASYNC`;
`file_send_sigiotask`; `kernel_sent_signal_refused`,
`kernel_sent_signal_spares_a_scan_worker`): the kernel does not say who asked
for it, and none of them asks for any. Not
stopped:

- untagged root, which is the root tamper row above. Its module, kexec and
  kernel-type BPF program loads, its signals that stop the daemon and its
  moves of the daemon to another cgroup go ahead and are recorded (`record_only`, `selfprot_untagged_recorded`), at
  low severity, or medium for a signal not sent by PID 1 or the watchdog;
  records over the budget are counted in `drops.record_only_limited`;
- a move of the daemon to another cgroup by a tagged process that may write
  that cgroup's `cgroup.procs`: it is recorded at high severity
  (`cgroup_attach_task`), and the guard follows the daemon there;
- a tagged process asking PID 1 to stop the unit (`systemctl stop
  trueroot`): systemd, not the tagged process, sends the signal;
- anything while the heartbeat is stale: enforcement falls open, and so does
  self-protection (with the G3, G4 and launch-guard denies;
  `stale_heartbeat_fails_open_w1`, a stopped daemon, all refused again
  within two heartbeats of it resuming);
- a lazy unmount of, or a mount over, a directory above the pins' bpffs
  (`umount -l /sys`, a mount on `/sys/fs`), and a `mount(2)` `MS_MOVE` of
  it (older util-linux `mount --move`): those name the bpffs only through
  an ancestor or a source string (see `docs/limitations.md`,
  Self-protection);
- the daemon's other `/proc` files read (`stat`, `status`, `cmdline`, what
  `ps` reads), `process_madvise(2)` on it, and a `perf_event_open(2)`
  kprobe or uprobe event, which needs no tracefs file.

Until a VM run on each leg, the item-5 cases (`environ` through
`oom_score_adj_write`, `umount_pins`, `move_mount_pins`, `mount_onto_pins`,
`kprobe_events`, `uprobe_events`, `dynamic_events`) are written, not seen:
fedora (7.2) read `/proc/<daemon>/environ` despite the ptrace hook's
`denied` record before `proc_file_open` existed.

**Refused at start.** Three conditions are found before the sensor's programs
load, and no VM leg has any of them, so they are covered by unit tests
(`crates/trueroot/tests/kernel_fix.rs`, `crates/trueroot/tests/probe.rs`) and
have no row above. `refused_kernel_removes_all_pins` also runs the first one,
with a test switch in place of such a kernel:

- A kernel known to lack the fix for CVE-2026-72110: nothing is loaded, tier
  `Tx`, one error naming the CVE and the first fixed build, and
  `kernel_check` in `status.json` says `affected`. Everything an earlier
  daemon left pinned is removed. With `allow_affected_kernel = true` the daemon
  loads, warns, and says so in the reasons in `status.json` and coverage events.
- A minimal fentry program that cannot attach: `Tx` with the error. If only
  an LSM program cannot attach, `T1` with the error.
- `lockdown=confidentiality`: `Tx`; the kernel rejects every program that
  reads kernel memory.

`expect_tier_exit_codes` checks that no leg's kernel is refused, and the tier
scenarios that the test attach succeeds on them.

**Store disk full.** `store_disk_full_keeps_running` puts `state_dir` (and so
the store) on a 4 MiB tmpfs. The ECS sink (`/var/log/trueroot/ecs`) stays on
another filesystem.
