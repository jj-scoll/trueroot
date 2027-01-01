# nixosTest leg (`nix flake check`): the NixOS module end to end, the
# scenario suite on NixOS (`trueroot-vmtest run all --distro nixos`), and
# `nixos_switch_refreshes_catalogue` (plan risk 1: a switch changes the
# store path, so the inode, of a catalogued agent).
#
# Sharded: the check for `shard` of `shards` runs that shard of the
# scenarios (`--shard K/N`, `scenarios::shard`) in its own VM, so the
# shard checks build side by side. The module subtests after the
# scenarios run once, in shard 1.
{
  pkgs,
  self,
  shard ? 1,
  shards ? 1,
}:
let
  # Test-only stand-in for an AI agent CLI: a shell that the test catalogue
  # tags AGENT by name. Each version is a separate derivation, so a separate
  # store path and inode.
  ltAgent =
    version:
    pkgs.writeShellScriptBin "lt-agent" ''
      # lt-agent ${version} (trueroot nixosTest fixture)
      exec ${pkgs.bash}/bin/bash "$@"
    '';

  testPkgs = pkgs.extend (
    _final: _prev: {
      lt-agent = ltAgent "v1";
    }
  );

  # The VM test build: the scenarios pass the daemon's `--test-*` switches,
  # which the package leaves out. The module runs it too, so the test
  # builds trueroot once.
  pkg = self.packages.${pkgs.stdenv.hostPlatform.system}.default.override { vmTests = true; };

  # The shipped catalogue plus lt-agent, found by name in the shipped
  # search paths (`/run/current-system/sw/bin` among them).
  catalogue = pkgs.writeText "catalogue.toml" ''
    ${builtins.readFile ../../crates/trueroot/assets/catalogue.toml}

    [[entry]]
    id = "lt-agent"
    tags = ["AGENT"]
    exe = ["lt-agent"]
  '';

  # Not the shipped default: the shipped policy plus one audit rule on a
  # fixture file, so "the configured policy is in force" is observable.
  policy = pkgs.writeText "policy.toml" ''
    ${builtins.readFile ../../crates/trueroot/assets/policy.toml}

    [[object_class]]
    id = "nixos-fixture"
    hook = "file_open"
    paths = ["/var/lib/trueroot-fixture/secret"]

    [[rule]]
    id = "audit.nixos-fixture"
    object_class = "nixos-fixture"
    tags = ["AGENT"]
    action = "deny"
    mode = "audit"
  '';

  shardArg = "${toString shard}/${toString shards}";
in
assert pkgs.lib.assertMsg (
  shard >= 1 && shard <= shards
) "vm.nix: shard ${shardArg} is out of range";
testPkgs.testers.runNixOSTest {
  name = "trueroot-vm-shard${toString shard}";

  nodes.machine =
    { lib, pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];

      virtualisation.memorySize = 2048;
      virtualisation.cores = 2;

      services.trueroot = {
        enable = true;
        package = pkg;
        inherit catalogue policy;
      };

      environment.systemPackages = [
        pkg.vmtest
        pkgs.lt-agent
      ];

      # Same name, different derivation: after a switch to `alt`,
      # /run/current-system/sw/bin/lt-agent resolves to another inode.
      specialisation.alt.configuration = {
        environment.systemPackages = [ (lib.hiPrio (ltAgent "v2")) ];
      };

      # A policy `trueroot policy apply` refuses (a rule without a class).
      specialisation.badpolicy.configuration = {
        services.trueroot.policy = lib.mkForce (
          pkgs.writeText "bad-policy.toml" ''
            version = 1

            [[rule]]
            id = "broken"
          ''
        );
      };

      # A daemon that never writes status.json: `daemon` is `sleep infinity`,
      # every other subcommand is the real binary. The policy differs from
      # active.toml so applyPolicy does not exit at its cmp, and must give
      # up waiting for the status file.
      specialisation.nostatus.configuration = {
        services.trueroot.package = lib.mkForce (
          pkgs.writeShellScriptBin "trueroot" ''
            if [ "''${1:-}" = daemon ]; then
              exec ${pkgs.coreutils}/bin/sleep infinity
            fi
            exec ${pkg}/bin/trueroot "$@"
          ''
        );
        services.trueroot.policy = lib.mkForce (
          pkgs.writeText "nostatus-policy.toml" ''
            ${builtins.readFile policy}

            # nostatus: differs from active.toml
          ''
        );
      };

      # The scenarios (shared with the Lima legs) run their own daemon from
      # /usr/local/bin and fixtures from FHS paths. This shim is test-only.
      systemd.tmpfiles.rules = [
        "d /usr/local/bin 0755 root root -"
        # renamed_agent_copy_not_tagged copies lt-agent here.
        "d /usr/local/sbin 0755 root root -"
        "L+ /usr/local/bin/trueroot - - - - ${pkg}/bin/trueroot"
        "L+ /usr/local/bin/trueroot-vmtest - - - - ${pkg.vmtest}/bin/trueroot-vmtest"
        "L+ /bin/true - - - - ${pkgs.coreutils}/bin/true"
        # web_runtime_tags' detached payload is `exec /bin/sleep 30`.
        "L+ /bin/sleep - - - - ${pkgs.coreutils}/bin/sleep"
        "L+ /usr/bin/id - - - - ${pkgs.coreutils}/bin/id"
        "L+ /usr/bin/cp - - - - ${pkgs.coreutils}/bin/cp"
        # untagged_decoy_read_audited hard-links and renames a decoy.
        "L+ /usr/bin/ln - - - - ${pkgs.coreutils}/bin/ln"
        "L+ /usr/bin/mv - - - - ${pkgs.coreutils}/bin/mv"
        # daemon_cgroup_guarded's tagged shell makes a cgroup.
        "L+ /usr/bin/mkdir - - - - ${pkgs.coreutils}/bin/mkdir"
        "L+ /usr/bin/sleep - - - - ${pkgs.coreutils}/bin/sleep"
        "L+ /usr/bin/setsid - - - - ${pkgs.util-linux}/bin/setsid"
        # The av_*holder* and opener_* scenarios mount an overlay or have a
        # process with its own mounts.
        "L+ /usr/bin/mount - - - - ${pkgs.util-linux}/bin/mount"
        "L+ /usr/bin/umount - - - - ${pkgs.util-linux}/bin/umount"
        "L+ /usr/bin/unshare - - - - ${pkgs.util-linux}/bin/unshare"
        # A fixture that runs as an ordinary user.
        "L+ /usr/bin/runuser - - - - ${pkgs.util-linux}/bin/runuser"
        # unsafe_launch_without_tty_tagged starts its unattended agent in a
        # transient unit: this shell holds /dev/hvc0 as its terminal.
        "L+ /usr/bin/systemd-run - - - - ${pkgs.systemd}/bin/systemd-run"
        # Scenarios ignore a failed cleanup, so one without its tool goes
        # unseen. The av_*holder* and web_unit_* ones stop and reset such a
        # unit between runs; the response ones end what they left behind.
        "L+ /usr/bin/systemctl - - - - ${pkgs.systemd}/bin/systemctl"
        "L+ /usr/bin/pkill - - - - ${pkgs.procps}/bin/pkill"
        "L+ /usr/bin/kill - - - - ${pkgs.util-linux}/bin/kill"
        # kill_lineage_spares_other_session notes a stray signal with `touch`;
        # a failed request lists its files with `ls`.
        "L+ /usr/bin/touch - - - - ${pkgs.coreutils}/bin/touch"
        "L+ /usr/bin/ls - - - - ${pkgs.coreutils}/bin/ls"
        # opener_with_a_library_on_an_overlay reads an owner as a user sees it.
        "L+ /usr/bin/stat - - - - ${pkgs.coreutils}/bin/stat"
        "L+ /usr/bin/python3 - - - - ${pkgs.python3}/bin/python3"
        "L+ /usr/bin/sudo - - - - /run/wrappers/bin/sudo"
        # web_marker_batch's batch runs `find -perm -4000` from the scenario PATH.
        "L+ /usr/bin/find - - - - ${pkgs.findutils}/bin/find"
        # cred_system_by_lineage's tail adds and removes a scratch user.
        "L+ /usr/bin/useradd - - - - ${pkgs.shadow}/bin/useradd"
        "L+ /usr/bin/userdel - - - - ${pkgs.shadow}/bin/userdel"
        # selfprot_module_request adds a dummy link and checks and unloads
        # its module. The system path's kmod finds this kernel's modules.
        "L+ /usr/bin/ip - - - - /run/current-system/sw/bin/ip"
        "L+ /usr/bin/modinfo - - - - /run/current-system/sw/bin/modinfo"
        "L+ /usr/bin/modprobe - - - - /run/current-system/sw/bin/modprobe"
        # The policy scenarios tell openers apart by inode (/usr/bin/cat vs
        # an `except_openers` copy of /usr/bin/head). nixpkgs coreutils is one
        # multicall binary, so copies (dispatching on argv[0]), not links.
        "C /usr/bin/cat - - - - ${pkgs.coreutils}/bin/coreutils"
        "C /usr/bin/head - - - - ${pkgs.coreutils}/bin/coreutils"
        # The object of the test policy's extra rule.
        "d /var/lib/trueroot-fixture 0755 root root -"
        "f /var/lib/trueroot-fixture/secret 0644 root root - fixture"
      ];
    };

  testScript = ''
    import json
    import re

    def assert_configured_policy_in_force(phase, already_active=False):
        # The daemon loads active.toml (else the shipped policy) at start;
        # the module must then apply services.trueroot.policy, unless that
        # already is active.toml (already_active). Generations survive
        # restarts (pinned maps), so "past the start value" is measured
        # against this invocation's own start load.
        inv = machine.succeed("systemctl show -p InvocationID --value trueroot").strip()
        log = machine.succeed(f"journalctl -b _SYSTEMD_INVOCATION_ID={inv} -o cat")
        applied = [int(g) for g in re.findall(r"applied: generation (\d+)", log)]
        assert applied, f"{phase}: no policy load logged:\n{log}"
        st = json.loads(machine.succeed("trueroot status --json"))["status"]["policy"]
        assert st["last_error"] is None, f"{phase}: policy error: {st['last_error']}"
        if already_active:
            assert "/active.toml applied: generation" in log, (
                f"{phase}: the start load did not take active.toml:\n{log}"
            )
            assert applied == [st["generation"]], (
                f"{phase}: generation {st['generation']}, but the loads were {applied}"
            )
        else:
            assert st["generation"] > applied[0], (
                f"{phase}: generation {st['generation']} is still the start load's "
                f"{applied[0]}: services.trueroot.policy was not applied"
            )
        machine.succeed("cmp ${policy} /var/lib/trueroot/policy/active.toml")
        # The extra rule is live: an AGENT open of its object is reported,
        # and not only by a daemon that ran before.
        matches = (
            "cat /var/log/trueroot/ecs/events-*.jsonl"
            " | grep policy_match | grep -c audit.nixos-fixture || true"
        )
        before = int(machine.succeed(matches))
        machine.succeed("lt-agent -c 'cat /var/lib/trueroot-fixture/secret >/dev/null'")
        machine.wait_until_succeeds(f"test $({matches}) -gt {before}", timeout=15)

    machine.wait_for_unit("trueroot")
    machine.wait_until_succeeds("trueroot status | grep -q 'tier: T2'", timeout=60)
    machine.succeed("systemctl is-active trueroot-watchdog.timer")
    # Specialisations live under the booted system, not under `alt`.
    base = machine.succeed("readlink -f /run/current-system").strip()

    with subtest("nixos_policy_applied_at_start"):
        assert_configured_policy_in_force("first start")
        print("ok nixos_policy_applied_at_start")

    with subtest("vmtest nixos shard ${shardArg}"):
        # The scenarios start and kill their own daemons and write
        # /etc/trueroot/*.toml, so the module's daemon and watchdog stand
        # down and the /etc links are replaced by plain files meanwhile.
        machine.succeed("systemctl stop trueroot-watchdog.timer trueroot.service")
        machine.succeed("rm /etc/trueroot/config.toml /etc/trueroot/catalogue.toml")
        cmd = "trueroot-vmtest run all --distro nixos --shard ${shardArg}"
        status, out = machine.execute(f"{cmd} 2>&1", timeout=3600)
        print(out)
        assert status == 0, f"{cmd} exited {status}"
        machine.succeed(
            "ln -sfn /etc/static/trueroot/config.toml /etc/trueroot/config.toml",
            "ln -sfn /etc/static/trueroot/catalogue.toml /etc/trueroot/catalogue.toml",
            "rm -f /var/log/trueroot/ecs/events-*.jsonl",
            "systemctl start trueroot.service trueroot-watchdog.timer",
        )
        machine.wait_until_succeeds("trueroot status | grep -q 'tier: T2'", timeout=60)
        # The scenarios leave state_dir/policy empty: the restarted daemon
        # starts on the shipped policy and the module re-applies ours.
        assert_configured_policy_in_force("restart")
  ''
  + pkgs.lib.optionalString (shard == 1) ''
    with subtest("nixos_frozen_daemon_resumed"):
        # The module's own daemon, limits and watchdog timer.
        limits = machine.succeed(
            "systemctl show -p MemoryMax -p MemoryMin -p Slice -p OOMPolicy -p OOMScoreAdjust -p KillMode -p RestartMaxDelayUSec trueroot"
        ).split()
        assert sorted(limits) == [
            "KillMode=process",
            "MemoryMax=1073741824",
            "MemoryMin=268435456",
            "OOMPolicy=continue",
            "OOMScoreAdjust=-999",
            "RestartMaxDelayUSec=15s",
            "Slice=trueroot.slice",
        ], limits
        limits = machine.succeed("systemctl show -p MemoryMin -p CPUWeight trueroot.slice").split()
        assert sorted(limits) == ["CPUWeight=200", "MemoryMin=268435456"], limits
        # What PID 1 is kept, so that it can start the next daemon.
        kept = machine.succeed("cat /sys/fs/cgroup/init.scope/memory.min").strip()
        assert kept == "67108864", kept
        pid = machine.succeed("systemctl show -p MainPID --value trueroot").strip()
        machine.succeed(f"kill -STOP {pid}")
        machine.wait_until_succeeds(
            "journalctl -b -u trueroot-watchdog -p err -o cat"
            " | grep -q 'daemon frozen (stopped by a signal)'",
            timeout=30,
        )
        machine.wait_until_succeeds(
            "grep -h daemon_frozen /var/log/trueroot/ecs/events-*.jsonl", timeout=10
        )
        machine.wait_until_succeeds(f"grep -q '^State:.[RSD]' /proc/{pid}/status", timeout=10)
        now = machine.succeed("systemctl show -p MainPID --value trueroot").strip()
        assert now == pid, f"trueroot restarted: {pid} -> {now}"
        print("ok nixos_frozen_daemon_resumed")

    with subtest("nixos_frozen_daemon_restarted"):
        # Stopped again after every resume, the daemon is killed by the
        # watchdog and started by systemd, on links that stayed pinned.
        unpins = "journalctl -b -u trueroot-watchdog -o cat | grep -c 'links unpinned' || true"
        unpins_before = int(machine.succeed(unpins))
        for _ in range(90):
            now = machine.succeed("systemctl show -p MainPID --value trueroot").strip()
            if now not in ("0", pid):
                break
            machine.execute(f"kill -STOP {pid}")
            machine.sleep(1)
        else:
            raise Exception("the watchdog did not get the daemon restarted")
        machine.succeed(
            "journalctl -b -u trueroot-watchdog -p err -o cat"
            " | grep -q 'killing it for a restart'",
            "test -n \"$(ls -A /sys/fs/bpf/trueroot/links)\"",
        )
        # The unit is active before the daemon has loaded: ExecStartPost has
        # nothing to wait for when active.toml already is the policy.
        machine.wait_until_succeeds("trueroot status | grep -q 'tier: T2'", timeout=60)
        assert_configured_policy_in_force("watchdog restart", already_active=True)
        assert int(machine.succeed(unpins)) == unpins_before, "the links were unpinned"
        # The new daemon reads the exec and the kill of the watchdog from the
        # pinned ring, and knows it by the executable they share: low (21).
        # Picked out by its fields: a grep for its text also finds the exec
        # records of that grep. In the VM, since the driver can lose part of
        # an output as large as the whole feed. Every line must parse, but
        # for what follows the last newline: a record still being written.
        kills = (
            "${pkgs.jq}/bin/jq -ceRs 'split(\"\\n\")[:-1][] | fromjson"
            ' | select(.event.kind == "alert" and .event.action == "self_protection")'
            " | select(.lineage.self_protection"
            f' | .hook == "task_kill" and .target == "daemon pid {pid}, signal 9")'
            " | [.process.executable, .event.severity]'"
            " /var/log/trueroot/ecs/events-*.jsonl"
        )
        machine.wait_until_succeeds(kills, timeout=30)
        machine.sleep(1)  # for a second record, which there must not be
        got = [json.loads(line) for line in machine.succeed(kills).splitlines()]
        assert got == [["${pkg}/bin/trueroot", 21]], f"records of the watchdog's kill: {got}"
        print("ok nixos_frozen_daemon_restarted")

    with subtest("nixos_switch_refreshes_catalogue"):
        # Baseline: the v1 agent is tagged. Its children are bash, never sh,
        # so the only `sh` exec carrying AGENT can come from after the switch.
        machine.succeed("lt-agent -c true")
        machine.succeed("trueroot-vmtest expect-tag lt-agent AGENT")
        old_exe = machine.succeed("readlink -f /run/current-system/sw/bin/lt-agent")
        old_pid = machine.succeed("systemctl show -p MainPID --value trueroot")
        hups = "journalctl -b -u trueroot -o cat | grep -c 'SIGHUP: refreshing the catalogue' || true"
        hups_before = int(machine.succeed(hups))

        machine.succeed(f"{base}/specialisation/alt/bin/switch-to-configuration test")

        new_exe = machine.succeed("readlink -f /run/current-system/sw/bin/lt-agent")
        assert new_exe != old_exe, f"lt-agent did not move: {new_exe}"
        # Within 2 s of the switch, well under the 30 s periodic re-resolve.
        machine.succeed(
            "end=$(( $(date +%s%N) + 2000000000 )); "
            "while [ \"$(date +%s%N)\" -lt \"$end\" ]; do "
            "lt-agent -c 'exec /bin/sh -c true'; sleep 0.2; done"
        )
        machine.succeed("trueroot-vmtest expect-tag sh AGENT")
        # It was a reload (X-Reload-Triggers), not a restart.
        assert int(machine.succeed(hups)) > hups_before, "trueroot was not sent SIGHUP"
        new_pid = machine.succeed("systemctl show -p MainPID --value trueroot")
        assert new_pid == old_pid, f"trueroot restarted: {old_pid.strip()} -> {new_pid.strip()}"
        print("ok nixos_switch_refreshes_catalogue")

    with subtest("nixos_rejected_policy_keeps_daemon"):
        # A policy-only change reloads (the unit file is unchanged); the
        # rejected apply is logged, the reload still succeeds and the
        # daemon keeps running on the policy it had.
        old_pid = machine.succeed("systemctl show -p MainPID --value trueroot")
        hups_before = int(machine.succeed(hups))
        machine.succeed(f"{base}/specialisation/badpolicy/bin/switch-to-configuration test")
        machine.succeed("systemctl is-active trueroot")
        new_pid = machine.succeed("systemctl show -p MainPID --value trueroot")
        assert new_pid == old_pid, f"trueroot restarted: {old_pid.strip()} -> {new_pid.strip()}"
        assert int(machine.succeed(hups)) > hups_before, "the catalogue HUP was skipped"
        machine.succeed(
            "journalctl -b -u trueroot -o cat"
            " | grep -q 'services.trueroot.policy (/etc/trueroot/policy.toml) was not applied'"
        )
        machine.succeed("cmp ${policy} /var/lib/trueroot/policy/active.toml")
        st = json.loads(machine.succeed("trueroot status --json"))["status"]["policy"]
        assert st["last_error"] is None, f"policy error: {st['last_error']}"
        print("ok nixos_rejected_policy_keeps_daemon")

    with subtest("nixos_policy_wait_expiry"):
        # No status.json for the new MainPID: applyPolicy waits 30 s, logs
        # why it gave up and exits 1; the `-` prefix keeps the unit up.
        machine.succeed(f"{base}/specialisation/nostatus/bin/switch-to-configuration test")
        machine.wait_until_succeeds(
            "journalctl -u trueroot -b --no-pager | grep -q 'did not write'",
            timeout=60,
        )
        machine.wait_until_succeeds("systemctl is-active trueroot", timeout=30)
        machine.succeed(f"{base}/bin/switch-to-configuration test")
        machine.wait_until_succeeds("trueroot status --json", timeout=60)
        print("ok nixos_policy_wait_expiry")
  '';
}
