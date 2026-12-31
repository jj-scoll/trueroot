# services.trueroot: the daemon, its watchdog timer, and the files it reads
# from /etc/trueroot.
#
# A switch that changes any store path the catalogue may name (the system
# path), the catalogue or the policy reloads the daemon (SIGHUP) instead of
# leaving the old inodes in the kernel maps until the 30 s re-resolve.
self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.trueroot;
  toml = pkgs.formats.toml { };
  assets = ../crates/trueroot/assets;
  shippedPolicy = assets + "/policy.toml";

  configFile = toml.generate "trueroot-config.toml" cfg.settings;
  stateDir = cfg.settings.state_dir or "/var/lib/trueroot";
  runDir = cfg.settings.run_dir or "/run/trueroot";

  # The daemon has no policy-path key. At start it loads
  # state_dir/policy/active.toml, else its compiled-in shipped policy; it
  # reads pending.toml only on SIGHUP. So the configured policy is handed
  # over after start (and on reload) with `trueroot policy apply`, which
  # stages pending.toml, sends SIGHUP and waits until the daemon has made it
  # active.toml or refused it. A load that takes longer than that wait goes on
  # with pending.toml still there. Skipped when the policy is already the
  # active one. All of it has to fit into the 90 s that systemd gives the
  # command: 30 s here, 35 s for the check and 18 s for the daemon.
  #
  # The daemon installs its SIGHUP handler and loads its start policy
  # before it first writes status.json, so a status.json carrying $MAINPID
  # means the SIGHUP is safe (an earlier one would kill it) and lands after
  # the start load. Exits non-zero on failure; the unit ignores that (`-`),
  # so a rejected policy is logged and the daemon keeps the policy it has.
  #
  # It reads the policy from /etc, not from its store path: the unit file
  # then stays the same when only the policy changes, so a switch reloads
  # (X-Reload-Triggers) instead of restarting the daemon.
  applyPolicy = pkgs.writeShellScript "trueroot-apply-policy" ''
    set -u
    mainpid=$1
    policy=/etc/trueroot/policy.toml
    if ${pkgs.diffutils}/bin/cmp -s "$policy" ${lib.escapeShellArg "${stateDir}/policy/active.toml"}; then
      exit 0
    fi
    status=${lib.escapeShellArg "${runDir}/status.json"}
    seen=0
    for _ in $(${pkgs.coreutils}/bin/seq 300); do
      if [ "$(${pkgs.jq}/bin/jq -r .pid "$status" 2>/dev/null)" = "$mainpid" ]; then
        seen=1
        break
      fi
      ${pkgs.coreutils}/bin/sleep 0.1
    done
    if [ "$seen" != 1 ]; then
      echo "services.trueroot.policy ($policy) was not applied; the daemon did not write $status for pid $mainpid within 30s (a SIGHUP now could kill it before its handler is installed)" >&2
      exit 1
    fi
    if ! ${cfg.package}/bin/trueroot policy apply "$policy"; then
      if ${pkgs.diffutils}/bin/cmp -s "$policy" ${lib.escapeShellArg "${stateDir}/policy/pending.toml"}; then
        echo "services.trueroot.policy ($policy) is not in force yet; until it is, the daemon keeps its current policy" >&2
      else
        echo "services.trueroot.policy ($policy) was not applied; the daemon keeps its current policy" >&2
      fi
      exit 1
    fi
  '';
in
{
  options.services.trueroot = {
    enable = lib.mkEnableOption "trueroot, the lineage-aware desktop EDR daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "trueroot.packages.\${system}.default";
      description = "The trueroot package.";
    };

    settings = lib.mkOption {
      type = toml.type;
      default = { };
      example = {
        heartbeat_timeout_s = 30;
        retention_days = 14;
      };
      description = ''
        Written to /etc/trueroot/config.toml. Every key is optional and
        unknown keys are ignored; see crates/trueroot/src/config.rs.
        A change restarts the daemon.
      '';
    };

    catalogue = lib.mkOption {
      type = lib.types.path;
      default = assets + "/catalogue.toml";
      defaultText = lib.literalExpression "crates/trueroot/assets/catalogue.toml";
      description = "Tag catalogue, installed as /etc/trueroot/catalogue.toml.";
    };

    policy = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = if builtins.pathExists shippedPolicy then shippedPolicy else null;
      defaultText = lib.literalExpression "crates/trueroot/assets/policy.toml, or null when the source has none";
      description = ''
        Policy (audit mode by default), installed as
        /etc/trueroot/policy.toml and applied with `trueroot policy
        apply` after every start and reload unless it is already
        `state_dir/policy/active.toml`. A rejected policy is logged and
        the daemon keeps the one it has. Null leaves the policy to the
        daemon (its `active.toml`, else the shipped one).
      '';
    };

    watchdog.intervalSec = lib.mkOption {
      type = lib.types.ints.positive;
      default = 10;
      description = "How often `trueroot watchdog --once` runs.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    environment.etc."trueroot/config.toml".source = configFile;
    environment.etc."trueroot/catalogue.toml".source = cfg.catalogue;
    environment.etc."trueroot/policy.toml" = lib.mkIf (cfg.policy != null) { source = cfg.policy; };

    systemd.services.trueroot = {
      description = "trueroot lineage-aware EDR daemon";
      wantedBy = [ "multi-user.target" ];
      # This and the limits below: packaging/systemd/trueroot.service says why.
      startLimitIntervalSec = 0;
      # The daemon reads its config only at start.
      restartTriggers = [ configFile ];
      # A switch can move any catalogued executable to a new store path
      # (a new inode); SIGHUP re-resolves the catalogue at once.
      reloadTriggers = [
        config.system.path
        cfg.catalogue
      ]
      ++ lib.optional (cfg.policy != null) cfg.policy;
      serviceConfig = {
        ExecStart = "${cfg.package}/bin/trueroot daemon";
        # `-`: a rejected or failed policy apply is logged, never fatal.
        ExecStartPost = lib.optional (cfg.policy != null) "-${applyPolicy} $MAINPID";
        # The catalogue HUP first and unconditionally, so a failed policy
        # apply can never cost the catalogue refresh.
        ExecReload = [
          "${pkgs.coreutils}/bin/kill -HUP $MAINPID"
        ]
        ++ lib.optional (cfg.policy != null) "-${applyPolicy} $MAINPID";
        UnsetEnvironment = "MALLOC_CONF";
        Restart = "always";
        RestartSec = 1;
        RestartSteps = 6;
        RestartMaxDelaySec = 15;
        TimeoutStopSec = 90;
        KillMode = "process";
        MemoryMax = "1G";
        OOMPolicy = "continue";
        OOMScoreAdjust = -999;
        MemoryMin = "256M";
        Slice = "trueroot.slice";
      };
    };

    # packaging/systemd/trueroot.slice says why.
    systemd.slices.trueroot = {
      description = "trueroot daemon";
      sliceConfig = {
        MemoryMin = "256M";
        CPUWeight = 200;
      };
    };

    # Memory for PID 1; the file says why. As a package, because the host can have
    # settings of its own in systemd.units."init.scope". Those count only with
    # overrideStrategy = "asDropin", and are ignored without a message otherwise.
    systemd.packages = [
      (pkgs.runCommand "trueroot-init-scope" { } ''
        install -D -m 0644 ${../packaging/systemd/init.scope.d/10-trueroot.conf} \
          $out/lib/systemd/system/init.scope.d/10-trueroot.conf
      '')
    ];

    systemd.services.trueroot-watchdog = {
      description = "trueroot watchdog: unpin links if the daemon is dead, resume it if it is frozen";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${cfg.package}/bin/trueroot watchdog --once";
        UnsetEnvironment = "MALLOC_CONF";
        TimeoutStartSec = 30;
      };
    };

    # File integrity in alert mode: the daemon touches run_dir/fim/alert
    # on a finding, and this unit is failed while a finding is open. In
    # audit mode (the default) the file is never touched. Nothing is ordered
    # against it: it reports, it does not hold a login back.
    systemd.paths.trueroot-fim-alert = {
      description = "trueroot file integrity: a finding was reported in alert mode";
      wantedBy = [ "paths.target" ];
      pathConfig.PathChanged = "${cfg.settings.run_dir or "/run/trueroot"}/fim/alert";
    };

    systemd.services.trueroot-fim-alert = {
      description = "trueroot file integrity: failed while a finding is open";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${cfg.package}/bin/trueroot fim findings --open --exit-code";
        UnsetEnvironment = "MALLOC_CONF";
      };
    };

    systemd.timers.trueroot-watchdog = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "${toString cfg.watchdog.intervalSec}s";
        OnUnitActiveSec = "${toString cfg.watchdog.intervalSec}s";
        AccuracySec = "1s";
      };
    };
  };
}
