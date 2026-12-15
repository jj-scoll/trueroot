# The `nixos_switch` benchmark (`nix build .#bench-nixos`): a package, not a
# check, so `nix flake check` and the per-PR job never run it.
#
# One node, four specialisations. An arm is a pair: `off-a`/`off-b` with the
# module disabled, `on-a`/`on-b` with it enabled (shipped catalogue and
# policy). The timed region is `switch-to-configuration test` from `-a` to
# `-b`; no evaluation and no build, so this is not a full `nixos-rebuild
# switch`. `-b` differs from `-a` by the same three things in both pairs:
# one extra package, one /etc file, and `oneshots` oneshot units that
# restart, each running `execsPerUnit` short commands (with a single unit
# the timed switch was shorter than a second).
{ pkgs, self }:
let
  pkg = self.packages.${pkgs.stdenv.hostPlatform.system}.default;

  oneshots = 40;
  execsPerUnit = 25;
  unitNames = builtins.genList (i: "trueroot-bench-oneshot-${toString i}") oneshots;

  # What a oneshot runs. Its store path differs between the variants, so
  # every unit changes and restarts on the timed switch.
  work =
    variant:
    pkgs.writeShellScript "trueroot-bench-work-${variant}" ''
      for _ in $(${pkgs.coreutils}/bin/seq ${toString execsPerUnit}); do
        ${pkgs.coreutils}/bin/true
      done
      echo variant ${variant}
    '';

  variantB =
    { lib, pkgs, ... }:
    {
      environment.systemPackages = [ pkgs.hello ];
      environment.etc."trueroot-bench/variant".text = "b\n";
      systemd.services = lib.genAttrs unitNames (_: {
        serviceConfig.ExecStart = work "b";
      });
    };

  off = lib: { services.trueroot.enable = lib.mkForce false; };

  commit = self.rev or (pkgs.lib.removeSuffix "-dirty" (self.dirtyRev or "unknown"));
  dirtyFlag = if self ? rev then "" else " --dirty";
in
pkgs.testers.runNixOSTest {
  name = "trueroot-bench-nixos";

  nodes.machine =
    { lib, pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];

      # As nix/tests/vm.nix.
      virtualisation.memorySize = 2048;
      virtualisation.cores = 2;

      services.trueroot.enable = true;

      environment.systemPackages = [ pkg.vmtest ];
      environment.etc."trueroot-bench/variant".text = lib.mkDefault "a\n";

      # Each restarts on a switch that changes it (`-a` to `-b`).
      systemd.services = lib.genAttrs unitNames (_: {
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = lib.mkDefault (work "a");
        };
      });

      specialisation = {
        off-a.configuration = off lib;
        off-b.configuration = {
          imports = [ variantB ];
        }
        // off lib;
        on-a.configuration = { };
        on-b.configuration = {
          imports = [ variantB ];
        };
      };

      # The harness calls both binaries by their FHS paths, as the Lima legs
      # do; `off-*` has no trueroot in the system path.
      systemd.tmpfiles.rules = [
        "d /usr/local/bin 0755 root root -"
        "L+ /usr/local/bin/trueroot - - - - ${pkg}/bin/trueroot"
        "L+ /usr/local/bin/trueroot-vmtest - - - - ${pkg.vmtest}/bin/trueroot-vmtest"
      ];
    };

  testScript = ''
    # A switch starts a newly wanted unit only through a target that is
    # already active, so the boot must be over before the first arm.
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("trueroot")
    machine.wait_until_succeeds(
        "/usr/local/bin/trueroot status | grep -q 'tier: T2'", timeout=60
    )
    # Specialisations live under the booted system.
    base = machine.succeed("readlink -f /run/current-system").strip()

    status, out = machine.execute(
        "/usr/local/bin/trueroot-vmtest bench nixos_switch --distro nixos"
        f" --nixos-base {base} --out /tmp/nixos.json --commit ${commit}${dirtyFlag} 2>&1",
        timeout=3600,
    )
    print(out)
    machine.execute(
        "/usr/local/bin/trueroot-vmtest bench summary /tmp/nixos.json --markdown"
        " > /tmp/summary.md"
    )
    machine.copy_from_machine("/tmp/nixos.json")
    machine.copy_from_machine("/tmp/summary.md")
    assert status == 0, f"trueroot-vmtest bench nixos_switch exited {status}"
  '';
}
