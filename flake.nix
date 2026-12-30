{
  description = "trueroot: lineage-aware Linux desktop EDR (Rust/aya). Dev shell is the toolchain source.";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f system);

      # Pinned nightly used only for the eBPF crate (-Z build-std=core).
      # Bump deliberately; flake.lock pins rust-overlay itself.
      nightlyDate = "2026-11-20";

      pkgsFor = system: import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };
    in
    {
      packages = forAll (system: {
        default = (pkgsFor system).callPackage ./nix/package.nix { inherit nightlyDate; };
      }
      # The `nixos_switch` benchmark. A package, not a check: `nix flake
      # check` and the per-PR job do not run it.
      // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
        bench-nixos = import ./nix/tests/bench.nix {
          pkgs = nixpkgs.legacyPackages.x86_64-linux;
          inherit self;
        };
      });

      nixosModules.default = import ./nix/module.nix self;

      # The nixosTest in two shards (nix/tests/vm.nix): each runs half the
      # scenarios in its own VM, and `nix flake check` builds them side by side.
      checks.x86_64-linux =
        let
          vm = shard: import ./nix/tests/vm.nix {
            pkgs = nixpkgs.legacyPackages.x86_64-linux;
            inherit self shard;
            shards = 2;
          };
        in
        {
          vm-shard1 = vm 1;
          vm-shard2 = vm 2;
        };

      devShells = forAll (system:
        let
          pkgs = pkgsFor system;

          # Userspace: stable (edition 2024 needs >= 1.85; project floor is 1.95).
          stable = pkgs.rust-bin.stable.latest.default.override {
            extensions = [ "rust-src" "rust-analyzer" "clippy" "rustfmt" ];
            # `cargo xtask dist` builds static musl binaries for both arches
            # (cargo-zigbuild, zig as the linker).
            targets = [ "x86_64-unknown-linux-musl" "aarch64-unknown-linux-musl" ];
          };

          nightly = pkgs.rust-bin.nightly.${nightlyDate}.minimal.override {
            extensions = [ "rust-src" ];
          };

          # aya-build invokes `rustup run <toolchain> <cmd>` when `rustup` is on
          # PATH, otherwise it uses the current toolchain. There is no rustup on
          # NixOS, so provide a shim that maps any toolchain name to the pinned
          # nightly above and refuses every other rustup subcommand.
          # Dev shell only; handles `rustup run` only. Any other subcommand is
          # handed to a real rustup later in PATH, if there is one.
          rustupShim = pkgs.writeShellScriptBin "rustup" ''
            if [ "''${1:-}" = "run" ] && [ "$#" -ge 3 ]; then
              shift 2
              export PATH="${nightly}/bin:$PATH"
              exec "$@"
            fi
            self="$(command -v rustup)"
            IFS=:
            for d in $PATH; do
              if [ -x "$d/rustup" ] && [ "$d/rustup" != "$self" ]; then
                exec "$d/rustup" "$@"
              fi
            done
            echo "rustup shim (flake.nix): only 'rustup run <toolchain> <cmd...>' is supported" >&2
            exit 1
          '';
        in
        {
          default = pkgs.mkShell {
            packages = [
              stable
              rustupShim
              pkgs.bpf-linker
              pkgs.cargo-zigbuild
              pkgs.zig
              pkgs.cargo-deny
              pkgs.lima
              pkgs.qemu
              pkgs.shellcheck
              pkgs.mdbook # docs site: python3 site/build.py
            ];
            shellHook = ''
              export TRUEROOT_NIGHTLY="${nightlyDate}"
            '';
          };

          # What CI's `build` job needs to compile the binaries for the VMs, and
          # no more: every VM leg waits while it is unpacked. The same compiler,
          # linker and eBPF toolchain as the default shell's.
          build = pkgs.mkShell {
            packages = [
              (pkgs.rust-bin.stable.latest.minimal.override {
                targets = [ "x86_64-unknown-linux-musl" ];
              })
              rustupShim
              pkgs.bpf-linker
              pkgs.cargo-zigbuild
              pkgs.zig
            ];
            shellHook = ''
              export TRUEROOT_NIGHTLY="${nightlyDate}"
            '';
          };
        });
    };
}
