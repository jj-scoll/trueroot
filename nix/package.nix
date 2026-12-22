# trueroot: the static musl binary, built the way `cargo xtask dist` builds
# it (cargo-zigbuild, zig as the C compiler and linker). The eBPF object is
# built by aya-build from crates/trueroot/build.rs with the pinned nightly
# (`-Z build-std=core`) and bpf-linker.
#
# Outputs: `out` has bin/trueroot; `vmtest` has bin/trueroot-vmtest (the VM
# test harness, kept out of the agent's closure).
{
  lib,
  stdenv,
  makeRustPlatform,
  rust-bin,
  writeShellScriptBin,
  symlinkJoin,
  bpf-linker,
  cargo-zigbuild,
  zig,
  file,
  nightlyDate,
  # The VM test build (`vm-tests` feature: the daemon's `--test-*`
  # switches). Only nix/tests/vm.nix turns it on; the package is built
  # without it, like `cargo xtask dist`.
  vmTests ? false,
}:
let
  target =
    {
      x86_64-linux = "x86_64-unknown-linux-musl";
      aarch64-linux = "aarch64-unknown-linux-musl";
    }
    .${stdenv.hostPlatform.system};

  stable = rust-bin.stable.latest.minimal.override { targets = [ target ]; };
  nightly = rust-bin.nightly.${nightlyDate}.minimal.override { extensions = [ "rust-src" ]; };

  # aya-build runs `rustup run nightly cargo build ...` when `rustup` is on
  # PATH. Map that to the pinned nightly (same shim as the dev shell).
  rustupShim = writeShellScriptBin "rustup" ''
    if [ "''${1:-}" = "run" ] && [ "$#" -ge 3 ]; then
      shift 2
      export PATH="${nightly}/bin:$PATH"
      exec "$@"
    fi
    echo "rustup shim (nix/package.nix): only 'rustup run <toolchain> <cmd...>' is supported" >&2
    exit 1
  '';

  rustPlatform = makeRustPlatform {
    cargo = stable;
    rustc = stable;
  };

  # `-Z build-std` resolves the whole sysroot workspace (library/Cargo.lock),
  # so its crates.io dependencies must be vendored next to ours. The hash
  # changes with nightlyDate: bump both together (set lib.fakeHash, build,
  # copy the reported hash).
  stdVendor = rustPlatform.fetchCargoVendor {
    name = "rust-std-${nightlyDate}";
    src = "${nightly}/lib/rustlib/src/rust/library";
    hash = "sha256-/GgvEULBTkb/mznbBJ/dF9WRHDh9wBoM5/rwtoFSbXw=";
  };
in
rustPlatform.buildRustPackage {
  pname = "trueroot";
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;

  # Only what cargo reads, so editing nix/ or docs/ does not rebuild.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../.cargo
      ../crates
      ../xtask
      # crash_loop_backs_off (crates/trueroot-vmtest) runs the shipped unit.
      ../packaging/systemd
    ];
  };
  # One vendor directory: ours (with its config and Cargo.lock, which
  # cargoSetupHook checks) plus the sysroot's crates beside them. The name
  # must stay `cargo-vendor-dir`, the directory importCargoLock's config
  # points at.
  cargoDeps = symlinkJoin {
    name = "cargo-vendor-dir";
    paths = [
      (rustPlatform.importCargoLock {
        lockFile = ../Cargo.lock;
        outputHashes = {
          "sigma-eval-0.1.0" = "sha256-RBf6UGsom6M2ES33oYe5TC+fhP7MyxHDp6DfqQxOumU=";
        };
      })
      "${stdVendor}/source-registry-0"
    ];
  };

  outputs = [
    "out"
    "vmtest"
  ];

  nativeBuildInputs = [
    rustupShim
    bpf-linker
    cargo-zigbuild
    zig
    file
  ];

  buildPhase = ''
    runHook preBuild
    # zig and cargo-zigbuild keep caches under $HOME.
    export HOME=$TMPDIR
    export ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig-cache
    # cargoSetupHook asks libsqlite3-sys for a system SQLite; the static
    # build needs rusqlite's `bundled` copy, as in `cargo xtask dist`.
    unset LIBSQLITE3_SYS_USE_PKG_CONFIG
    # It also points tikv-jemalloc-sys at a system jemalloc (a placeholder
    # path); build the vendored one statically instead, as `cargo xtask dist`
    # does, with its arm64 page size (xtask/src/dist.rs).
    unset JEMALLOC_OVERRIDE
    ${lib.optionalString (lib.hasPrefix "aarch64" target) "export JEMALLOC_SYS_WITH_LG_PAGE=16"}
    cargo zigbuild --release --offline --target ${target} \
      --package trueroot --package trueroot-vmtest${lib.optionalString vmTests " --features trueroot/vm-tests"}
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    install -Dm755 target/${target}/release/trueroot $out/bin/trueroot
    install -Dm755 target/${target}/release/trueroot-vmtest $vmtest/bin/trueroot-vmtest
    mkdir -p $out/share/trueroot/sigma
    cp -r crates/trueroot/assets/sigma/linpeas $out/share/trueroot/sigma/linpeas
    cp -r crates/trueroot/assets/sigma/web $out/share/trueroot/sigma/web
    runHook postInstall
  '';

  # The test suites need root and BPF; CI runs them (`cargo test`, vmtest).
  doCheck = false;

  # The binaries must be static, like the dist build's.
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    for bin in $out/bin/trueroot $vmtest/bin/trueroot-vmtest; do
      out_=$(file -L "$bin")
      echo "$out_"
      case "$out_" in
        *"statically linked"*|*"static-pie linked"*) ;;
        *) echo "$bin is not static" >&2; exit 1 ;;
      esac
    done
    runHook postInstallCheck
  '';

  meta = {
    description = "Lineage-aware Linux desktop EDR";
    license = lib.licenses.mit;
    mainProgram = "trueroot";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
