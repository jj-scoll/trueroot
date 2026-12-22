# Development

For contributors: the checks CI runs on every pull request and how to run
them locally.

Run everything inside the dev shell. CI's `check` job runs these five gates
on every PR, next to `cargo deny check licenses sources` and shellcheck:

```sh
nix develop -c cargo fmt --check
nix develop -c cargo clippy --workspace -- -D warnings
nix develop -c cargo test --workspace
nix develop -c cargo xtask failure-table-check
nix develop -c cargo xtask sigma-boundary-check
```

The kernel-facing behaviour is tested in VMs. The Lima legs need `limactl`,
which the dev shell provides:

```sh
nix develop -c cargo xtask vmtest --distro ubuntu2404 --scenario all
nix develop -c cargo xtask vmtest --distro all --changed   # only scenarios the diff can affect
nix flake check -L                                         # the NixOS VM test
```

Run `cargo xtask` with no arguments for the full usage, including `bench`.
