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
nix develop -c cargo xtask licences-check
```

`licences-check` fails after a change to the dependencies or the toolchain:
`cargo xtask licences` writes `THIRD-PARTY-LICENSES` again. A new crate without a
licence file needs an entry in `xtask/src/licences.rs` that says which text covers it.

CI also runs `cargo deny check advisories`, which reports dependencies with a
published RustSec advisory. It fails only the nightly run: an advisory can be
published at any time and must not block an unrelated PR. On a PR the step
shows its error without failing the job, so read it when you change
`Cargo.lock`. Fix an advisory by updating the crate. An `ignore` entry in
`deny.toml` needs a reason and the condition for removing it.

The kernel-facing behaviour is tested in VMs. The Lima legs need `limactl`,
which the dev shell provides:

```sh
nix develop -c cargo xtask vmtest --distro ubuntu2404 --scenario all
nix develop -c cargo xtask vmtest --distro all --changed   # only scenarios the diff can affect
nix develop -c cargo xtask vmtest --distro ubuntu2404 --scenario all --shards 4 --hold   # faster, as on a pull request, see below
nix develop -c cargo xtask vmtest --distro fedora --scenario <name> --fast   # quick rebuild, see below
nix flake check -L                                         # the NixOS VM test
```

`--fast` builds with the `vmtest` profile in `Cargo.toml` (incremental, little
optimisation) instead of `release`, so a rebuild after a small edit takes a
fraction of the time. The eBPF object is the same one: its build always uses
`release`. Use it to try a change, then run the scenarios without it: CI tests the
release build, which is what is shipped, and a slower daemon can hide or cause a
timing failure.

`--shards 4` runs the scenarios in four VMs of 4 GiB each. `--hold` keeps the
kernel functions that the daemon attaches to occupied by empty programs, so that
a daemon starts in 2 s instead of 9. Scenarios that could behave differently
then run without them, as `crates/trueroot-vmtest/src/hold.rs` says. Pull
requests run with it; main and the nightly run without.

Run `cargo xtask` with no arguments for the full usage, including `bench`.
