# Kernel licence string check

Claim: the kernel accepts `Dual MIT/GPL` as a GPL-compatible licence string, so eBPF programs
that declare it may use GPL-only helpers.

Command:

```
gh api repos/torvalds/linux/contents/include/linux/license.h \
  -H 'Accept: application/vnd.github.raw' | rg -n 'Dual MIT/GPL'
```

Run against torvalds/linux `master` (branch head commit
`4dce97c6c265544342e716e62fd24bbb232590c5` at the time of the check).

Result: exactly one hit, inside `license_is_gpl_compatible`:

```
11:		|| strcmp(license, "Dual MIT/GPL") == 0
```

Embedded object check (this repo): `crates/trueroot/tests/ebpf_object.rs`
(`license_section_is_dual_mit_gpl`) asserts the `license` section of the compiled
eBPF object equals `Dual MIT/GPL\0`.
