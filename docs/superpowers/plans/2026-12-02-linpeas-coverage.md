# linPEAS Coverage Gaps Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the linPEAS coverage gaps chosen in the design: 11 new and 2 extended policy classes, 2 FIM additions and an 8-rule Sigma recon pack, all in audit mode, each proven red then green.

**Architecture:** The policy and FIM changes are data in `crates/trueroot/assets/policy.toml` and `fim.toml`, both embedded with `include_str!`. The policy has unit tests in `crates/trueroot-policy/tests/policy.rs` and one debian12 vmtest per class in `crates/trueroot-vmtest/src/scenarios/prevention.rs`. The Sigma pack is YAML under `crates/trueroot/assets/sigma/linpeas/`. It has unit tests in `crates/trueroot/src/detect/` and one vmtest in `scenarios/sigma.rs`, and `nix/package.nix` installs it to `share/trueroot/sigma/linpeas`.

**Tech Stack:** Rust (workspace), aya eBPF, `sigma-eval` (git rev 3ba382f), the `glob` crate, Nix, Lima VMs through `cargo xtask vmtest`.

**Spec:** `docs/superpowers/specs/2026-12-02-linpeas-coverage-design.md`. Read it with this plan. Where this plan departs from it, the departure is marked **DEVIATION** and argued in "Findings for design §8".

## Global Constraints

- Every new rule ships `action = "deny"` and `mode = "audit"`. `shipped_policy_is_version_2_and_all_audit` enforces this.
- `.agent` rules have `tags = ["AGENT"]`. `.install` rules have `tags = ["PKG_INSTALL", "ORPHAN_OF"]`. No rule names `PKG_MANAGER`.
- Never run linPEAS on any host. Do not touch the dogfood server, its policy, its binary or its config.
- One inode, one class. Each class has at most 8 absent names (`MAX_NAMED_CHILDREN`) and at most 8 rules. An absent name may be at most 31 bytes (`NAME_MAX`). `dir/**` reaches depth 4.
- Map capacities: OBJ_CLASS 4096, DIR_CLASS 1024, NAMED 256. Ten empty homes must still fit (`shipped_policy_fits_the_maps_with_many_homes`).
- The Sigma pack is MIT and uses only `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine` and `User`. `sigma_rules_dir` stays unset by default.
- Vmtest command: `nix develop -c cargo xtask vmtest --distro debian12 --scenario <name>`.
- Merge bar: every new scenario red then green on debian12, and CI green (`cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo xtask failure-table-check`, `cargo xtask sigma-boundary-check`).
- Each vmtest removes every file and directory it created. A test never overwrites a file that already exists on the leg; it `ensure!`s the file is absent, as `g3_aws_credentials_by_lineage` does.

## Review Focus

1. A host with `~/.config/gcloud/` but no `application_default_credentials.json` (36 bytes, over `NAME_MAX`). With the design's literal path, `compile` returns `CheckError::NameTooLong` and the whole policy fails to load on that host. Expected: the policy loads. Test: Task 3, `shipped_policy_compiles_with_gcloud_but_no_adc`.
2. A desktop with a real Chrome profile tree, where `~/.config/google-chrome/` holds about 30 non-profile directories. With the design's `*/Cookies` glob, every subdirectory gets absent-name entries, and the real cookie file (`<profile>/Network/Cookies`) is not guarded. Expected: the map stays bounded and `Network/Cookies` is guarded. Test: Task 5, `shipped_browser_globs_match_profiles_only`.
3. `/etc/shadow` replaced by rename (a password change, `useradd`). The guard keys on the old inode, so the read rule lapses until the next apply or restart. Expected: the plan pins today's behaviour so a change to it is noticed. Test: the tail of Task 1's `cred_system_by_lineage`.
4. Ten empty homes, each with all the new home-level names absent. NAMED goes from about 10 entries per home to about 21, which is close to 256. Expected: 10 homes still fit. Test: Task 3 reruns `shipped_policy_fits_the_maps_with_many_homes`.
5. Shell quoting. `CommandLine` is argv joined with spaces, so quotes never appear in it. Expected: a rule written as `-name '*.pem'` still matches `find / -name '*.pem'`. Test: Task 12, the `private_key_search` positive view uses the unquoted command line.

---

## Shared test fixtures (built in Task 1, reused by Tasks 2-10)

**Unit tests (`crates/trueroot-policy/tests/policy.rs`)**

- `SHIPPED_CLASSES` changes from `[&str; 7]` to a slice `&[&str]`. Each task appends its new class.
- New `const INSTALL_ONLY: &[&str]` starts as `["cred.aws-sso"]`. `shipped_policy_has_the_expected_rule_ids` uses it in place of the `class != "cred.aws-sso"` special case. Its `ids.len()` assertion becomes `want.len()`, so later tasks only edit the two lists.
- New `const HOME_FIXTURE: &[&str]` holds paths relative to a home, with a trailing `/` meaning a directory. Each task appends every `~/` path it adds; for a Dir or Tree class, a file inside it. It is used by `shipped_policy_puts_no_object_in_two_classes`. That test builds a tempdir home holding every entry, compiles `SHIPPED` with `FsResolver::new(vec![home])`, and asserts:
  - `compile` is `Ok`;
  - `c.warnings` holds no `Warning::ObjectInTwoClasses`.
- **DEVIATION:** the design puts this test "next to the existing `policy_maps` tests". `crates/trueroot/src/policy_maps.rs` has no tests, and every shipped-policy test lives in `trueroot-policy/tests/policy.rs`, so it goes there.

**Vmtests (`crates/trueroot-vmtest/src/scenarios/prevention.rs`)**

New struct and function, defined once in Task 1:

```rust
/// One shipped class, proven on the shipped policy (audit) in a fresh daemon.
struct ClassProof {
    /// The object the action touches.
    path: &'static str,
    seed: Seed,
    /// `sh -c` body; `{p}` is replaced by `path`. Must exit 0.
    script: &'static str,
    /// Each launcher here runs `script` and must give exactly one
    /// `policy_match` on `path` with this rule id and `Effective::Audit`.
    recorded: &'static [(&'static str, &'static str)],
    /// Each launcher here runs `script` too, and gives no record.
    silent: &'static [&'static str],
}

enum Seed {
    /// `path` must already exist (e.g. /etc/shadow); left as found.
    Existing,
    /// `ensure!`d absent, written 0644 (parent dirs created) before the
    /// daemon starts; removed after, with any directory the proof created.
    Write(&'static str),
    /// `ensure!`d absent; the untagged run of `script` creates it; removed after.
    ByScript,
}

fn prove_class(ctx: &Ctx, p: &ClassProof) -> Result<()>
```

`prove_class` follows the order of `g3_aws_credentials_by_lineage`:

1. Seed, then `begin_with(ctx, "", None, &[])`.
2. Run `/bin/sh` and every `silent` launcher first, then every `recorded` launcher, all through `sh_in`.
3. For each `recorded` entry, `ctx.wait_event` (`EV`) for `is_policy && file_path == path && rule_id == id`, then check `effective == Some(Effective::Audit)`.
4. `ctx.events_matching(is_policy && file_path == path).len() == recorded.len()`.
5. `super::policy::end(d)`, then clean up whether or not the run passed.

Each scenario in Tasks 1-10 is a `fn <name>(ctx: &Ctx) -> Result<()>` registered in `SCENARIOS` with `distros: T2_LEGS`, as `g3_aws_credentials_by_lineage` is. Each new class is also appended to `CLASSES` in `default_policy_loads_clean`, whose array length grows with it.

Red for every vmtest: run it before the `policy.toml` change. It must fail with `no policy_match ... rule <id>` (timed out after `EV`), not with a seed, launcher or exit-code error.

---

### Task 1: `cred.system` (A1, cheapest proof first)

**Files:**
- Modify: `crates/trueroot/assets/policy.toml` (new class after `cred.aws-sso`)
- Modify: `crates/trueroot-policy/tests/policy.rs:205-240` (fixtures above) and add tests
- Modify: `crates/trueroot-vmtest/src/scenarios/prevention.rs` (helper, scenario, `SCENARIOS`, `default_policy_loads_clean`)

**Interfaces:**
- Produces: `ClassProof`, `prove_class`, `SHIPPED_CLASSES`, `INSTALL_ONLY` and `HOME_FIXTURE`, as above.

- [ ] **Step 1: Write the failing unit tests**
  - Append `"cred.system"` to `SHIPPED_CLASSES`.
  - Add `shipped_policy_puts_no_object_in_two_classes`, with `HOME_FIXTURE` holding the existing `~/` paths: `.ssh/id_ed25519`, `.npmrc`, `.pypirc`, `.aws/config`, `.aws/credentials`, `.aws/sso/cache/x.json`, the 7 rc files, `.config/systemd/user/x.service`, `.config/autostart/x.desktop`, `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.cursor/x`.
  - Add `shipped_cred_system_guards_shadow_and_host_keys`:
    - `FakeResolver::default()` with `.path("/etc/shadow", &[ik(1)])`, `.path("/etc/gshadow", &[ik(2)])`, `.path("/etc/shadow-", &[ik(3)])`, `.path("/etc/gshadow-", &[ik(4)])` and `.path("/etc/ssh/ssh_host_*_key", &[ik(5), ik(6)])`.
    - Compile `SHIPPED`. Each of `ik(1..=6)` must be in `c.obj_class` with `class_for(&c, "cred.system")`.
    - `evaluate(&c, cls, tags::AGENT, ik(99))` must be `Deny { rule: rule_for(&c, "cred.system.agent"), mode: Mode::Audit }`.
    - With `tags::PKG_INSTALL`, it must name `cred.system.install`.
    - With `0`, it must be `NoMatch`.
  - `shipped_cred_classes_guard_rename_and_link` needs no change: `namespace` includes rename and link.
- [ ] **Step 2: Run them, expect failure**
  Run: `nix develop -c cargo test -p trueroot-policy --test policy shipped_`
  Expected: `shipped_policy_has_the_expected_rule_ids` fails on a missing `cred.system.agent`, and `shipped_cred_system_guards_shadow_and_host_keys` panics with `class id`. `shipped_policy_puts_no_object_in_two_classes` passes; it guards the later tasks.
- [ ] **Step 3: Write the failing vmtest `cred_system_by_lineage`**
  - **Main proof.** Use `prove_class` with:
    - `path: "/etc/shadow"`, `seed: Seed::Existing`, `script: "cat {p} >/dev/null"`;
    - `recorded: [(AGENT, "cred.system.agent"), (LT_NPM, "cred.system.install")]`;
    - `silent: []`.
  - **Opener check.** It runs in two daemons.
    - *Control.* Build `SHIPPED_POLICY` with the `except_openers` line of `cred.system.agent` removed (`ensure!` the replace changed the text, as G3 does). Start with `begin_with(ctx, "", Some(&policy), &[])` and run `sh_in(AGENT, "sudo -n true")`. Wait for a `policy_match` on `/etc/shadow` whose `process.executable` ends in `/sudo`. This proves sudo really opens `/etc/shadow` on this leg. If it never comes, the check is vacuous. In that case switch both halves to `chage -l root` (deterministic `getspnam`) and record the swap in this plan's §8.3 finding.
    - *Shipped.* Use the shipped policy and the same command. No `policy_match` on `/etc/shadow` from `/usr/bin/sudo`. Sync on a following `cat` under `AGENT`, which must record.
  - **Rename tail** (§8.1).
    1. Note `/etc/shadow`'s inode.
    2. Run untagged `useradd -M -s /usr/sbin/nologin trueroot-lp` and `ensure!` the inode changed.
    3. Run `cat /etc/shadow` under `AGENT`: no record (the documented limitation, `docs/limitations.md:101`).
    4. `apply(ctx, <shipped policy file>)`, then the same read records `cred.system.agent` again.
    5. Clean up with `userdel trueroot-lp`. It runs even on failure.
  - Register the scenario with `T2_LEGS` and append `"cred.system"` to `CLASSES` in `default_policy_loads_clean`.
- [ ] **Step 4: Run it, expect failure**
  Run: `nix develop -c cargo xtask vmtest --distro debian12 --scenario cred_system_by_lineage`
  Expected: FAIL with `no policy_match ... cred.system.agent`.
- [ ] **Step 5: Add the class and rules to `policy.toml`**
  - `[[object_class]] id = "cred.system"` with:
    - `hooks = ["file_open", "write", "namespace"]`;
    - `paths = ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/ssh/ssh_host_*_key"]`.
  - Rules `cred.system.agent` and `cred.system.install`, both with `except_openers = ["unix_chkpwd", "sudo", "su", "passwd", "chpasswd", "chage", "usermod", "useradd", "userdel", "groupadd", "groupmod", "login", "sshd", "ssh-keygen"]`.
  - A class comment states the rename-replace lapse (§8.1).
- [ ] **Step 6: Run unit tests and vmtests, expect pass**
  - Run: `nix develop -c cargo test -p trueroot-policy --test policy`. Expected: PASS.
  - Run: `nix develop -c cargo xtask vmtest --distro debian12 --scenario cred_system_by_lineage`. Expected: PASS.
  - Run: `nix develop -c cargo xtask vmtest --distro debian12 --scenario default_policy_loads_clean`. Expected: PASS.
  - Copy the daemon's `except_openers` warnings (an opener that did not resolve) from the run log into §8.3 below.
- [ ] **Step 7: Commit**
  `git add crates/trueroot/assets/policy.toml crates/trueroot-policy/tests/policy.rs crates/trueroot-vmtest/src/scenarios/prevention.rs`
  Then: `git commit -m "feat(policy): cred.system guards shadow and ssh host keys (audit)"`

### Task 2: extend `cred.tokens`

**Files:** `policy.toml` (`cred.tokens`), `tests/policy.rs`, `prevention.rs`

**Interfaces:** Consumes Task 1's fixtures.

- [ ] **Step 1: Write the failing unit test**
  - Append `.config/gh/hosts.yml`, `.docker/config.json`, `.pgpass` and `.my.cnf` to `HOME_FIXTURE`.
  - Add `shipped_cred_tokens_guards_cli_tokens`:
    - The tempdir home holds those 4 files and is compiled with `FsResolver::new`.
    - Each file's `fsid::inode_key_for` is in `c.obj_class` under `cred.tokens`.
    - Both `cred.tokens.*` rules' `except_openers` contain `"gh"`, `"docker"`, `"psql"` and `"mysql"`, and do not contain `"curl"`.
- [ ] **Step 2: Run it, expect failure**
  Run: `nix develop -c cargo test -p trueroot-policy --test policy shipped_cred_tokens`
  Expected: FAIL, the inode is not in `cred.tokens`.
- [ ] **Step 3: Write the failing vmtest `cred_tokens_cli_by_lineage`**
  - `prove_class` with:
    - `path: "/root/.pgpass"`, `seed: Seed::Write("*:*:*:lp:notapassword\n")`, `script: "cat {p} >/dev/null"`;
    - `recorded: [(AGENT, "cred.tokens.agent"), (LT_NPM, "cred.tokens.install")]`.
  - No opener check in the VM. None of `gh`, `docker`, `psql` or `mysql` reads a token file in a deterministic way on a bare leg, so the exemption is proven by the unit test only. Say so in the scenario's doc comment.
  - **UNVERIFIED:** on Debian, `/usr/bin/psql` is the Perl `pg_wrapper`. The real opener is then `/usr/lib/postgresql/<v>/bin/psql`, which `except_openers = ["psql"]` does not exempt. Record this in §8.3 and do not widen the list.
- [ ] **Step 4: Run it, expect failure**
  Run: `nix develop -c cargo xtask vmtest --distro debian12 --scenario cred_tokens_cli_by_lineage`
  Expected: FAIL, `no policy_match ... cred.tokens.agent`.
- [ ] **Step 5: Implement**
  - Add the 4 paths to `cred.tokens.paths`.
  - Add `"gh", "docker", "psql", "mysql"` to both rules' `except_openers`.
  - Add a class comment saying the exemption covers the whole class (the `gh` and `.npmrc` trade, design §4.1).
- [ ] **Step 6: Run both, expect pass.** Use the same commands as Steps 2 and 4.
- [ ] **Step 7: Commit:** `feat(policy): cred.tokens covers gh, docker, pgpass, my.cnf (audit)`

### Task 3: install-only home classes `cred.cloud`, `cred.dev-tokens`, `cred.agent-tokens`, `cred.history`

**Files:** `policy.toml`, `tests/policy.rs`, `prevention.rs`

- [ ] **Step 1: Write the failing unit tests**
  - Append the 4 classes to `SHIPPED_CLASSES` and to `INSTALL_ONLY`. Append every path below to `HOME_FIXTURE`.
  - Add `shipped_policy_compiles_with_gcloud_but_no_adc`:
    - The tempdir home holds only the directory `.config/gcloud/`.
    - `compile(&parse_ok(SHIPPED), &FsResolver::new(vec![home])?)` is `Ok`.
    - Red: with the design's literal path, this returns `NameTooLong { name: "application_default_credentials.json", .. }` (see §8.2).
- [ ] **Step 2: Run, expect failure**
  Run: `nix develop -c cargo test -p trueroot-policy --test policy shipped_`
  Expected: rule ids missing. Once the class is first added with the literal ADC path, the gcloud test fails with `NameTooLong`. Show that red before applying the glob below.
- [ ] **Step 3: Write 4 failing vmtests**
  All use `prove_class` with `script: "cat {p} >/dev/null"`, `recorded: [(LT_NPM, "<class>.install")]` and `silent: [AGENT]`:

  | Scenario | `path` | `seed` |
  |---|---|---|
  | `cred_cloud_by_lineage` | `/root/.boto` | `Seed::Write("[Credentials]\n")` |
  | `cred_dev_tokens_by_lineage` | `/root/.netrc` | `Seed::Write("machine lp login lp password notapassword\n")` |
  | `cred_agent_tokens_by_lineage` | `/root/.codex/auth.json` | `Seed::Write("{}\n")` |
  | `cred_history_by_lineage` | `/root/.psql_history` | `Seed::Write("select 1;\n")` |
- [ ] **Step 4: Run each, expect failure**
  Run: `nix develop -c cargo xtask vmtest --distro debian12 --scenario <name>`
  Expected: `no policy_match ... <class>.install`.
- [ ] **Step 5: Implement**
  - Add 4 classes, each with `hooks = ["file_open", "inode_rename", "inode_link"]` and one `.install` rule, with the paths from design §4.1.
  - **DEVIATION:** use `~/.config/gcloud/application_default_credentials.json*` in place of the literal name.
    - The trailing `*` makes it file-only (no absent-name entry), so a home with gcloud but no ADC file still compiles.
    - The cost: an ADC file created after compile is unguarded until the next apply.
- [ ] **Step 6: Check NAMED capacity**
  Run: `nix develop -c cargo test -p trueroot-policy --test policy shipped_policy_fits_the_maps_with_many_homes -- --nocapture`
  - Expected: PASS. The printed line `homes 10 (empty ~/.aws: true): ... named M/256` must show M ≤ 256. Record M and "largest N" in §8.2.
  - **UNVERIFIED** estimate: about 21 names per empty home (24 with an empty `~/.aws`), plus the host's absent `/etc` names, so about 245 at 10 homes.
  - If 10 homes do not fit, drop `~/.histfile`, then `~/.mysql_history`, then `~/.psql_history` from `cred.history` until they fit. If `.psql_history` goes, retarget that vmtest to `/root/.python_history`. Record what was dropped.
- [ ] **Step 7: Run all unit tests and the 4 vmtests, expect pass.** Also rerun `default_policy_loads_clean`.
- [ ] **Step 8: Commit:** `feat(policy): install-only guards for cloud, dev, agent tokens and shell history (audit)`

### Task 4: `cred.gpg`

- [ ] **Step 1: Write the failing unit test**
  - Add the class to `SHIPPED_CLASSES` (not install-only).
  - Add `.gnupg/private-keys-v1.d/k.key`, `.gnupg/secring.gpg`, `.password-store/a/b.gpg` and `.local/share/keyrings/login.keyring` to `HOME_FIXTURE`.
  - Run: `nix develop -c cargo test -p trueroot-policy --test policy shipped_`. Expected: FAIL, missing `cred.gpg.agent`.
- [ ] **Step 2: Write the failing vmtest `cred_gpg_by_lineage`**
  - `prove_class` with:
    - `path: "/root/.gnupg/private-keys-v1.d/trueroot-lp.key"`, `seed: Seed::Write("not a key\n")`, `script: "cat {p} >/dev/null"`;
    - `recorded: [(AGENT, "cred.gpg.agent"), (LT_NPM, "cred.gpg.install")]`.
  - Create `/root/.gnupg` with mode 0700 if it is absent, and remove it after only if the test created it.
  - No opener check in the VM. `gpg-agent` reads key files lazily, and only for a real key, so the exemption is proven by the unit test only. The test asserts that both rules' `except_openers` equal `["gpg", "gpg-agent", "gpg2"]`.
- [ ] **Step 3: Run, expect failure:** `--scenario cred_gpg_by_lineage` fails with `no policy_match ... cred.gpg.agent`.
- [ ] **Step 4: Implement**
  - Class with `paths = ["~/.gnupg/private-keys-v1.d/", "~/.gnupg/secring.gpg", "~/.password-store/**", "~/.local/share/keyrings/"]` and hooks `file_open`, `inode_rename`, `inode_link`.
  - `.agent` and `.install` rules, each with `except_openers = ["gpg", "gpg-agent", "gpg2"]`. `gpg2` is absent on debian12; that is only a warning.
- [ ] **Step 5: Run unit tests and the vmtest, expect pass.**
- [ ] **Step 6: Commit:** `feat(policy): cred.gpg guards private keys, pass store, keyrings (audit)`

### Task 5: `cred.browser`

- [ ] **Step 1: Write the failing unit tests**
  - Add the class to `SHIPPED_CLASSES`. Add `.mozilla/firefox/ab12.default-release/logins.json` and `.config/google-chrome/Default/Network/Cookies` to `HOME_FIXTURE`.
  - Add `shipped_browser_globs_match_profiles_only`. Its tempdir home holds:
    - `.mozilla/firefox/ab12.default-release/` with `logins.json`, plus `.mozilla/firefox/Crash Reports/` and `.mozilla/firefox/Pending Pings/`;
    - `.config/google-chrome/Default/Network/Cookies`, `.config/google-chrome/Default/Login Data` and `.config/google-chrome/Profile 1/`;
    - 30 sibling directories `.config/google-chrome/d{0..30}/`.
  - It asserts:
    - (a) the inodes of `logins.json`, `Default/Network/Cookies` and `Default/Login Data` are in `cred.browser`. This also proves `"Login Data"` needs no escaping.
    - (b) the `c.named` entries whose class is `class_for(&c, "cred.browser")` number exactly 3: `Profile 1/Login Data`, and the firefox profile's `cookies.sqlite` and `key4.db`. `Profile 1/Network/` is absent, so it gives no entry.
  - With the design's `*/` globs, (b) counts more than 60, which is the red for the glob correction.
  - Run: `nix develop -c cargo test -p trueroot-policy --test policy shipped_browser`. Expected: FAIL, `class id`.
- [ ] **Step 2: Write the failing vmtest `cred_browser_by_lineage`**
  - `prove_class` with:
    - `path: "/root/.mozilla/firefox/lp.default-release/logins.json"`, `seed: Seed::Write("{}\n")`, `script: "cat {p} >/dev/null"`;
    - `recorded: [(AGENT, "cred.browser.agent"), (LT_NPM, "cred.browser.install")]`.
  - No opener check: there is no browser on the leg. Print `opener check skipped: no browser on this leg`.
- [ ] **Step 3: Run, expect failure:** `no policy_match ... cred.browser.agent`.
- [ ] **Step 4: Implement (DEVIATION, see §8.2)**
  - `paths`:
    - `"~/.mozilla/firefox/*.*/cookies.sqlite"`, `"~/.mozilla/firefox/*.*/logins.json"`, `"~/.mozilla/firefox/*.*/key4.db"`;
    - `"~/.config/google-chrome/Default/Network/Cookies"`, `"~/.config/google-chrome/Profile */Network/Cookies"`;
    - `"~/.config/google-chrome/Default/Login Data"`, `"~/.config/google-chrome/Profile */Login Data"`;
    - the same 4 for `~/.config/chromium/`.
  - The distinct absent names are `cookies.sqlite`, `logins.json`, `key4.db`, `Cookies` and `Login Data`: 5, within the limit of 8.
  - `except_openers = ["firefox", "firefox-esr", "chrome", "chromium", "/opt/google/chrome/chrome", "/usr/lib/chromium/chromium"]`. Absolute paths for Debian's real executables are **UNVERIFIED**; an absent one is only a warning.
  - Class comment: snap Firefox (`~/snap/firefox/common/.mozilla/firefox/`) is not covered.
- [ ] **Step 5: Run unit tests and the vmtest, expect pass.** Rerun the map-fit test with `--nocapture` and note the counts.
- [ ] **Step 6: Commit:** `feat(policy): cred.browser guards profile cookies and logins (audit)`

### Task 6: `persist.login` (A2, with `/etc/update-motd.d/` first)

- [ ] **Step 1: Write the failing unit test**
  - Add the class to `SHIPPED_CLASSES`.
  - Add `shipped_persist_login_guards_motd`: `FakeResolver` with `.dir` for `/etc/update-motd.d` and `.path("/etc/profile", ..)`. Both must resolve to `persist.login`: the directory in `c.dir_class`, the file in `c.obj_class`. Register the directory with `.dir` the same way the existing `.dir` callers in this file do.
  - Run: `cargo test ... shipped_persist_login`. Expected: FAIL, `class id`.
- [ ] **Step 2: Write the failing vmtest `persist_login_by_lineage`**
  - `prove_class` with:
    - `path: "/etc/update-motd.d/99-trueroot-lp"`, `seed: Seed::ByScript`;
    - `script: "echo '# lp' >> {p}"`. The untagged run creates the file; the tagged runs append (a `file_write` reached through the directory walk).
    - `recorded: [(AGENT, "persist.login.agent"), (LT_NPM, "persist.login.install")]`.
- [ ] **Step 3: Run, expect failure:** `no policy_match ... persist.login.agent`.
- [ ] **Step 4: Implement**
  - `paths = ["/etc/profile", "/etc/profile.d/", "/etc/bash.bashrc", "/etc/environment", "/etc/rc.local", "/etc/init.d/", "/etc/update-motd.d/"]`.
  - `hooks = ["write", "namespace"]`, with `.agent` and `.install` rules.
- [ ] **Step 5: Run unit tests and the vmtest, expect pass.**
- [ ] **Step 6: Commit:** `feat(policy): persist.login guards profile, motd and init scripts (audit)`

### Task 7: `persist.privilege`

- [ ] **Step 1: Write the failing unit test**
  - Add the class to `SHIPPED_CLASSES`.
  - Add `shipped_persist_privilege_guards_sudoers`: `FakeResolver` `.path("/etc/sudoers", ..)`, `.path("/etc/passwd", ..)` and `.dir` for `/etc/sudoers.d`, all in `persist.privilege`. Expected FAIL: `class id`.
- [ ] **Step 2: Write the failing vmtest `persist_privilege_by_lineage`**
  - `path: "/etc/sudoers.d/trueroot-lp"`, `seed: Seed::ByScript`, `script: "echo '# lp' >> {p}"`. A comment-only file is valid sudoers, and the name has no `.` or `~`.
  - `recorded`: `.agent` under `AGENT`, `.install` under `LT_NPM`.
  - Add the §8.1 rename note to this class's comment: `/etc/passwd`, `/etc/group` and `/etc/sudoers` (visudo) are replaced by rename.
- [ ] **Step 3: Run, expect failure. Step 4: Implement.**
  - `paths = ["/etc/sudoers", "/etc/sudoers.d/", "/etc/doas.conf", "/etc/polkit-1/rules.d/", "/etc/passwd", "/etc/group"]`.
  - `hooks = ["write", "namespace"]`, with `.agent` and `.install` rules.
- [ ] **Step 5: Run, expect pass. Step 6: Commit:** `feat(policy): persist.privilege guards sudoers, doas, polkit, passwd, group (audit)`

### Task 8: extend `persist.system`

- [ ] **Step 1: Write the failing unit test** `shipped_persist_system_guards_cron_periodic`: `.dir` for `/etc/cron.daily` and `/etc/ld.so.conf.d`, and `.path("/etc/anacrontab", ..)`, all in `persist.system`. Expected FAIL: not in the class.
- [ ] **Step 2: Write the failing vmtest `persist_system_cron_daily_by_lineage`**
  - `path: "/etc/cron.daily/trueroot-lp"`, `seed: Seed::ByScript`, `script: "echo '# lp' >> {p}"`. Mode 0644, so run-parts never executes it.
  - `recorded`: `persist.system.agent` under `AGENT`, `persist.system.install` under `LT_NPM`.
- [ ] **Step 3: Run, expect failure. Step 4: Implement**
  - Append the 10 paths from design §4.2 to `persist.system.paths`.
  - Absent names after the change are `ld.so.preload`, `crontab`, `anacrontab` and `ld.so.conf`, at most 4, so within the limit of 8.
- [ ] **Step 5: Run, expect pass**, including `g4_persist_write_denied`, which uses `persist.system`: `--scenario g4_persist_write_denied`.
- [ ] **Step 6: Commit:** `feat(policy): persist.system covers periodic cron, at, user units, generators, ld.so.conf (audit)`

### Task 9: `persist.path`

- [ ] **Step 1: Write the failing unit test** `shipped_persist_path_guards_local_bin`: `.dir` for `/usr/local/bin` and `/usr/local/sbin`, both in `persist.path`. Expected FAIL: `class id`.
- [ ] **Step 2: Write the failing vmtest `persist_path_by_lineage`**
  - `path: "/usr/local/bin/trueroot-lp"`, `seed: Seed::ByScript`, `script: "echo '# lp' >> {p}"`.
  - `recorded`: `.agent` under `AGENT`, `.install` under `LT_NPM`.
  - Note: `install_fixtures` copies `lt-agent` and friends into `/usr/local/bin` untagged, before the daemon starts. That gives no record, but **rerun `g3_aws_credentials_by_lineage` and `sigma_match_alerts_with_lineage`** to prove it.
- [ ] **Step 3: Run, expect failure. Step 4: Implement**
  - `paths = ["/usr/local/bin/", "/usr/local/sbin/"]`, `hooks = ["write", "namespace"]`, with `.agent` and `.install` rules.
- [ ] **Step 5: Run, expect pass** (all 3 scenarios). **Step 6: Commit:** `feat(policy): persist.path guards /usr/local/{bin,sbin} (audit)`

### Task 10: `persist.logs`

- [ ] **Step 1: Write the failing unit tests**
  - Add the class to `SHIPPED_CLASSES`.
  - Change `shipped_cred_classes_guard_rename_and_link`: every `persist.*` class has `hooks == ["write", "namespace"]` except `persist.logs`, which must have `["namespace", "inode_setattr"]`. Assert that `persist.logs` exists, so the test fails until it does.
  - Expected FAIL: `persist.logs` not found.
- [ ] **Step 2: Write the failing vmtest `persist_logs_truncate_by_lineage`**
  - `path: "/var/log/trueroot-lp.log"`, `seed: Seed::Write("line\n")`, `script: ": > {p}"`.
  - `recorded`: `.agent` under `AGENT`, `.install` under `LT_NPM`.
  - Also assert that each record's `e.lineage.hook == Some("inode_setattr")`. This is the design's "builder confirms `O_TRUNC` reaches `inode_setattr`".
  - Add a negative: `echo more >> {p}` under `AGENT` gives no record, because appends are out of scope.
- [ ] **Step 3: Run, expect failure:** `no policy_match ... persist.logs.agent`.
- [ ] **Step 4: Implement**
  - `paths = ["/var/log/**"]`, `hooks = ["namespace", "inode_setattr"]`, with `.agent` and `.install` rules.
  - The comment names rotation noise (design §4.2).
- [ ] **Step 5: Run, expect pass.** Rerun the map-fit test with `--nocapture`; `/var/log/**` adds DIR_CLASS entries. Record `dir_class D/1024`.
- [ ] **Step 6: Commit:** `feat(policy): persist.logs records log unlink, rename, truncation (audit)`

### Task 11: FIM additions (A3)

**Files:** `crates/trueroot/assets/fim.toml`, `crates/trueroot/src/fim/watch.rs` (tests near 602-633), `crates/trueroot-vmtest/src/scenarios/fim.rs`

- [ ] **Step 1: Write the failing unit test** `default_asset_watches_linpeas_paths` in `watch.rs` tests:
  - `default_watch()`'s `init` set `paths` contain `/etc/update-motd.d`, `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly`, `/etc/cron.monthly` and `/etc/anacrontab`.
  - A set with `id == "local-bin"` exists, with `paths == ["/usr/local/bin", "/usr/local/sbin"]`, `recursive == true` and `judge == Judge::Record`.
- [ ] **Step 2: Run, expect failure**
  Run: `nix develop -c cargo test -p trueroot default_asset_watches_linpeas_paths`
  Expected: FAIL on the first missing path.
- [ ] **Step 3: Write 2 failing vmtests** in `fim.rs`, registered like the other FIM scenarios:
  - `fim_default_watches_update_motd` and `fim_default_watches_local_bin`.
  - Each runs `clean()` and `ensure!`s the file is absent. Then `start(ctx, NO_RESCAN)` with no `active.toml`, so the daemon runs the shipped `default_watch()` (`fim/mod.rs:490`).
  - It writes `/etc/update-motd.d/99-trueroot-fim-lp` (or `/usr/local/bin/trueroot-fim-lp`), then `one_change(ctx, path)`.
  - It asserts `fim_of(&e).set == "init"` (or `"local-bin"`), then removes the file.
  - **UNVERIFIED:** how long the start scan of the full default set takes on debian12 (the `start` budget is `READY` = 60 s). If it times out, report it; do not raise `READY` silently.
- [ ] **Step 4: Run, expect failure:** `no file_change for <path>`.
- [ ] **Step 5: Implement** the 6 `init` paths and the `local-bin` set as in design §4.3, placed after `user-bin`.
- [ ] **Step 6: Run the unit test and both vmtests, expect pass.** Also rerun `default_asset_parses_and_has_unique_ids`.
- [ ] **Step 7: Commit:** `feat(fim): watch update-motd.d, periodic cron, anacrontab and /usr/local/{bin,sbin}`

### Task 12: Sigma pack rules and unit tests (B1)

**Files:**
- Create: `crates/trueroot/assets/sigma/linpeas/ruleset.toml` (`license = "MIT"`)
- Create 8 rule files in the same directory: `suid_find.yml`, `getcap_recursive.yml`, `shadow_read_tool.yml`, `imds_request.yml`, `known_tool.yml`, `sudo_list.yml`, `private_key_search.yml` and `docker_socket_curl.yml`
- Create: `crates/trueroot/src/detect/linpeas_pack.rs`, declared `#[cfg(test)] mod linpeas_pack;` in `detect/mod.rs`
- Modify: `crates/trueroot/src/detect/load.rs` tests (pack load test)

**Interfaces:**
- Produces: `pub(crate) const LINPEAS_PACK: [(&str, &str); 9]`, holding (file name, `include_str!` text) for the 8 rules and `ruleset.toml`. It lives in `linpeas_pack.rs`, and Task 13's vmtest repeats the same `include_str!` paths.

- [ ] **Step 1: Write the failing tests**
  - In `linpeas_pack.rs`, test `each_rule_matches_its_positive_and_not_its_near_miss`. For each row below:
    - `SigmaEval.parse(text).unwrap()`;
    - assert `r.id()` (or the parsed id accessor the engine exposes) equals the id;
    - assert `matches` is true for the positive `FieldView::of(&[("Image", ..), ("CommandLine", ..)])` and false for the near miss.

    | file | id | positive (Image, CommandLine) | near miss |
    |---|---|---|---|
    | suid_find | `trueroot.recon.suid_find` | `/usr/bin/find`, `find / -perm -4000 -maxdepth 1` | `/usr/bin/find`, `find / -name foo` |
    | getcap_recursive | `trueroot.recon.getcap_recursive` | `/usr/sbin/getcap`, `getcap -r /usr/bin` | `/usr/sbin/getcap`, `getcap /usr/bin/ping` |
    | shadow_read_tool | `trueroot.cred.shadow_read_tool` | `/usr/bin/cat`, `cat /etc/shadow` | `/usr/bin/cat`, `cat /etc/passwd` |
    | imds_request | `trueroot.cred.imds_request` | `/usr/bin/curl`, `curl http://169.254.169.254/latest/meta-data/` | `/usr/bin/curl`, `curl https://example.com/` |
    | known_tool | `trueroot.recon.known_tool` | `/usr/bin/bash`, `bash ./linpeas.sh` (and `/tmp/pspy64`, `pspy64`) | `/usr/bin/bash`, `bash ./build.sh` |
    | sudo_list | `trueroot.recon.sudo_list` | `/usr/bin/sudo`, `sudo -l` | `/usr/bin/sudo`, `sudo ls` |
    | private_key_search | `trueroot.cred.private_key_search` | `/usr/bin/grep`, `grep -r PRIVATE KEY /home`; `/usr/bin/find`, `find / -name *.pem` | `/usr/bin/grep`, `grep -r PUBLIC KEY /home` |
    | docker_socket_curl | `trueroot.priv.docker_socket_curl` | `/usr/bin/curl`, `curl --unix-socket /var/run/docker.sock http://localhost/containers/json` | `/usr/bin/curl`, `curl --unix-socket /run/other.sock http://x/` |

  - In `load.rs` tests, add `linpeas_pack_loads_every_rule`:
    - `mkdir` a tempdir `rules/linpeas` (0755) and `put` each `LINPEAS_PACK` entry (0644).
    - `load_dir_with(rules, &SigmaEval, me())`.
    - All 8 `report.per_file` are `Class::Loaded`, and `load_error` is `None`.
- [ ] **Step 2: Run, expect failure**
  Run: `nix develop -c cargo test -p trueroot linpeas`
  Expected: compile error on the missing `include_str!` files. Create the 9 files empty, then rerun; it must fail on `parse` or `matches`. That second run is the red that counts.
- [ ] **Step 3: Write the 8 rules**
  - Every file has `title`, `id`, `level` (as in design §4.4), `license: MIT` and `logsource: {category: process_creation, product: linux}`.
  - Selections are as in the design table, with these corrections (§8.4):
    - `private_key_search` uses `-name \*.pem`. The design's `'*.pem'` quotes never reach `CommandLine`, and an unescaped `*` is a wildcard.
    - `known_tool` uses two selections, `sel_image: Image|contains: [...]` and `sel_cmd: CommandLine|contains: [...]`, with `condition: 1 of sel_*`.
    - `docker_socket_curl` uses `CommandLine|contains|all: ['--unix-socket', 'docker.sock']`.
    - `sudo_list` keeps `' -l'`, `' --list'` and `' -ll'`. Note in the file that `' -l'` also matches `sudo ls -la` (low level, audit).
- [ ] **Step 4: Run, expect pass:** `nix develop -c cargo test -p trueroot linpeas`
- [ ] **Step 5: Commit:** `feat(sigma): linPEAS recon pack (8 rules, MIT), with unit tests`

### Task 13: Sigma pack packaging and vmtest

**Files:** `nix/package.nix` (installPhase), `crates/trueroot-vmtest/src/scenarios/sigma.rs`

- [ ] **Step 1: Write the failing vmtest `sigma_linpeas_pack`** in `sigma.rs`, registered with `LEGS`, not NixOS (see §8.4, NixOS `cat`).
  - Install: a fresh root 0755 `SIGMA_DIR/linpeas/`, holding the 9 pack files (0644) from `include_str!` of `crates/trueroot/assets/sigma/linpeas/*`. Start with `sigma_cfg("")`.
  - `ensure!` that `/usr/sbin/getcap` or `/sbin/getcap` exists, with the message `getcap missing on this leg (libcap2-bin)`. **UNVERIFIED** on the genericcloud image.
  - For each of `find / -maxdepth 1 -perm -4000`, `getcap -r /usr/bin` and `cat /etc/shadow`:
    - run it once untagged (`/bin/sh -c`) and once under `AGENT` (as `agent_runs_marker` does: `command(&[AGENT, "-c", s]).spawn()`, `exec_by_pid`, `entity`);
    - wait for `is_sigma && rule.id == <id>` for each run;
    - the `AGENT` one must satisfy `in_chain(e, &root)`;
    - assert `rule.ruleset == Some("linpeas")` and `rule.license == Some("MIT")`.
  - Clean up `SIGMA_DIR`.
  - The design's `find / -perm -4000 -maxdepth 1` is reordered here to stop find's option-order warning; the `-perm -4000` match is unchanged.
- [ ] **Step 2: Run, expect failure** against a build without Task 12: `--scenario sigma_linpeas_pack` fails with `no sigma_match ... trueroot.recon.suid_find`. If Task 12 is already merged, show red by installing an empty `linpeas/` (only `ruleset.toml`) first, then switch to the real pack.
- [ ] **Step 3: Implement packaging.** Add to `installPhase` in `nix/package.nix`, after the binaries:
  ```nix
  mkdir -p $out/share/trueroot/sigma
  cp -r crates/trueroot/assets/sigma/linpeas $out/share/trueroot/sigma/linpeas
  ```
  No default config changes, so `sigma_rules_dir` stays unset.
- [ ] **Step 4: Verify**
  - Run: `nix build .#default && ls -l result/share/trueroot/sigma/linpeas`. Expected: 9 files.
  - Run: `--scenario sigma_linpeas_pack` and `--scenario sigma_match_alerts_with_lineage`. Expected: PASS.
- [ ] **Step 5: Commit:** `feat(sigma): install the linPEAS pack to share/trueroot/sigma/linpeas; vmtest`

### Task 14: Final verification

- [ ] `nix develop -c cargo fmt --check`. Expected: no output, exit 0.
- [ ] `nix develop -c cargo clippy --workspace --all-targets -- -D warnings`. Expected: exit 0.
- [ ] `nix develop -c cargo test --workspace`. Expected: all pass, including `shipped_*`, `linpeas*` and `default_asset_*`.
- [ ] `nix develop -c cargo xtask failure-table-check` and `nix develop -c cargo xtask sigma-boundary-check`. Expected: exit 0 (the table is untouched).
- [ ] On debian12, run each of these with `nix develop -c cargo xtask vmtest --distro debian12 --scenario <name>`. Expected: every one PASS.
  - The new scenarios:
    - `cred_system_by_lineage`, `cred_tokens_cli_by_lineage`, `cred_cloud_by_lineage`, `cred_dev_tokens_by_lineage`, `cred_agent_tokens_by_lineage`, `cred_history_by_lineage`, `cred_gpg_by_lineage`, `cred_browser_by_lineage`;
    - `persist_login_by_lineage`, `persist_privilege_by_lineage`, `persist_system_cron_daily_by_lineage`, `persist_path_by_lineage`, `persist_logs_truncate_by_lineage`;
    - `fim_default_watches_update_motd`, `fim_default_watches_local_bin`, `sigma_linpeas_pack`.
  - The touched existing ones: `default_policy_loads_clean`, `g3_aws_credentials_by_lineage`, `g4_persist_write_denied`, `sigma_match_alerts_with_lineage`.
- [ ] Paste the outputs and the §8 updates (opener warnings, NAMED counts) into the PR body.

---

## Findings for design §8

**§8.1 Rename-replaced `/etc/shadow`: VERIFIED (code and docs). The guard does not follow the new inode.**
- The kernel looks up `OBJ_CLASS` by inode. `NAMED` entries are written only for names absent at compile time, and `/etc` has no `DIR_CLASS`.
- The daemon recompiles only on `reload_pending` (`policy_maps.rs`). This is already documented in `docs/limitations.md:101-111`.
- So after `passwd`, `chpasswd`, `useradd` or `vipw`, `cred.system`'s read rule lapses until the next apply or restart.
- The rename itself is recorded when the renamer is tagged and not excepted. An excepted `useradd` under `AGENT` replaces the file with no record and silently ends coverage.
- The same holds for `/etc/passwd`, `/etc/group` and `/etc/sudoers` in `persist.privilege`.
- Task 1's scenario pins this behaviour. Fixing it (a re-resolve on rename, or a DIR_CLASS entry for `/etc` scoped to the names) is a separate design for the owner.
- Guess, not checked: the stale OBJ entry may also misclassify an unrelated file that later reuses the freed inode number.

**§8.2 Mid-path globs and the space in `Login Data`: VERIFIED (code). The design is wrong in three places.**
- `~/` expands per home, and `*` does not cross `/` (`require_literal_separator`). A space is not a glob metacharacter and needs no escaping; `Login Data` is 10 bytes.
- (a) An absent name gets a NAMED entry in **every** directory the parent glob matches (`compile.rs:662-700`). `google-chrome/*/` matches Crash Reports, ShaderCache and many more, which would flood NAMED (256).
- (b) Chrome 96 and later keep cookies at `<profile>/Network/Cookies`, so the design's path guards a name that never appears.
- (c) `application_default_credentials.json` is 36 bytes, over `NAME_MAX` (31). On any host with `~/.config/gcloud/` and no ADC file, `compile` returns `NameTooLong` and the whole policy fails to load.
- Fixes are in Tasks 3 and 5. Snap Firefox is not covered.
- NAMED at 10 empty homes is estimated at about 245 of 256. That is **UNVERIFIED**; Task 3 Step 6 measures it.
- **Task 3, measured** (`shipped_policy_fits_the_maps_with_many_homes`, on the dev host, so its own absent `/etc` names): 10 homes give named 214/256 without `~/.aws` and 244/256 with an empty `~/.aws`. The largest tested N that fits is 10 either way (the next step is 19). Nothing was dropped from `cred.history`. Headroom at 10 homes with an empty `~/.aws` is 12 entries, so every later absent `/etc` name (Tasks 6-8) spends from it.
- Red shown for (a) and (b) (Task 5): with the design's `*/` globs, `shipped_browser_globs_match_profiles_only` failed with `Default/Network/Cookies not in cred.browser`, and that fixture home (30 non-profile Chrome directories) gave 71 `cred.browser` absent-name entries. The corrected globs give exactly 3, and 10 empty homes stay at 214/244 named.
- **Tasks 6-10, measured** (same test and host, 10 homes, without / with an empty `~/.aws`): after Task 6, named 217/247 of 256, dir_class 3/1024; after Task 7, named 218/248, dir_class 4/1024; after Task 8, named 220/250, dir_class 6/1024; after Task 10, named 220/250, dir_class 7/1024 (`/var/log/**` is one tree entry). Ten homes still fit; the next tested step (19) does not. Headroom at 10 homes with an empty `~/.aws` is now 6 entries.
- **Task 10, debian12 (VERIFIED):** an `O_TRUNC` open (`sh -c ': > /var/log/trueroot-lp.log'`) reaches `inode_setattr`: both records carry `lineage.hook = "inode_setattr"`. An agent's append gives no record.
- Red shown for (c): with the literal ADC path, `shipped_policy_compiles_with_gcloud_but_no_adc` failed with `Check([NameTooLong { class: "cred.cloud", name: "application_default_credentials.json", max: 31 }])`.

**§8.3 `except_openers`: partly VERIFIED.**
- Only tagged lineages matter. Bare names resolve only in the system bin directories, through `fs::metadata` (symlinks followed). An unresolved opener is a log warning, not `last_error`.
- **UNVERIFIED until the first debian12 run** (to be filled from Task 1 Step 6):
  - whether `sudo` run as root opens `/etc/shadow` (Task 1's control decides; the fallback is `chage -l root`);
  - Debian `psql` is a Perl wrapper, so the real ELF is outside the system bin directories;
  - `chromium` is a script, so the real ELF is `/usr/lib/chromium/chromium`;
  - `gpg2` is absent.
- **Task 1, debian12 (VERIFIED):** the control daemon (no `except_openers` on `cred.system.agent`) recorded `/usr/bin/sudo` opening `/etc/shadow` on `sudo -n true` under `AGENT`, so the check is not vacuous and `chage -l root` was not needed. All 14 `cred.system` openers resolved: the daemon logged no `except_openers` warning for them. The only opener warnings were the existing `cred.tokens` ones (`uv`, `twine`). The rename tail passed: no record after `useradd`, a record again after `apply`.
- **Task 2, debian12:** `gh`, `docker`, `psql` and `mysql` are not installed on the bare leg, so each logs `except_openers entry ... resolves to no executable` on both `cred.tokens` rules. The Debian `psql` wrapper question stays **UNVERIFIED** (no psql on the leg).
- **Task 4, debian12:** on the genericcloud image `gpg` and `gpg-agent` are absent too, not only `gpg2` (it ships `gpgv` alone). All 3 `cred.gpg` openers log the not-found warning on both rules. The exemption is pinned by `shipped_cred_gpg_excepts_the_gpg_tools`.
- **Task 5, debian12:** there is no browser on the leg, so all 6 `cred.browser` openers (including both absolute paths) log the not-found warning, and the real Debian executable paths stay **UNVERIFIED**.

**§8.4 Sigma YAML subset: VERIFIED (`sigma-eval` source at 3ba382f, `detect/load.rs`).**
- Supported: `contains`, `startswith`, `endswith`, `all` (2 or more values), `re`, `cidr`, `exists`, `lt`, `lte`, `gt` and `gte`; conditions `and`, `or`, `not`, `1 of` and `all of`. Matching is case-sensitive. `*` and `?` are wildcards (`\*` escapes). Ids may be any string.
- The design is wrong in one place: `CommandLine` is argv joined with spaces, so `-name '*.pem'` never matches as written. Task 12 uses `-name \*.pem`.
- Each file needs logsource `process_creation`/`linux`. A subdirectory becomes a ruleset named after it, with `ruleset.toml` giving the license.
- **UNVERIFIED risk:** on NixOS (coreutils `singleBinary = "symlinks"`) and on busybox, `Image` for `cat` may resolve to `coreutils` or `busybox`, so `shadow_read_tool` would miss. The vmtest is registered without NixOS; owner decision.
- **Task 12 (VERIFIED, unit):** the `\*` escape is load-bearing. With `'-name *.pem'` unescaped, the added near miss `find / -name key.pem` matched; with `'-name \*.pem'` (single-quoted YAML, so the backslash reaches the engine) it does not, and `find / -name *.pem` still matches.
- **Task 12, known false positives (audit, not fixed):** `known_tool`'s `lse.sh` and `les.sh` are substrings, so `false.sh` or `files.sh` match. `sudo_list`'s `' -l'` matches `sudo ls -la`. Both are noted in the rule files.
- **Task 13, debian12 (VERIFIED):** `getcap` is present on the genericcloud image (the `ensure!` passed). `find`, `getcap -r` and `cat /etc/shadow` each raised their rule twice, untagged and under `lt-agent`, with `ruleset = "linpeas"` and `license = "MIT"`. The vmtest waits for `rules_loaded` equal to the number of installed `.yml` files, so the red run (only `ruleset.toml` installed) failed on the match, not on the load: `no sigma_match for untagged "find / -maxdepth 1 -perm -4000": rule trueroot.recon.suid_find`.

**§8.5 Packaging path: VERIFIED.**
- Nothing installs data files today. `nix/package.nix` installs the two binaries only, `xtask dist` builds binaries only, and every asset is `include_str!`.
- Task 13 adds `$out/share/trueroot/sigma/linpeas` to the Nix package. On a non-Nix host, `/usr/share/trueroot` has no installer; the dist tarball and the dogfood `setup.sh` are unchanged during the audit week. This is left open for the owner.
- **Task 13 (VERIFIED):** `nix build .#default` gives 9 files (8 rules and `ruleset.toml`) in `result/share/trueroot/sigma/linpeas`. `sigma_linpeas_pack` installs the pack from `include_str!`, not from the Nix output, so it proves the rules; the `ls` proves the packaging.

**§8.8 FIM additions (Task 11): DEVIATION in registration (VERIFIED on debian12).**
- Start time, measured from before `start()` to `status.json` `fim.state` leaving `reconciling` (daemon start plus the start scan of the full default set): 4.2 s and 4.1 s before the additions, 8.5 s and 5.9 s after. `READY` (60 s) is unchanged.
- On debian12 a new file in `/etc/update-motd.d` is a `Create`/`Finding` in set `init` (judge `truth`), and one in `/usr/local/bin` is a `Create`/`Recorded` in set `local-bin`.
- The plan registers both "like the other FIM scenarios" (every leg). `fim_default_watches_update_motd` runs on `debian12`, `ubuntu2404` and `ubuntu2404-nolsm` only, since `/etc/update-motd.d` is Debian-family. `fim_default_watches_local_bin` runs on `LEGS` (alma9 included), not NixOS, which has no `/usr/local/bin`. Each `ensure!`s its directory exists and its file is absent.
- **UNVERIFIED:** alma9. `fim_create_in_watched_dir` fails there for a new directory; `local_bin` creates a file, so whether it passes on alma9 is not known.

**§8.7 Persistence vmtest script: DEVIATION (VERIFIED on debian12, Task 6).**
- The plan's `script: "echo '# lp' >> {p}"` cannot record an `.install` rule. `lt-npm` has `child_tags = ["PKG_INSTALL"]` only, so the launcher's own process is untagged (`pkg_install_children_tagged` pins this), and `>>` is opened by that process. The first run recorded `persist.login.agent` and timed out on `persist.login.install`.
- The cred proofs never hit this: `cat` is a child.
- Fix: the persist proofs run the same action in a child shell, `sh -c "echo '# lp' >> {p}"` (Task 10: `sh -c ': > {p}'`). Red was rerun with the fixed script and failed on `persist.login.agent` as intended.

**§8.6 Order: kept.** A1 (Tasks 1-5, `cred.system` first), A2 (Tasks 6-10, `persist.login` with `update-motd.d` first), A3 (Task 11), B1 (Tasks 12-13).
