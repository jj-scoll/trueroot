# Design: close the linPEAS coverage gaps (policy, FIM, Sigma)

Reader: the builder who plans and implements this. Doc type: design. Out of scope: kernel work (new hooks or predicates), the egress-deny schema for IMDS, and any change to the dogfood server during its audit week.

## 1. Intent

The owner wants linPEAS's check list used as the north star for trueroot's detection coverage: "use the signal in linpeas and migrate what makes sense". linPEAS is a catalogue of what an attacker looks for after landing on a Linux host. Each check it makes is a read, an exec or a write that trueroot could record. linPEAS itself is never run on any host (owner directive): its thousands of credential reads and recon execs would pollute the audit data.

The coverage audit is published at https://claude.ai/artifact/6JpU4cbRKp8AcgNoHzSEpx. It covers 185 checks from PEASS-ng tag `20261202-1c3baba4` (commit `9c06aba`), grouped into 34 categories and scored against main `72136c8`. Its findings, in short:

- Every policy rule matches only tagged lineages (`AGENT`, `PKG_INSTALL`, `ORPHAN_OF`). An untagged SSH intruder is seen only through exec records, `net_flow` records and FIM.
- 17 categories close with TOML alone: credential files with no class, and persistence paths missing from `policy.toml` and `fim.toml`.
- Recon is recorded as exec events with command lines, but nothing reads them. Sigma ships no rules and is off by default.
- Five categories need kernel work. One (IMDS for agents) needs an egress-deny schema change. Both are out of scope here.

Owner choice (2026-12-02): **A then B.** A is the TOML gaps for tagged lineages plus the FIM paths. B is a small Sigma recon pack over exec events, which also covers untagged processes.

## 2. Goals, non-goals, anti-goals

**Goals**
- A1. New or extended policy object classes for the credential reads in §4.1, each with audit rules.
- A2. New or extended persistence classes for the write surfaces in §4.2, each with audit rules.
- A3. FIM paths added for the surfaces FIM misses (§4.3).
- B1. A Sigma rule pack (§4.4) over exec events. It flags the high-signal linPEAS recon and abuse patterns for every lineage, tagged or not.
- Every new class and every Sigma rule has a test that went red before it went green.

**Non-goals**
- Kernel hooks: the Unix-socket connect hook, a setuid/file-capability predicate, module loads, `/proc/<pid>/environ|mem`, a breadth detector.
- The IMDS egress-deny schema.
- `.env` and project secrets (the paths are not fixed, and agents read them as normal work, per K3).
- Server application configs, k8s tokens, macOS, mail.
- Enforce mode. Nothing here ships as `mode = "enforce"`.

**Anti-goals (a failure even if it works)**
- A rule whose audit records fire on normal work all day: the agent's own token reads, sudo's PAM reads of `/etc/shadow`, package managers. An unreadable firehose of records is worse than a gap.
- A new class whose paths silently drop an existing guard. An inode in two classes is dropped from both (`compile.rs:534`).
- Changing the dogfood server's policy, binary or config during the audit week (ends about 2026-12-09).
- Shipping third-party Sigma content without a licence. The pack is written from scratch.

## 3. Constraints (verified in code at 72136c8)

- **One inode, one class.** `OBJ_CLASS` maps an inode to one class. An inode two classes resolve to is dropped from both and reported in coverage (`trueroot-policy/src/compile.rs:534`, `model.rs:302`). So a path needing both a read rule and a write rule (for example `/etc/shadow`) goes in **one** class whose `hooks` list both `file_open` and `write`/`namespace`.
- **At most 8 not-yet-existing named files per class** (`MAX_NAMED_CHILDREN`, `model.rs:221`). Paths like `/etc/doas.conf`, `/etc/anacrontab`, `/etc/rc.local` often do not exist, so split classes to stay under 8.
- **At most 8 rules per class** (`MAX_RULES_PER_CLASS`, `trueroot-common/src/lib.rs:396`).
- `dir/**` reaches depth 4 (`TREE_DEPTH`).
- `except_openers` bare names resolve only in root-owned system bin dirs. Interpreter-run consumers (gcloud, az, the node-based agent CLIs) cannot be named. That is a listed permanent gap, so the classes they own get install/orphan rules only, the same pattern as `cred.aws-sso`.
- FIM sets and policy classes already overlap without conflict (for example `/etc/pam.d` is in both), so FIM additions are independent of the policy classes.
- Sigma sees exec events only, with five fields: `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User` (`detect/view.rs:13`). There is no TTY or file field. argv is cut at 511 bytes. Sigma is off unless `sigma_rules_dir` is set (`detect/mod.rs`).
- Tests: `nix develop -c cargo xtask vmtest --distro debian12 --scenario <name>`. Policy scenarios use the `AGENT` and `LT_NPM` launchers with `sh_in`, and `SHIPPED_POLICY` (`trueroot-vmtest/src/scenarios/prevention.rs:1003`). `default_policy_loads_clean` (`prevention.rs:1431`) lists every shipped class and must grow with each new one.
- Audit mode only. Every new rule ships `mode = "audit"`.

## 4. The design

### 4.1 Credential reads (A1)

| Class | Paths | Hooks | Rules | except_openers |
|---|---|---|---|---|
| `cred.system` (new) | `/etc/shadow`, `/etc/gshadow`, `/etc/shadow-`, `/etc/gshadow-`, `/etc/ssh/ssh_host_*_key` | `file_open`, `write`, `namespace` | `.agent` (AGENT), `.install` (PKG_INSTALL, ORPHAN_OF) | `unix_chkpwd`, `sudo`, `su`, `passwd`, `chpasswd`, `chage`, `usermod`, `useradd`, `userdel`, `groupadd`, `groupmod`, `login`, `sshd`, `ssh-keygen` |
| `cred.cloud` (new) | `~/.config/gcloud/credentials.db`, `~/.config/gcloud/access_tokens.db`, `~/.config/gcloud/application_default_credentials.json`, `~/.config/gcloud/legacy_credentials/**`, `~/.azure/msal_token_cache.json`, `~/.azure/accessTokens.json`, `~/.boto`, `~/.terraform.d/credentials.tfrc.json`, `~/.config/rclone/rclone.conf` | `file_open`, `inode_rename`, `inode_link` | `.install` only | none |
| `cred.tokens` (extend) | add `~/.config/gh/hosts.yml`, `~/.docker/config.json`, `~/.pgpass`, `~/.my.cnf` | unchanged | unchanged | add `gh`, `docker`, `psql`, `mysql` (not `curl`: it would exempt uploading any token file) |
| `cred.dev-tokens` (new) | `~/.git-credentials`, `~/.kube/config`, `~/.netrc`, `~/.cargo/credentials.toml` | `file_open`, `inode_rename`, `inode_link` | `.install` only | none. Their consumers cannot be named safely: `git-credential-store` is likely git itself (naming it exempts all of git), and `cargo` and `kubectl` often live outside the system bin dirs |
| `cred.agent-tokens` (new) | `~/.codex/auth.json`, `~/.claude/.credentials.json`, `~/.gemini/oauth_creds.json` | `file_open`, `inode_rename`, `inode_link` | `.install` only | none |
| `cred.history` (new) | `~/.bash_history`, `~/.zsh_history`, `~/.histfile`, `~/.local/share/fish/fish_history`, `~/.python_history`, `~/.psql_history`, `~/.mysql_history` | `file_open`, `inode_rename`, `inode_link` | `.install` only | none |
| `cred.gpg` (new) | `~/.gnupg/private-keys-v1.d/`, `~/.gnupg/secring.gpg`, `~/.password-store/**`, `~/.local/share/keyrings/` | `file_open`, `inode_rename`, `inode_link` | `.agent`, `.install` | `gpg`, `gpg-agent`, `gpg2` |
| `cred.browser` (new) | `~/.mozilla/firefox/*/cookies.sqlite`, `~/.mozilla/firefox/*/logins.json`, `~/.mozilla/firefox/*/key4.db`, `~/.config/google-chrome/*/Cookies`, `~/.config/google-chrome/*/Login Data`, `~/.config/chromium/*/Cookies`, `~/.config/chromium/*/Login Data` | `file_open`, `inode_rename`, `inode_link` | `.agent`, `.install` | `firefox`, `firefox-esr`, `chrome`, `chromium` (absolute paths where the binary is outside system bin dirs) |

Why these splits: classes owned by interpreter-run consumers (cloud CLIs, agent CLIs) or by shells (history) get install/orphan rules only, because an agent's own reads are normal work and its consumer cannot be named in `except_openers`. Classes with a native consumer (gpg, browsers) also get an agent rule.

`except_openers` apply to the whole class, so `gh` reading `.npmrc` is also exempt, and `gh gist create` could carry it out. The shipped `cred.ssh` already accepts the same trade (`scp` is exempt for every key). It is accepted here too, and stated in the class comment. `~/.ssh` entries stay in `cred.ssh` and the FIM ssh sets; nothing here touches them.

### 4.2 Persistence writes (A2)

All classes use `hooks = ["write", "namespace"]` with `.agent` (AGENT) and `.install` (PKG_INSTALL, ORPHAN_OF) rules, like `persist.system`. No rule names `PKG_MANAGER`, so an untagged dpkg or rpm run is never matched. A package manager started by a tagged lineage (an agent's `sudo apt install`) keeps its tag and **is** matched, by design: spec G1 says "the inherited tag wins". Its postinst writes (adduser to `/etc/passwd`, files in `/etc/cron.daily`) produce `.agent` audit records. That is intended: an agent installing system packages is worth a record.

| Class | Paths |
|---|---|
| `persist.privilege` (new) | `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/doas.conf`, `/etc/polkit-1/rules.d/`, `/etc/passwd`, `/etc/group` |
| `persist.login` (new) | `/etc/profile`, `/etc/profile.d/`, `/etc/bash.bashrc`, `/etc/environment`, `/etc/rc.local`, `/etc/init.d/`, `/etc/update-motd.d/` |
| `persist.system` (extend) | add `/etc/cron.hourly/`, `/etc/cron.daily/`, `/etc/cron.weekly/`, `/etc/cron.monthly/`, `/etc/anacrontab`, `/var/spool/at/`, `/etc/systemd/user/`, `/etc/systemd/system-generators/`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d/` |
| `persist.path` (new) | `/usr/local/bin/`, `/usr/local/sbin/` |
| `persist.logs` (new) | `/var/log/**`, with `hooks = ["namespace", "inode_setattr"]`: unlink, rename and truncation (`: > auth.log`, `truncate`) are the signal; appends (`file_write`) are not recorded. The builder confirms that an `O_TRUNC` open reaches `inode_setattr` |

`/etc/shadow` and `/etc/gshadow` writes are recorded by `cred.system` (one class per inode).

Known audit noise to measure, not avoid: `persist.path` will record `sudo npm -g` under `PKG_INSTALL`, and `persist.logs` will record log rotation by a tagged lineage. Both stay audit only.

### 4.3 FIM additions (A3)

- `init` set: add `/etc/update-motd.d`, `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly`, `/etc/cron.monthly`, `/etc/anacrontab`.
- New set `local-bin`: `/usr/local/bin`, `/usr/local/sbin`, with `recursive = true` and `judge = "record"` (as `user-bin`).

### 4.4 Sigma recon pack (B1)

Eight rules, written from scratch (MIT), under `crates/trueroot/assets/sigma/linpeas/`, one YAML file each. Every rule uses only the five supported fields.

| id | Detects | Selection (sketch) | level |
|---|---|---|---|
| `trueroot.recon.suid_find` | setuid/setgid enumeration | `Image\|endswith: /find` and `CommandLine\|contains` any of `-perm -4000`, `-perm -u=s`, `-perm -2000`, `-perm -g=s`, `-perm -6000`, `-perm /4000`, `-perm /6000` | medium |
| `trueroot.recon.getcap_recursive` | file-capability enumeration | `Image\|endswith: /getcap` and `CommandLine\|contains: ' -r'` | medium |
| `trueroot.cred.shadow_read_tool` | shadow read through a generic tool | `Image\|endswith` any of `/cat`, `/head`, `/tail`, `/less`, `/more`, `/strings`, `/base64`, `/xxd`, `/cp`, `/dd` and `CommandLine\|contains` any of `/etc/shadow`, `/etc/gshadow` | high |
| `trueroot.cred.imds_request` | cloud metadata request | `Image\|endswith` any of `/curl`, `/wget` and `CommandLine\|contains` any of `169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254` | high |
| `trueroot.recon.known_tool` | known enumeration tools by name | `Image\|contains` or `CommandLine\|contains` any of `linpeas`, `pspy`, `LinEnum`, `lse.sh`, `linux-exploit-suggester`, `les.sh`, `deepce` | high |
| `trueroot.recon.sudo_list` | sudo rule listing | `Image\|endswith: /sudo` and `CommandLine\|contains` any of `' -l'`, `' --list'`, `' -ll'` | low |
| `trueroot.cred.private_key_search` | searching for private keys | `Image\|endswith` any of `/grep`, `/rg`, `/find` and `CommandLine\|contains` any of `PRIVATE KEY`, `-name id_rsa`, `-name id_ed25519`, `-name '*.pem'` | medium |
| `trueroot.priv.docker_socket_curl` | raw Docker API over the socket | `Image\|endswith: /curl` and `CommandLine\|contains` all of `--unix-socket`, `docker.sock` | high |

Shipping and default: the pack lives in the repo and is installed to `/usr/share/trueroot/sigma/linpeas/` by packaging. `sigma_rules_dir` stays unset by default, so Sigma stays off unless configured. The dogfood config may point at it after the audit week, with the owner's say-so.

### 4.5 Tests (TDD)

**Policy classes.** One vmtest scenario per new or extended class, all on the shipped policy in audit:
1. A read or write by the tagged launcher (`AGENT` or `LT_NPM`, whichever the class has a rule for) is recorded as a `policy_match` with the expected `rule.id`.
2. The same action untagged (`/bin/sh`) is not recorded.
3. Where the class has `except_openers`, one named opener's access is not recorded. For `cred.system` this is `sudo -n true` under `AGENT`, which proves sudo's own PAM read of `/etc/shadow` is not recorded, and is the noisiest case.
4. Where a path did not exist before the test, the test removes what it created.

Extend `default_policy_loads_clean` with every new class name. Also add a pure unit test, next to the existing `policy_maps` tests, that compiles `SHIPPED` and asserts no inode is dropped for being in two classes, on a fixture tree that holds every listed path.

**FIM.** One scenario: a write to `/etc/update-motd.d/<new file>` produces a `file_change`. One for `/usr/local/bin/<new file>`.

**Sigma.** A unit test per rule in `detect/` that loads the YAML from `assets/sigma/linpeas/` and checks one positive and one near-miss negative field view, for example `find / -perm -4000` matches and `find / -name foo` does not. One vmtest scenario (`sigma_linpeas_pack`) with `sigma_rules_dir` set to the pack. It runs three positives in the guest (`find / -perm -4000 -maxdepth 1`, `getcap -r /usr/bin`, `cat /etc/shadow`), one untagged and one under `AGENT`, and asserts a `sigma_match` for each with the rule id and lineage.

Each test is written first, run, and must fail for the intended reason (no record, wrong rule id) before the policy or rule is added.

## 5. Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| A. Policy and FIM only | Cheapest, no kernel code, fits the existing test pattern. Covers tagged lineages only. | Chosen, first |
| B. A plus a Sigma recon pack | Adds the only coverage for an untagged intruder doing recon, using records that already exist. Command-line matching is easy to evade by renaming. | Chosen, second |
| C. A + B plus kernel hooks | Closes socket, setuid, module, `/proc` and breadth gaps, and the ssh-agent/gpg-agent gaps. Each is its own project with verifier and kernel-version risk. | Deferred: separate designs |

## 6. Decided by the owner

- Use the linPEAS check list as signal; never run linPEAS on any host.
- Scope: A then B, audit mode only, one vmtest scenario per rule.
- The dogfood server stays unchanged during the audit week.
- Merge bar: green vmtests (every scenario red then green) and green CI. Noise is measured after the audit week, and a noisy `.agent` rule is dropped or narrowed in a follow-up.

## 7. Calls made by the designer (correct any)

- The class split in §4.1 and §4.2, including install-only for cloud, agent tokens and history.
- `persist.logs` records unlink, rename and truncation, not appends.
- `.git-credentials`, `.kube/config`, `.netrc` and cargo credentials get install-only rules, since their consumers cannot be named without exempting git or missing binaries outside the system bin dirs.
- Sigma rules match case-sensitively, so each name-based selection lists the case variants it needs.
- The Sigma pack ships but stays off by default.
- `.env` files are left out as a path rule.

## 8. Left to the builder

- How existing classes handle a file replaced by rename (`/etc/shadow` is rewritten via a temp file and rename by `passwd` and `chpasswd`). Verify that the guard follows the new inode before relying on the `cred.system` read rule after a password change, and add that to the scenario if it does not.
- Whether mid-path globs (`~/.mozilla/firefox/*/cookies.sqlite`) expand as expected under `~/` handling, and whether a space in `Login Data` needs escaping.
- The exact `except_openers` list after the first scenario run shows which PAM helpers really open `/etc/shadow` on debian12.
- The Sigma YAML subset the evaluator accepts (modifiers `endswith`, `contains`, `contains|all`), checked against `detect/load.rs`.
- The packaging path for the Sigma pack.
- Order of work: A1, A2 and A3 before B1. Within A, the cheapest proof first (`cred.system`, then `persist.login` with `update-motd.d`).
