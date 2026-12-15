# Web-runtime slice 2 implementation plan (audit only)

**Goal:** design `docs/superpowers/specs/2026-12-04-web-runtime-lineage-design.md` §7 item 2: `.web` rules on the foreign-credential and persistence classes, `web.appcfg`, service homes, `persist.php` and the `/etc/php` FIM set. Kill test K-W7 and the config half of K-W3, audit only.

**Out of scope (owner):** `web_session` and any `TaskLineage`/`RAW_VERSION` change (Q4, slice 4); the docroot classes, `file_exec` and the name-suffix predicate (slice 5); egress (slice 6); response (slice 7); containers (Q7). No eBPF change: rule matching is `tag_mask & tags`, so the web bits need TOML only.

**D1 (deny-in-audit): ruled option (a) (owner, 2026-12-09: audit now, revisit after the PHP-site soak).** Originally undecided. Read here as: may a `.web` rule ship `mode = "enforce"` while the rest of the shipped profile is audit? This slice does not need it decided: every new rule ships `action = "deny"`, `mode = "audit"`, the form every shipped rule already has (the policy model records audit through a deny rule in audit mode). The enforce half of K-W7 and K-W3 ("denied in enforce") is left out and reported as blocked on D1.

## Tasks

### 1. `[web] roots` and `@web/` in the policy file
- `Policy.web: Option<Web { roots }>`, version 2 only. A `paths`/`exclude` entry starting `@web/` expands once per root, as `~/` does per home; `@web/../x` names `x` in the root's parent (WordPress keeps `wp-config.php` one level up). Roots are absolute, may be globs, and may not hold `.`/`..`/empty components, so no expansion yields `//`.
- verify: new tests in `crates/trueroot-policy/tests/policy.rs` fail first (parse error on `[web]`), then pass: expansion per root, parent form, root `/`, bad roots rejected, `[web]` in version 1 rejected, no roots gives an empty class.

### 2. Service homes
- `homes_from_passwd` also returns the home of each web service account (`www-data`, `apache`, `nginx`, `http`, `wwwrun`, `lighttpd`), whatever its uid; a home of `/` is skipped. FIM and the AV sweep use the same list.
- verify: `fs_resolver_homes_from_passwd` extended first (fails on missing `/var/www`), then passes.

### 3. Shipped policy: `.web` rules, `persist.php`, `web.appcfg`
- `<class>.web` (tags `WEB_RUNTIME`, `WEB_SPAWN`, deny, audit) on `cred.ssh`, `cred.system`, `cred.tokens`, `cred.dev-tokens`, `cred.history`, `persist.system`, `persist.path`, `persist.privilege`, `persist.shell-rc`.
- `persist.php`: `/etc/php/**`, `/opt/plesk/php/**`, `/usr/lib/php/`, write + namespace; `.agent`, `.install`, `.web`.
- `web.appcfg`: file_open + rename + link over `@web/` names (at most 8 distinct names, so no host can exceed `MAX_NAMED_CHILDREN`); one rule, `web.appcfg.spawn` (`WEB_SPAWN` only; the runtime reads its own config). `[web] roots = ["/var/www/html"]`.
- verify: `shipped_policy_has_the_expected_rule_ids` and new `shipped_web_*` tests fail first, then pass; `shipped_policy_fits_the_maps_with_many_homes` re-measured with a service home and a web root.

### 4. FIM set `php`
- `[[set]] id = "php"`: `/etc/php`, RHEL's `/etc/php.ini`, `/etc/php.d`, `/etc/php-fpm.conf`, `/etc/php-fpm.d`, and `/usr/lib/php`; recursive, judge `truth`.
- verify: unit test on `default_watch()` fails first, then passes; VM `default_watches_php_config` (debian12).

### 5. VM kill tests
- `lt-webd` gains `GET /include?path=` (the worker opens and reads, as PHP `include`).
- `web_app_credentials` (K-W7 + K-W3 config half, audit): runtime include of `/srv/www/.env` gives no record; a spawn's `cat` of it gives `web.appcfg.spawn` audit; the runtime's include of a root ssh key gives `cred.ssh.web` audit; `sudo sh -c 'echo auto_prepend_file=... > /etc/php/<t>/conf.d/zz.ini'` gives `persist.php.web` audit with `WEB_SPAWN`.
- `default_policy_loads_clean` lists the two new classes.
- verify: each scenario fails before the policy change (no record / unknown class), passes after, on debian12 through the VM slot wrapper.

### 6. Docs
- `docs/limitations.md` (web section: slice 2 coverage and gaps; G-26 numbers), the shipped policy header, `cli/policy.rs` home note.
- verify: all five local gates.

## Run 2: owner rulings (2026-12-09)

- D1: option (a). Every web rule stays audit; revisit after the PHP-site soak.
- `.web` audit rules added on `cred.aws-sso` and `cred.cloud`; the other classes without one stay as they are.
- `[web] roots` default stays `/var/www/html`.
- `cred.tokens.web` matches `WEB_SPAWN` only: the runtime reading its own service home's `.pgpass` or `.my.cnf` is not recorded; a process it runs is.
- The `web.appcfg` 8-name budget is deferred to slice 4 (open).
- verify: `shipped_policy_has_the_expected_rule_ids` and `shipped_web_rules_match_both_web_tags_in_audit` fail first (missing `cred.aws-sso.web`/`cred.cloud.web`; `cred.tokens.web` matched `WEB_RUNTIME`), then pass; `web_app_credentials` covers `.pgpass` and `~/.aws/credentials` on debian12; NAMED re-measured.
