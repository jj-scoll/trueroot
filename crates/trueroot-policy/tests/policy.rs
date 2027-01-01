use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use trueroot_common::fsid::{self, Mounts, encode_kernel_dev};
use trueroot_common::{
    CLASS_EXCLUDED, CLASS_UNPLACED, DirClass, InodeKey, LaunchCfg, MAX_RULES_PER_CLASS, NameKey,
    OpenerKey, RULES_MAX, UNTAGGED_OBJ_MAX, UntaggedEntry, hook_bit, tags,
};
use trueroot_events::{Mode, Tag};
use trueroot_policy::{
    Action, CheckError, CompiledLaunch, CompiledPolicy, Decision, Found, FsResolver, Hold, Hook,
    LaunchGuard, MAX_NAMED_CHILDREN, Matches, ParentAllow, PathKind, PolicyError, Resolver, Route,
    SELF_CLASS, SELF_RULE, SelfPaths, TREE_DEPTH, UNPLACED_CLASS, UNPLACED_RULE, Warning, check,
    class_in_any_dir, compile, compile_with, evaluate, evaluate_name, evaluate_untagged,
    expand_web, homes_from_passwd, parse, path_kind,
};

/// The shipped default policy, `crates/trueroot/assets/policy.toml`.
const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../trueroot/assets/policy.toml"
));

/// Resolver keyed on the exact glob string and exe name, so tests choose the
/// inodes each class and opener resolves to.
#[derive(Default)]
struct FakeResolver {
    paths: BTreeMap<String, Vec<InodeKey>>,
    exes: BTreeMap<String, Vec<InodeKey>>,
    /// Exe names whose keys live on a filesystem without unique inode keys.
    shared_ino: Vec<String>,
    /// Per glob: the keys a non-empty `exclude` removes.
    excluded: BTreeMap<String, Vec<InodeKey>>,
    /// Per directory glob (as `compile` passes it, ending in `/`).
    dirs: BTreeMap<String, Vec<InodeKey>>,
    parents: BTreeMap<PathBuf, InodeKey>,
    /// Path -> the path with every symlink resolved.
    canon: BTreeMap<PathBuf, PathBuf>,
    /// Directories others than root can write to.
    open: Vec<PathBuf>,
    /// Directories that do not answer.
    held: BTreeSet<PathBuf>,
}

impl FakeResolver {
    fn excluded(mut self, glob: &str, keys: &[InodeKey]) -> Self {
        self.excluded.insert(glob.into(), keys.to_vec());
        self
    }
    /// The directory of key `k` is reported at `<glob without its last /> # <ino>`.
    fn dir(mut self, glob: &str, keys: &[InodeKey]) -> Self {
        self.dirs.insert(glob.into(), keys.to_vec());
        self
    }
    fn parent(mut self, path: &str, key: InodeKey) -> Self {
        self.parents.insert(path.into(), key);
        self
    }
    fn canon(mut self, path: &str, target: &str) -> Self {
        self.canon.insert(path.into(), target.into());
        self
    }
    fn open(mut self, dir: &str) -> Self {
        self.open.push(dir.into());
        self
    }
    fn held(mut self, dir: &str) -> Self {
        self.held.insert(dir.into());
        self
    }
    fn shared_ino_exe(mut self, name: &str, keys: &[InodeKey]) -> Self {
        self.shared_ino.push(name.into());
        self.exe(name, keys)
    }
    fn path(mut self, glob: &str, keys: &[InodeKey]) -> Self {
        self.paths.insert(glob.into(), keys.to_vec());
        self
    }
    fn exe(mut self, name: &str, keys: &[InodeKey]) -> Self {
        self.exes.insert(name.into(), keys.to_vec());
        self
    }
    /// `key` at `path`, in the directories that `parents` has for it.
    fn found(&self, path: String, key: InodeKey) -> Found {
        let mut at = Path::new(&path);
        at = self.canon.get(at).map_or(at, PathBuf::as_path);
        let mut dirs = Vec::new();
        while let Some(dir) = self.parent_of(at) {
            dirs.push(dir);
            let Some(up) = at.parent() else { break };
            at = up;
        }
        Found {
            dirs,
            ..Found::new(path, key)
        }
    }
}

impl Resolver for FakeResolver {
    fn paths(&self, globs: &[String], exclude: &[String], _hold: &Hold) -> Matches {
        let objects = globs
            .iter()
            .flat_map(|g| {
                let out = self.excluded.get(g).filter(|_| !exclude.is_empty());
                self.paths
                    .get(g)
                    .into_iter()
                    .flatten()
                    .filter(move |k| !out.is_some_and(|x| x.contains(k)))
                    .map(move |k| self.found(format!("{g}#{}", k.ino), *k))
            })
            .collect();
        Matches {
            objects,
            ..Matches::default()
        }
    }
    fn dirs(&self, globs: &[String], _hold: &Hold) -> Matches {
        let objects = globs
            .iter()
            .flat_map(|g| {
                let at = g.strip_suffix('/').expect("a directory glob ends in /");
                self.dirs
                    .get(g)
                    .into_iter()
                    .flatten()
                    .map(move |k| self.found(format!("{at}#{}", k.ino), *k))
            })
            .collect();
        Matches {
            objects,
            ..Matches::default()
        }
    }
    fn excluded_files(
        &self,
        globs: &[(String, u32)],
        exclude: &[String],
        _max: usize,
    ) -> (Vec<Found>, usize) {
        let children = globs.iter().flat_map(|(glob, depth)| {
            (0..*depth).map(move |d| format!("{glob}*{}", "/*".repeat(d as usize)))
        });
        let files = children.filter(|_| !exclude.is_empty()).flat_map(|g| {
            let keys = self.excluded.get(&g).cloned().unwrap_or_default();
            let file = move |k: InodeKey| self.found(format!("{g}#{}", k.ino), k);
            keys.into_iter().map(file)
        });
        (files.collect(), 0)
    }
    fn parent_of(&self, path: &Path) -> Option<InodeKey> {
        self.parents.get(path).copied()
    }
    fn root_only(&self, path: &Path) -> bool {
        !self.open.iter().any(|dir| path.starts_with(dir))
    }
    fn exe(&self, name: &str) -> Vec<InodeKey> {
        self.exes.get(name).cloned().unwrap_or_default()
    }
    fn exe_keys_unique(&self, name: &str) -> bool {
        !self.shared_ino.iter().any(|n| n == name)
    }
    fn unread(&self) -> BTreeSet<PathBuf> {
        self.held.clone()
    }
}

fn ik(ino: u64) -> InodeKey {
    InodeKey { dev: 7, ino }
}

fn parse_ok(src: &str) -> trueroot_policy::Policy {
    parse(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"))
}

fn check_errors(src: &str) -> Vec<CheckError> {
    check(&parse_ok(src)).expect_err("check should fail")
}

fn class_for(c: &CompiledPolicy, id: &str) -> u32 {
    let pos = c.class_ids.iter().position(|x| x == id).expect("class id");
    u32::try_from(pos).unwrap() + 1
}

fn rule_for(c: &CompiledPolicy, id: &str) -> u32 {
    u32::try_from(c.rule_ids.iter().position(|x| x == id).expect("rule id")).unwrap()
}

const CLASS_X: &str = r#"
version = 1
[[object_class]]
id = "x"
hook = "file_open"
paths = ["/x"]
"#;

fn rule(id: &str, tags: &str, action: &str, extra: &str) -> String {
    format!(
        "[[rule]]\nid = \"{id}\"\nobject_class = \"x\"\ntags = [{tags}]\naction = \"{action}\"\n{extra}\n"
    )
}

fn compile_x(rules: &[String], r: &FakeResolver) -> CompiledPolicy {
    let src = format!("{CLASS_X}{}", rules.concat());
    compile(&parse_ok(&src), r).unwrap_or_else(|e| panic!("compile failed: {e}\n{src}"))
}

// ---------------------------------------------------------------- parse

/// The Phase 1 default: the canary alone, version 1. Tests of version 1
/// lowering use it now that the shipped file is version 2.
const CANARY_V1: &str = r#"
version = 1

[[object_class]]
id = "trueroot-canary"
hook = "file_open"
paths = ["/var/lib/trueroot/canary"]

[[rule]]
id = "audit.canary"
object_class = "trueroot-canary"
tags = ["AGENT", "PKG_INSTALL", "ORPHAN_OF"]
action = "deny"
mode = "audit"
"#;

#[test]
fn parses_shipped_default_policy() {
    let p = parse_ok(SHIPPED);
    let class = p
        .object_class
        .iter()
        .find(|c| c.id == "trueroot-canary")
        .expect("canary class");
    assert_eq!(class.hook, Some(Hook::FileOpen));
    assert_eq!(class.paths, vec!["/var/lib/trueroot/canary".to_string()]);
    assert!(class.exclude.is_empty());
    let r = p
        .rule
        .iter()
        .find(|r| r.id == "audit.canary")
        .expect("canary rule");
    assert_eq!(r.object_class, "trueroot-canary");
    assert_eq!(r.tags, vec![Tag::Agent, Tag::PkgInstall, Tag::OrphanOf]);
    assert_eq!(r.action, Action::Deny);
    assert_eq!(r.mode, Mode::Audit);
    assert!(r.except_openers.is_empty());
    assert_eq!(check(&p), Ok(vec![]));
}

// W1 Task 16: the default profile. K3 outcome (b), and the owner kept the
// AGENT rules in audit (rulings 2026-12-02), so all 13 rules ship.

const SHIPPED_CLASSES: &[&str] = &[
    "cred.ssh",
    "cred.tokens",
    "cred.aws-sso",
    "persist.shell-rc",
    "persist.user-units",
    "persist.agent-config",
    "persist.system",
    "cred.system",
    "cred.cloud",
    "cred.dev-tokens",
    "cred.agent-tokens",
    "cred.history",
    "cred.gpg",
    "cred.browser",
    "persist.login",
    "persist.privilege",
    "persist.path",
    "persist.logs",
    "persist.php",
    "persist.repo-hooks",
    "persist.repo-tools",
    "persist.repo-settings",
    "kernel.helper",
    "kernel.mac",
];

/// Shipped classes that also have a `<class>.web` rule (`WEB_RUNTIME`,
/// `WEB_SPAWN`): the foreign credentials and the persistence a web shell
/// reaches for (web-runtime design 2026-12-04 §5.3, §5.7).
const WEB_RULED: &[&str] = &[
    "cred.ssh",
    "cred.system",
    "cred.tokens",
    "cred.aws-sso",
    "cred.cloud",
    "cred.dev-tokens",
    "cred.history",
    "persist.system",
    "persist.path",
    "persist.privilege",
    "persist.shell-rc",
    "persist.php",
    "kernel.helper",
    "kernel.mac",
];

/// `.web` rules that match `WEB_SPAWN` only: the runtime reads these files
/// in its own service home (a `.pgpass` for its database), so only what it
/// runs is recorded (owner ruling, 2026-12-09).
const WEB_SPAWN_ONLY: &[&str] = &["cred.tokens.web"];

/// Shipped classes with a `<class>.handoff` rule (`HANDOFF`), audit: the
/// ten `cred.*` and six `persist.*` classes of the handoff-tag addendum
/// §4.5 (owner answer 8, 2026-12-10), and the two `kernel.*` classes.
const HANDOFF_RULED: &[&str] = &[
    "cred.ssh",
    "cred.tokens",
    "cred.aws-sso",
    "cred.cloud",
    "cred.dev-tokens",
    "cred.agent-tokens",
    "cred.history",
    "cred.gpg",
    "cred.browser",
    "cred.system",
    "persist.shell-rc",
    "persist.user-units",
    "persist.system",
    "persist.login",
    "persist.privilege",
    "persist.path",
    "kernel.helper",
    "kernel.mac",
];
/// The canary's `HANDOFF` rule, named after `audit.canary`, not its class.
const CANARY_HANDOFF: &str = "audit.canary.handoff";

/// Shipped exec classes (web-runtime slice 5, design §5.2, on `file_exec`;
/// issue #86's `exec.web-loader`, on `exec_target`), each with one
/// `<class>.spawn` rule.
const WEB_EXEC_CLASSES: &[&str] = &["exec.web-deny", "exec.web-loader", "web.staged"];

/// Shipped docroot classes (web-runtime slice 5, design §5.3), each with a
/// `<class>.spawn` rule and a `suffix_only` `<class>.runtime` rule.
const WEB_TREE_CLASSES: &[&str] = &["web.docroot", "web.uploads"];

/// Shipped classes with an install rule and no agent rule: their readers
/// are normal agent work and cannot be named in `except_openers`.
const INSTALL_ONLY: &[&str] = &[
    "cred.aws-sso",
    "cred.cloud",
    "cred.dev-tokens",
    "cred.agent-tokens",
    "cred.history",
];

/// Every `~/` path the shipped policy names, relative to a home; a trailing
/// `/` is a directory. For a directory or tree class, a file inside it.
const HOME_FIXTURE: &[&str] = &[
    ".ssh/id_ed25519",
    ".ssh/authorized_keys",
    ".npmrc",
    ".pypirc",
    ".aws/config",
    ".aws/credentials",
    ".aws/sso/cache/x.json",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".config/systemd/user/x.service",
    ".config/autostart/x.desktop",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".cursor/x",
    ".config/gh/hosts.yml",
    ".docker/config.json",
    ".pgpass",
    ".my.cnf",
    ".config/gcloud/credentials.db",
    ".config/gcloud/access_tokens.db",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/legacy_credentials/a/adc.json",
    ".azure/msal_token_cache.json",
    ".azure/accessTokens.json",
    ".boto",
    ".terraform.d/credentials.tfrc.json",
    ".config/rclone/rclone.conf",
    ".git-credentials",
    ".kube/config",
    ".netrc",
    ".cargo/credentials.toml",
    ".codex/auth.json",
    ".claude/.credentials.json",
    ".claude/skills/a/SKILL.md",
    ".claude/plugins/installed_plugins.json",
    ".claude/hooks/x.sh",
    ".claude/commands/x.md",
    ".claude/agents/x.md",
    ".claude.json",
    ".gemini/oauth_creds.json",
    ".gemini/config/mcp_config.json",
    ".gemini/antigravity-cli/settings.json",
    ".qwen/settings.json",
    ".copilot/config.json",
    ".copilot/hooks/x.json",
    ".copilot/mcp-oauth-config/x.json",
    ".copilot/mcp-secrets/x.json",
    ".config/anthropic/credentials/default.json",
    ".config/goose/secrets.yaml",
    ".config/opencode/opencode.json",
    ".local/share/opencode/auth.json",
    ".hermes/.env",
    ".kiro/secrets.json",
    ".kiro/settings/mcp.json",
    ".openclaw/openclaw.json",
    ".openclaw/state/openclaw.sqlite",
    ".openclaw/credentials/whatsapp/a/creds.json",
    ".openclaw/agents/main/agent/openclaw-agent.sqlite",
    ".openclaw/agents/main/agent/codex-home/auth.json",
    ".openclaw/openclaw-id/gateway-v2.key",
    ".openclaw/node-openclaw-id/x.key",
    ".cursor/credentials.json",
    ".openai/auth.json",
    ".anthropic/auth.json",
    ".bash_history",
    ".zsh_history",
    ".histfile",
    ".local/share/fish/fish_history",
    ".python_history",
    ".psql_history",
    ".mysql_history",
    ".gnupg/private-keys-v1.d/k.key",
    ".gnupg/secring.gpg",
    ".password-store/a/b.gpg",
    ".local/share/keyrings/login.keyring",
    ".mozilla/firefox/ab12.default-release/logins.json",
    ".config/google-chrome/Default/Network/Cookies",
];

/// A home holding every [`HOME_FIXTURE`] entry.
fn fixture_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    for rel in HOME_FIXTURE {
        let p = home.path().join(rel);
        if rel.ends_with('/') {
            std::fs::create_dir_all(&p).unwrap();
        } else {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "x\n").unwrap();
        }
    }
    home
}

/// The class id `key` is in, if any.
fn obj_class_of(c: &CompiledPolicy, key: InodeKey) -> Option<u32> {
    c.obj_class
        .iter()
        .find(|(k, _)| *k == key)
        .map(|&(_, id)| id)
}

/// Design anti-goal: a new class must not silently drop an existing guard.
/// An inode two classes resolve to is dropped from both, so a home holding
/// every shipped `~/` path must compile with no such inode.
#[test]
fn shipped_policy_puts_no_object_in_two_classes() {
    let home = fixture_home();
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let c = compile(&parse_ok(SHIPPED), &r).expect("shipped policy compiles on the fixture home");
    let twice: Vec<&Warning> = c
        .warnings
        .iter()
        .filter(|w| matches!(w, Warning::ObjectInTwoClasses { .. }))
        .collect();
    assert!(twice.is_empty(), "inodes in two classes: {twice:#?}");
}

/// Plan review focus 1: `application_default_credentials.json` is 36
/// bytes, over `NAME_MAX`, so it may not be an absent name. A home with
/// `~/.config/gcloud/` and no ADC file must still compile.
#[test]
fn shipped_policy_compiles_with_gcloud_but_no_adc() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".config/gcloud")).unwrap();
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    if let Err(e) = compile(&parse_ok(SHIPPED), &r) {
        panic!("shipped policy fails on a home with gcloud but no ADC file: {e:?}");
    }
}

/// `cred.tokens` also holds the gh, docker, postgres and mysql client
/// tokens, and excepts those clients (not curl: it would exempt uploading
/// any token file).
#[test]
fn shipped_cred_tokens_guards_cli_tokens() {
    let home = fixture_home();
    let p = parse_ok(SHIPPED);
    let c = compile(&p, &FsResolver::new(vec![home.path().into()]).unwrap()).unwrap();
    let cls = class_for(&c, "cred.tokens");
    for rel in [
        ".config/gh/hosts.yml",
        ".docker/config.json",
        ".pgpass",
        ".my.cnf",
    ] {
        let key = fsid::inode_key_for(&home.path().join(rel)).unwrap();
        assert_eq!(
            obj_class_of(&c, key),
            Some(cls),
            "~/{rel} is not in cred.tokens"
        );
    }
    for id in ["cred.tokens.agent", "cred.tokens.install"] {
        let r = p.rule.iter().find(|r| r.id == id).expect(id);
        for name in ["gh", "docker", "psql", "mysql"] {
            assert!(
                r.except_openers.iter().any(|o| o == name),
                "{id} lacks {name}"
            );
        }
        assert!(
            !r.except_openers.iter().any(|o| o == "curl"),
            "{id} excepts curl"
        );
    }
}

/// Plan review focus 2: a real Chrome tree holds many non-profile
/// directories. Only profile directories may get absent-name entries
/// (NAMED holds `NAMED_MAX`), and the cookie file is `<profile>/Network/Cookies`.
/// A space in `Login Data` needs no escaping.
#[test]
fn shipped_browser_globs_match_profiles_only() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let ff = h.join(".mozilla/firefox");
    let chrome = h.join(".config/google-chrome");
    for d in [
        ff.join("ab12.default-release"),
        ff.join("Crash Reports"),
        ff.join("Pending Pings"),
        chrome.join("Default/Network"),
        chrome.join("Profile 1"),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    for i in 0..30 {
        std::fs::create_dir(chrome.join(format!("d{i}"))).unwrap();
    }
    let files = [
        ff.join("ab12.default-release/logins.json"),
        chrome.join("Default/Network/Cookies"),
        chrome.join("Default/Login Data"),
    ];
    for f in &files {
        std::fs::write(f, "x\n").unwrap();
    }
    let r = FsResolver::new(vec![h.into()]).unwrap();
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "cred.browser");
    for f in &files {
        let key = fsid::inode_key_for(f).unwrap();
        assert_eq!(
            obj_class_of(&c, key),
            Some(cls),
            "{} not in cred.browser",
            f.display()
        );
    }
    // Profile 1/Login Data, and the firefox profile's cookies.sqlite and
    // key4.db. Profile 1/Network/ does not exist, so it gives no entry.
    let named = c.named.iter().filter(|(_, id)| *id == cls).count();
    assert_eq!(named, 3, "cred.browser absent-name entries");
}

/// `cred.gpg`: both rules except exactly the gpg tools. `gpg-agent` reads
/// key files lazily and only for a real key, so no vmtest can prove the
/// exemption; this test pins it.
#[test]
fn shipped_cred_gpg_excepts_the_gpg_tools() {
    let p = parse_ok(SHIPPED);
    for id in ["cred.gpg.agent", "cred.gpg.install"] {
        let r = p.rule.iter().find(|r| r.id == id).expect(id);
        assert_eq!(r.except_openers, ["gpg", "gpg-agent", "gpg2"], "{id}");
    }
}

/// `cred.system`: shadow files and ssh host keys, read and written, by an
/// agent or an install.
#[test]
fn shipped_cred_system_guards_shadow_and_host_keys() {
    let r = FakeResolver::default()
        .path("/etc/shadow", &[ik(1)])
        .path("/etc/gshadow", &[ik(2)])
        .path("/etc/shadow-", &[ik(3)])
        .path("/etc/gshadow-", &[ik(4)])
        .path("/etc/ssh/ssh_host_*_key", &[ik(5), ik(6)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "cred.system");
    for i in 1..=6 {
        assert_eq!(obj_class_of(&c, ik(i)), Some(cls), "ik({i})");
    }
    assert_eq!(
        evaluate(&c, cls, tags::AGENT, ik(99)),
        Decision::Deny {
            rule: rule_for(&c, "cred.system.agent"),
            mode: Mode::Audit,
        }
    );
    assert_eq!(
        evaluate(&c, cls, tags::PKG_INSTALL, ik(99)),
        Decision::Deny {
            rule: rule_for(&c, "cred.system.install"),
            mode: Mode::Audit,
        }
    );
    assert_eq!(evaluate(&c, cls, 0, ik(99)), Decision::NoMatch);
}

/// `persist.login`: the motd scripts directory and the login profile are
/// guarded for writes.
#[test]
fn shipped_persist_login_guards_motd() {
    let r = FakeResolver::default()
        .dir("/etc/update-motd.d/", &[ik(1)])
        .path("/etc/profile", &[ik(2)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "persist.login");
    assert!(
        c.dir_class.contains(&(ik(1), dc(cls, 1))),
        "/etc/update-motd.d/ not in persist.login: {:?}",
        c.dir_class
    );
    assert_eq!(obj_class_of(&c, ik(2)), Some(cls), "/etc/profile");
}

/// `persist.privilege`: sudoers, its drop-in directory and the account
/// files are guarded for writes.
#[test]
fn shipped_persist_privilege_guards_sudoers() {
    let r = FakeResolver::default()
        .path("/etc/sudoers", &[ik(1)])
        .path("/etc/passwd", &[ik(2)])
        .dir("/etc/sudoers.d/", &[ik(3)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "persist.privilege");
    assert_eq!(obj_class_of(&c, ik(1)), Some(cls), "/etc/sudoers");
    assert_eq!(obj_class_of(&c, ik(2)), Some(cls), "/etc/passwd");
    assert!(
        c.dir_class.contains(&(ik(3), dc(cls, 1))),
        "/etc/sudoers.d/ not in persist.privilege: {:?}",
        c.dir_class
    );
}

/// `persist.system` also covers the periodic cron directories, anacron and
/// the loader's search path.
#[test]
fn shipped_persist_system_guards_cron_periodic() {
    let r = FakeResolver::default()
        .dir("/etc/cron.daily/", &[ik(1)])
        .dir("/etc/ld.so.conf.d/", &[ik(2)])
        .path("/etc/anacrontab", &[ik(3)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "persist.system");
    for (k, dir) in [(ik(1), "/etc/cron.daily/"), (ik(2), "/etc/ld.so.conf.d/")] {
        assert!(
            c.dir_class.contains(&(k, dc(cls, 1))),
            "{dir} not in persist.system: {:?}",
            c.dir_class
        );
    }
    assert_eq!(obj_class_of(&c, ik(3)), Some(cls), "/etc/anacrontab");
}

/// `persist.path`: a new executable early in root's `PATH`.
#[test]
fn shipped_persist_path_guards_local_bin() {
    let r = FakeResolver::default()
        .dir("/usr/local/bin/", &[ik(1)])
        .dir("/usr/local/sbin/", &[ik(2)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "persist.path");
    for (k, dir) in [(ik(1), "/usr/local/bin/"), (ik(2), "/usr/local/sbin/")] {
        assert!(
            c.dir_class.contains(&(k, dc(cls, 1))),
            "{dir} not in persist.path: {:?}",
            c.dir_class
        );
    }
}

#[test]
fn shipped_policy_is_version_2_and_all_audit() {
    let p = parse_ok(SHIPPED);
    assert_eq!(p.version, 2);
    assert!(p.rule.iter().all(|r| r.mode == Mode::Audit));
    assert!(p.rule.iter().all(|r| r.action == Action::Deny));
    assert_eq!(check(&p), Ok(vec![]));
}

#[test]
fn shipped_policy_has_the_expected_rule_ids() {
    let p = parse_ok(SHIPPED);
    let mut ids: Vec<&str> = p.rule.iter().map(|r| r.id.as_str()).collect();
    ids.sort_unstable();
    let mut want = vec![
        "audit.canary".to_string(),
        CANARY_HANDOFF.to_string(),
        "web.appcfg.spawn".to_string(),
    ];
    want.extend(WEB_EXEC_CLASSES.iter().map(|c| format!("{c}.spawn")));
    for class in WEB_TREE_CLASSES {
        want.push(format!("{class}.spawn"));
        want.push(format!("{class}.runtime"));
    }
    for class in SHIPPED_CLASSES {
        if !INSTALL_ONLY.contains(class) {
            want.push(format!("{class}.agent"));
        }
        want.push(format!("{class}.install"));
        if WEB_RULED.contains(class) {
            want.push(format!("{class}.web"));
        }
        if HANDOFF_RULED.contains(class) {
            want.push(format!("{class}.handoff"));
        }
    }
    want.sort_unstable();
    assert_eq!(ids, want);
    assert_eq!(ids.len(), want.len());
    let mut classes: Vec<&str> = p.object_class.iter().map(|c| c.id.as_str()).collect();
    classes.sort_unstable();
    let mut want_classes = SHIPPED_CLASSES.to_vec();
    want_classes.push("trueroot-canary");
    want_classes.push("web.appcfg");
    want_classes.extend(WEB_EXEC_CLASSES);
    want_classes.extend(WEB_TREE_CLASSES);
    want_classes.sort_unstable();
    assert_eq!(classes, want_classes);
    for r in &p.rule {
        if r.id == "audit.canary" || r.id == CANARY_HANDOFF {
            continue;
        }
        let (class, kind) = r.id.rsplit_once('.').unwrap();
        assert_eq!(r.object_class, class, "{}", r.id);
        let tags = match kind {
            "agent" => vec![Tag::Agent],
            // An agent whose parent exited carries ORPHAN_OF: it uses the
            // first all the time, and the agent rule has it for the second.
            "install"
                if ["cred.agent-tokens.install", "persist.repo-settings.install"]
                    .contains(&r.id.as_str()) =>
            {
                vec![Tag::PkgInstall]
            }
            "install" => vec![Tag::PkgInstall, Tag::OrphanOf],
            "web" if WEB_SPAWN_ONLY.contains(&r.id.as_str()) => vec![Tag::WebSpawn],
            "web" => vec![Tag::WebRuntime, Tag::WebSpawn],
            // The runtime execs a tool (or the loader) itself
            // (`proc_open` with an array).
            "spawn"
                if ["exec.web-deny.spawn", "exec.web-loader.spawn"].contains(&r.id.as_str()) =>
            {
                vec![Tag::WebSpawn, Tag::WebRuntime]
            }
            // The runtime reads its own config; only what it runs is matched.
            "spawn" => vec![Tag::WebSpawn],
            // Gated by the class's suffixes.
            "runtime" => vec![Tag::WebRuntime],
            "handoff" => vec![Tag::Handoff],
            other => panic!("rule kind {other}"),
        };
        assert_eq!(r.tags, tags, "{}", r.id);
    }
}

/// U8 (handoff-tag addendum §9): every shipped rule naming `HANDOFF` is a
/// `.handoff` audit deny on that tag alone. But for the canary's, it excepts
/// the openers its class's `.install` sibling excepts and leaves its class
/// within the per-class rule limit.
#[test]
fn shipped_policy_handoff_rules_audit() {
    let p = parse_ok(SHIPPED);
    let handoff: Vec<_> = p
        .rule
        .iter()
        .filter(|r| r.id.ends_with(".handoff") || r.tags.contains(&Tag::Handoff))
        .collect();
    assert_eq!(handoff.len(), HANDOFF_RULED.len() + 1);
    for r in handoff {
        assert_eq!(r.mode, Mode::Audit, "{}", r.id);
        assert_eq!(r.action, Action::Deny, "{}", r.id);
        assert_eq!(r.tags, vec![Tag::Handoff], "{}", r.id);
        if r.id == CANARY_HANDOFF {
            assert_eq!(r.object_class, "trueroot-canary");
            continue;
        }
        let class = r.id.strip_suffix(".handoff").unwrap();
        assert!(HANDOFF_RULED.contains(&class), "{}", r.id);
        let sibling = p
            .rule
            .iter()
            .find(|s| s.id == format!("{class}.install"))
            .expect("install sibling");
        assert_eq!(r.except_openers, sibling.except_openers, "{}", r.id);
        let in_class = p.rule.iter().filter(|s| s.object_class == class).count();
        assert!(
            in_class <= trueroot_common::MAX_RULES_PER_CLASS,
            "{class} has {in_class} rules"
        );
    }
    let e: Vec<_> = p
        .egress
        .iter()
        .filter(|e| e.tags.contains(&Tag::Handoff))
        .collect();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].id, "handoff-egress");
    assert_eq!(e[0].tags, vec![Tag::Handoff]);
    assert_eq!(e[0].allow, vec!["loopback".to_string()]);
    assert_eq!(e[0].mode, Mode::Audit);
}

/// U4: `"HANDOFF"` is a policy tag, compiled to bit 128.
#[test]
fn policy_parses_handoff_tag() {
    let r = FakeResolver::default().path("/x", &[ik(1)]);
    let c = compile_x(&[rule("x.handoff", "\"HANDOFF\"", "deny", "")], &r);
    let cls = class_for(&c, "x");
    assert_eq!(c.rules[0].1.rules[0].tag_mask, tags::HANDOFF);
    assert_eq!(tags::HANDOFF, 128);
    assert_eq!(
        evaluate(&c, cls, tags::HANDOFF, ik(9)),
        Decision::Deny {
            rule: rule_for(&c, "x.handoff"),
            mode: Mode::Audit,
        }
    );
    assert_eq!(
        evaluate(&c, cls, tags::ALL & !tags::HANDOFF, ik(9)),
        Decision::NoMatch
    );
}

/// U5: `HANDOFF` rules are audit only until the handoff kill tests pass
/// (handoff-tag addendum §4.5, goal H4).
#[test]
fn check_refuses_enforce_handoff() {
    let enforce = "mode = \"enforce\"";
    for tags in ["\"HANDOFF\"", "\"AGENT\", \"HANDOFF\""] {
        let src = format!("{CLASS_X}{}", rule("r", tags, "deny", enforce));
        let errs = check_errors(&src);
        assert_eq!(errs, vec![CheckError::HandoffEnforce { rule: "r".into() }]);
        let msg = errs[0].to_string();
        assert!(msg.contains("HANDOFF") && msg.contains("audit"), "{msg}");
    }
    // Audit is accepted, and so is enforce on a rule that does not name it.
    for (tags, mode) in [("\"HANDOFF\"", "mode = \"audit\""), ("\"AGENT\"", enforce)] {
        let src = format!("{CLASS_X}{}", rule("r", tags, "deny", mode));
        assert_eq!(check(&parse_ok(&src)), Ok(vec![]), "{tags} {mode}");
    }
}

#[test]
fn shipped_policy_names_no_pkg_manager_tag() {
    let p = parse_ok(SHIPPED);
    assert!(
        p.rule.iter().all(|r| !r.tags.contains(&Tag::PkgManager)),
        "a package manager updating /etc/pam.d must stay untouched"
    );
}

#[test]
fn shipped_launch_guard_is_audit_with_no_parents() {
    let p = parse_ok(SHIPPED);
    let g = p.launch_guard.as_ref().expect("[launch_guard]");
    assert_eq!(g.mode, Mode::Audit);
    assert!(g.parent_allow.is_empty());
}

#[test]
fn shipped_cred_classes_guard_rename_and_link() {
    let p = parse_ok(SHIPPED);
    for c in p.object_class.iter().filter(|c| c.id.starts_with("cred.")) {
        let hooks = c.hook_set();
        for h in [Hook::FileOpen, Hook::InodeRename, Hook::InodeLink] {
            assert!(hooks.contains(&h), "{} lacks {h:?}", c.id);
        }
    }
    // persist.logs records unlink, rename and truncation, not appends.
    assert!(
        p.object_class.iter().any(|c| c.id == "persist.logs"),
        "persist.logs not found"
    );
    for c in p
        .object_class
        .iter()
        .filter(|c| c.id.starts_with("persist."))
    {
        let want: &[&str] = if c.id == "persist.logs" {
            &["namespace", "inode_setattr"]
        } else if !c.names.is_empty() {
            &["file_write", "inode_link", "inode_rename", "inode_symlink"]
        } else {
            &["write", "namespace"]
        };
        assert_eq!(c.hooks, want, "{}", c.id);
    }
}

/// What the kernel's `class_at` finds for `path`: its inode, its name in
/// the directory, then up to four directories above, nearest first.
fn class_at(c: &CompiledPolicy, path: &Path) -> Option<u32> {
    // The kernel walks up from where the file is, not from the link to it.
    let path = &std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
    if let Ok(key) = fsid::inode_key_for(path)
        && let Some(id) = obj_class_of(c, key)
    {
        return Some(id);
    }
    let dir = fsid::inode_key_for(path.parent()?).ok()?;
    let name = name_bytes(path.file_name()?.to_str()?);
    if let Some((_, id)) = c.named.iter().find(|(k, _)| k.dir == dir && k.name == name) {
        return Some(*id);
    }
    path.ancestors()
        .skip(1)
        .take(4)
        .zip(1u32..)
        .find_map(|(d, up)| {
            let key = fsid::inode_key_for(d).ok()?;
            let (_, dc) = c.dir_class.iter().find(|(k, _)| *k == key)?;
            (dc.depth >= up).then_some(dc.class_id)
        })
}

/// Gap AI-4: every agent's token and config files are in the class whose
/// rules are for installs and the reserved HANDOFF only, so an agent that
/// reads and rewrites its own is not recorded, started from a terminal or
/// left behind by its parent.
/// Two homes, `/root` standing beside a user's: `~/` covers both.
#[test]
fn shipped_cred_agent_tokens_cover_each_agent_and_spare_the_agent() {
    let homes = [fixture_home(), fixture_home()];
    let p = parse_ok(SHIPPED);
    let r = FsResolver::new(homes.iter().map(|h| h.path().into()).collect()).unwrap();
    let c = compile(&p, &r).unwrap();
    let cls = class_for(&c, "cred.agent-tokens");
    for home in &homes {
        for rel in [
            ".codex/auth.json",
            ".codex/config.toml",
            ".claude/.credentials.json",
            ".claude/plugins/installed_plugins.json",
            ".claude/skills/a/SKILL.md",
            ".claude.json",
            ".gemini/oauth_creds.json",
            ".gemini/.env",
            ".gemini/settings.json",
            ".gemini/config/hooks.json",
            ".gemini/antigravity-cli/settings.json",
            ".qwen/settings.json",
            ".qwen/.env",
            ".copilot/config.json",
            ".copilot/mcp-config.json",
            ".copilot/mcp-secrets/x.json",
            ".config/anthropic/credentials/default.json",
            ".config/goose/secrets.yaml",
            ".config/opencode/opencode.json",
            ".local/share/opencode/auth.json",
            ".hermes/.env",
            ".kiro/secrets.json",
            ".kiro/settings/mcp.json",
            ".openclaw/openclaw.json",
            ".openclaw/state/openclaw.sqlite",
            ".openclaw/credentials/whatsapp/a/creds.json",
            ".openclaw/agents/main/agent/openclaw-agent.sqlite",
            ".openclaw/agents/main/agent/codex-home/auth.json",
            ".openclaw/openclaw-id/gateway-v2.key",
            ".openclaw/node-openclaw-id/x.key",
            ".cursor/credentials.json",
            ".openai/auth.json",
            ".anthropic/auth.json",
        ] {
            assert_eq!(class_at(&c, &home.path().join(rel)), Some(cls), "~/{rel}");
        }
        for rel in [
            // Transcripts and caches: large, and not a token store.
            ".claude/projects/p/x.jsonl",
            ".claude/plugins/cache/m/p/index.js",
            ".codex/sessions/x.jsonl",
            ".copilot/session-state/x",
            ".openclaw/agents/main/sessions/x.jsonl",
            ".config/other/auth.json",
            ".claude-notes",
        ] {
            let p = home.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "x\n").unwrap();
            assert_ne!(class_at(&c, &p), Some(cls), "~/{rel}");
        }
    }
    let opener = ik(99);
    for own in [tags::AGENT, tags::AGENT | tags::ORPHAN_OF] {
        assert_eq!(evaluate(&c, cls, own, opener), Decision::NoMatch);
    }
    for install in [
        tags::PKG_INSTALL,
        tags::PKG_INSTALL | tags::ORPHAN_OF,
        tags::AGENT | tags::PKG_INSTALL,
    ] {
        assert_eq!(
            evaluate(&c, cls, install, opener),
            Decision::Deny {
                rule: rule_for(&c, "cred.agent-tokens.install"),
                mode: Mode::Audit,
            }
        );
    }
}

/// A token kept elsewhere in the home and linked into the agent's directory
/// (dotfile managers do this) is guarded by its target. An agent directory
/// linked out of the home is not guarded, and the apply says so.
#[test]
fn shipped_cred_agent_tokens_follow_a_linked_token() {
    use std::os::unix::fs::symlink;
    for (dir, name) in [
        (".codex", "auth.json"),
        (".claude", ".credentials.json"),
        (".gemini", "oauth_creds.json"),
    ] {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        std::fs::create_dir(h.join(dir)).unwrap();
        std::fs::create_dir(h.join("dotfiles")).unwrap();
        std::fs::write(h.join("dotfiles/token"), "x\n").unwrap();
        symlink("../dotfiles/token", h.join(dir).join(name)).unwrap();
        let r = FsResolver::new(vec![h.into()]).unwrap();
        let c = compile(&parse_ok(SHIPPED), &r).unwrap();
        let cls = class_for(&c, "cred.agent-tokens");
        assert_eq!(class_at(&c, &h.join(dir).join(name)), Some(cls), "{dir}");

        let away = tempfile::tempdir().unwrap();
        std::fs::write(away.path().join(name), "x\n").unwrap();
        std::fs::remove_dir_all(h.join(dir)).unwrap();
        symlink(away.path(), h.join(dir)).unwrap();
        let r = FsResolver::new(vec![h.into()]).unwrap();
        let c = compile(&parse_ok(SHIPPED), &r).unwrap();
        assert!(
            c.warnings.iter().any(|w| matches!(
                w,
                Warning::SymlinkEscapesHome { class, .. } if class == "cred.agent-tokens"
            )),
            "{dir}: {:?}",
            c.warnings
        );
    }
}

/// Gap AI-4: what a later session runs or obeys, changed by a deliberate
/// act and not by an agent's own housekeeping, has the agent rule too.
#[test]
fn shipped_persist_agent_config_guards_hooks_commands_and_agents() {
    let home = fixture_home();
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "persist.agent-config");
    std::fs::create_dir(home.path().join(".claude/hooks/lib")).unwrap();
    for rel in [
        ".claude/settings.json",
        ".claude/hooks/x.sh",
        ".claude/hooks/lib/y.sh",
        ".claude/commands/x.md",
        ".claude/agents/x.md",
    ] {
        assert_eq!(class_at(&c, &home.path().join(rel)), Some(cls), "~/{rel}");
    }
    for rel in [".claude/history.jsonl", ".claude/todos/x.json"] {
        let p = home.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "x\n").unwrap();
        assert_ne!(class_at(&c, &p), Some(cls), "~/{rel}");
    }
}

/// No agent directory of the class may cost a `NAMED` row or an absent name
/// (`MAX_NAMED_CHILDREN`): a home where every agent has run once and stored
/// nothing yet still compiles.
#[test]
fn shipped_policy_compiles_with_empty_agent_directories() {
    let home = fixture_home();
    for rel in HOME_FIXTURE {
        let p = home.path().join(rel);
        if p.is_file() {
            std::fs::remove_file(&p).unwrap();
        }
    }
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let c = compile(&parse_ok(SHIPPED), &r).expect("compiles with empty agent directories");
    let cls = class_for(&c, "cred.agent-tokens");
    let named = c.named.iter().filter(|(_, id)| *id == cls).count();
    assert_eq!(named, 1, "only ~/.cursor/credentials.json is named");
}

/// `~/.aws/credentials` is guarded like the AWS SSO config and cache
/// (spec §2 G3): an `AGENT` lineage may read it, so `tofu`, boto3 and the
/// aws CLI keep working under an agent; an install or an orphan may not.
/// Present, it is an inode of `cred.aws-sso`; absent from an existing
/// `~/.aws`, it is guarded by name in that class.
#[test]
fn shipped_policy_guards_aws_credentials_like_aws_sso() {
    let p = parse_ok(SHIPPED);
    let with = tempfile::tempdir().unwrap();
    std::fs::create_dir(with.path().join(".aws")).unwrap();
    let creds = with.path().join(".aws/credentials");
    std::fs::write(&creds, "[default]\n").unwrap();
    let without = tempfile::tempdir().unwrap();
    std::fs::create_dir(without.path().join(".aws")).unwrap();
    let r = FsResolver::new(vec![with.path().into(), without.path().into()]).unwrap();
    let c = compile(&p, &r).unwrap();
    let cid = class_for(&c, "cred.aws-sso");

    let key = fsid::inode_key_for(&creds).unwrap();
    assert_eq!(
        c.obj_class
            .iter()
            .find(|(k, _)| *k == key)
            .map(|&(_, id)| id),
        Some(cid),
        "~/.aws/credentials is not in cred.aws-sso"
    );
    let aws_dir = fsid::inode_key_for(&without.path().join(".aws")).unwrap();
    let mut name = [0u8; 32];
    name[..11].copy_from_slice(b"credentials");
    assert!(
        c.named
            .iter()
            .any(|(k, id)| k.dir == aws_dir && k.name == name && *id == cid),
        "an absent ~/.aws/credentials is not guarded by name: {:?}",
        c.named
    );

    let opener = ik(99);
    assert_eq!(evaluate(&c, cid, tags::AGENT, opener), Decision::NoMatch);
    for tag in [tags::PKG_INSTALL, tags::ORPHAN_OF] {
        assert_eq!(
            evaluate(&c, cid, tag, opener),
            Decision::Deny {
                rule: rule_for(&c, "cred.aws-sso.install"),
                mode: Mode::Audit,
            }
        );
    }
    // An agent that is also an install is still refused.
    assert!(matches!(
        evaluate(&c, cid, tags::AGENT | tags::PKG_INSTALL, opener),
        Decision::Deny { .. }
    ));
}

/// G-26: `NAMED` holds `NAMED_MAX` (512 since web-runtime slice 5, owner
/// ruling 2026-12-09; 256 before) entries and a named entry is written per absent
/// file per home whose parent directory exists. A home with an empty
/// `~/.aws` is the worst case (its three `~/.aws` files are named too); a
/// home without `~/.aws` is measured as well. Capacities are those of
/// `crates/trueroot-ebpf/src/maps.rs`. Homes past the limit do not refuse
/// the policy; what does not fit is a `Warning::LeftOut`.
///
/// Web-runtime slice 2: the `web` rows add a web server account's home
/// (`www`, as `/var/www`) holding the one `[web] roots` entry (`www/html`)
/// with every app layout's directory and no config file: the most `NAMED`
/// entries `web.appcfg` takes for one root. With it, one home fewer fits.
///
/// Web-runtime slice 5: `web.docroot` and `web.uploads` share one suffix
/// set, 15 `NAMED` rows whatever the host. Largest N that fits, before
/// them and after (no web / empty ~/.aws / web / both): 23, 20, 22, 19 and
/// 23, 20, 21, 19.
#[test]
fn shipped_policy_fits_the_maps_with_many_homes() {
    const OBJ_CLASS: usize = 4096;
    const DIR_CLASS: usize = 1024;
    const NAMED: usize = trueroot_common::NAMED_MAX;
    for web in [false, true] {
        for empty_aws in [false, true] {
            let mut fits = 0;
            for n in [1usize, 8, 9, 10, 11, 19, 20, 21, 22, 23, 24, 25, 50, 200] {
                let root = tempfile::tempdir().unwrap();
                let mut homes: Vec<PathBuf> = (0..n)
                    .map(|i| {
                        let h = root.path().join(format!("u{i}"));
                        std::fs::create_dir(&h).unwrap();
                        if empty_aws {
                            std::fs::create_dir(h.join(".aws")).unwrap();
                        }
                        h
                    })
                    .collect();
                let p = if web {
                    let www = root.path().join("www");
                    for d in ["html/config", "html/app/etc", "html/sites/default"] {
                        std::fs::create_dir_all(www.join(d)).unwrap();
                    }
                    homes.push(www.clone());
                    let html = www.join("html").display().to_string();
                    parse_ok(&shipped_with_roots(&format!("{html:?}")))
                } else {
                    parse_ok(SHIPPED)
                };
                let r = FsResolver::new(homes).unwrap();
                let c = compile(&p, &r).unwrap();
                let (o, d, m) = (c.obj_class.len(), c.dir_class.len(), c.named.len());
                assert!(o <= OBJ_CLASS && d <= DIR_CLASS && m <= NAMED);
                let ok = !left_out(&c);
                println!(
                    "homes {n} (web home and root: {web}, empty ~/.aws: {empty_aws}): \
                     obj_class {o}/{OBJ_CLASS} dir_class {d}/{DIR_CLASS} named {m}/{NAMED} {}",
                    if ok { "fits" } else { "left out" }
                );
                if ok {
                    fits = n;
                }
                if n <= if web { 19 } else { 20 } {
                    assert!(ok, "{n} empty homes must fit (web: {web})");
                }
            }
            println!("largest N that fits (web: {web}, empty ~/.aws: {empty_aws}): {fits}");
        }
    }
}

/// The same with every agent of `cred.agent-tokens` in every home, which
/// costs `DIR_CLASS` rows: once with its directories empty (the most `NAMED`
/// rows) and once with its files stored.
#[test]
fn shipped_policy_fits_the_maps_with_many_agent_homes() {
    const AGENTS: &[&str] = &[
        ".claude",
        ".codex/",
        ".gemini/",
        ".qwen/",
        ".copilot/",
        ".config/anthropic/",
        ".config/goose/",
        ".config/opencode/",
        ".local/share/opencode/",
        ".hermes/",
        ".kiro/",
        ".openclaw/",
        ".cursor/",
        ".openai/",
        ".anthropic/",
    ];
    let p = parse_ok(SHIPPED);
    for stored in [false, true] {
        for n in [1usize, 10, 19, 20, 21] {
            let root = tempfile::tempdir().unwrap();
            let homes: Vec<PathBuf> = (0..n).map(|i| root.path().join(format!("u{i}"))).collect();
            for home in &homes {
                std::fs::create_dir(home).unwrap();
                for rel in HOME_FIXTURE {
                    if AGENTS.iter().any(|a| rel.starts_with(a)) {
                        let f = home.join(rel);
                        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
                        if stored {
                            std::fs::write(f, "x\n").unwrap();
                        }
                    }
                }
            }
            let c = compile(&p, &FsResolver::new(homes).unwrap()).unwrap();
            let (o, d, m) = (c.obj_class.len(), c.dir_class.len(), c.named.len());
            println!(
                "agent homes {n} (files stored: {stored}): obj_class {o} dir_class {d} named {m}"
            );
            if n <= 20 {
                assert!(
                    !left_out(&c),
                    "{n} homes with every agent must fit (stored: {stored})"
                );
            }
        }
    }
}

#[test]
fn rejects_unknown_field_with_line() {
    // Unknown keys are rejected at every level of the policy file.
    let cases = [
        ("version = 1\nverison = 2\n", 2),
        (
            "version = 1\n[[object_class]]\nid = \"x\"\nhook = \"file_open\"\npaths = [\"/x\"]\nexclud = [\"*.pub\"]\n",
            6,
        ),
        (
            "version = 1\n[[rule]]\nid = \"r\"\nobject_class = \"x\"\ntags = [\"AGENT\"]\naction = \"deny\"\nmdoe = \"enforce\"\n",
            7,
        ),
    ];
    for (src, want_line) in cases {
        match parse(src) {
            Err(PolicyError::Parse { line, col, message }) => {
                assert_eq!(line, want_line, "{message}\n{src}");
                assert_eq!(col, 1, "{message}\n{src}");
                assert!(message.contains("unknown field"), "{message}");
            }
            other => panic!("expected a parse error for\n{src}\ngot {other:?}"),
        }
    }
}

#[test]
fn parse_error_on_corrupt_file_is_line_one() {
    // Task 13's `policy check` prints `<file>:<line>:<col>:` from this.
    match parse("[[rule]\nid=") {
        Err(PolicyError::Parse { line, .. }) => assert_eq!(line, 1),
        other => panic!("expected a parse error, got {other:?}"),
    }
}

#[test]
fn rejects_missing_version() {
    assert!(matches!(parse(""), Err(PolicyError::Parse { .. })));
}

#[test]
fn rejects_unknown_tag() {
    let src = format!("{CLASS_X}{}", rule("r", "\"AGENT\", \"ROOT\"", "deny", ""));
    match parse(&src) {
        Err(PolicyError::Parse { line, message, .. }) => {
            assert_eq!(line, 10, "{message}");
            assert!(message.contains("ROOT"), "{message}");
        }
        other => panic!("expected a parse error, got {other:?}"),
    }
}

#[test]
fn rejects_unknown_action_and_mode() {
    let bad_action = format!("{CLASS_X}{}", rule("r", "\"AGENT\"", "kill", ""));
    assert!(matches!(parse(&bad_action), Err(PolicyError::Parse { .. })));
    let bad_mode = format!(
        "{CLASS_X}{}",
        rule("r", "\"AGENT\"", "deny", "mode = \"block\"")
    );
    assert!(matches!(parse(&bad_mode), Err(PolicyError::Parse { .. })));
}

#[test]
fn mode_defaults_to_audit() {
    let p = parse_ok(&format!("{CLASS_X}{}", rule("r", "\"AGENT\"", "deny", "")));
    assert_eq!(p.rule[0].mode, Mode::Audit);
    assert!(p.rule[0].except_openers.is_empty());
    let p = parse_ok(&format!(
        "{CLASS_X}{}",
        rule("r", "\"AGENT\"", "deny", "mode = \"enforce\"")
    ));
    assert_eq!(p.rule[0].mode, Mode::Enforce);
}

#[test]
fn empty_policy_parses_checks_and_matches_nothing() {
    let p = parse_ok("version = 1\n");
    assert!(p.object_class.is_empty() && p.rule.is_empty());
    assert_eq!(check(&p), Ok(vec![]));
    let c = compile(&p, &FakeResolver::default()).unwrap();
    assert!(c.obj_class.is_empty() && c.rules.is_empty() && c.openers.is_empty());
    assert!(c.rule_ids.is_empty() && c.class_ids.is_empty() && c.warnings.is_empty());
    for class_id in [0, 1] {
        assert_eq!(evaluate(&c, class_id, tags::ALL, ik(1)), Decision::NoMatch);
    }
}

// ---------------------------------------------------------------- check

#[test]
fn rejects_unsupported_version() {
    for v in [0, 3] {
        let errs = check_errors(&format!("version = {v}\n"));
        assert_eq!(errs, vec![CheckError::UnsupportedVersion(v)]);
        assert_eq!(
            errs[0].to_string(),
            format!("unsupported policy version {v}; this build understands versions 1 and 2")
        );
    }
}

#[test]
fn rejects_dangling_object_class() {
    let src = format!(
        "{CLASS_X}[[rule]]\nid = \"r\"\nobject_class = \"nope\"\ntags = [\"AGENT\"]\naction = \"deny\"\n"
    );
    assert_eq!(
        check_errors(&src),
        vec![CheckError::DanglingObjectClass {
            rule: "r".into(),
            class: "nope".into()
        }]
    );
}

#[test]
fn rejects_duplicate_rule_id() {
    let src = format!(
        "{CLASS_X}{}{}",
        rule("r", "\"AGENT\"", "deny", ""),
        rule("r", "\"PKG_INSTALL\"", "deny", "")
    );
    assert_eq!(
        check_errors(&src),
        vec![CheckError::DuplicateRuleId("r".into())]
    );
}

#[test]
fn rejects_duplicate_class_id() {
    let src =
        format!("{CLASS_X}[[object_class]]\nid = \"x\"\nhook = \"file_open\"\npaths = [\"/y\"]\n");
    assert_eq!(
        check_errors(&src),
        vec![CheckError::DuplicateClassId("x".into())]
    );
}

#[test]
fn rejects_empty_tags() {
    let src = format!("{CLASS_X}{}", rule("r", "", "deny", ""));
    assert_eq!(
        check_errors(&src),
        vec![CheckError::EmptyTags { rule: "r".into() }]
    );
}

#[test]
fn rejects_too_many_rules_per_class() {
    let rules = |n: usize| -> String {
        (0..n)
            .map(|i| rule(&format!("r{i}"), "\"AGENT\"", "deny", ""))
            .collect()
    };
    // Exactly MAX_RULES_PER_CLASS is fine.
    let at_max = parse_ok(&format!("{CLASS_X}{}", rules(MAX_RULES_PER_CLASS)));
    assert_eq!(check(&at_max), Ok(vec![]));
    // One more is an error from check and from compile; never truncated.
    let over = parse_ok(&format!("{CLASS_X}{}", rules(MAX_RULES_PER_CLASS + 1)));
    let want = CheckError::TooManyRules {
        class: "x".into(),
        count: MAX_RULES_PER_CLASS + 1,
        max: MAX_RULES_PER_CLASS,
    };
    assert_eq!(check(&over), Err(vec![want.clone()]));
    let r = FakeResolver::default().path("/x", &[ik(1)]);
    assert_eq!(compile(&over, &r), Err(PolicyError::Check(vec![want])));
}

#[test]
fn rejects_unsupported_hook_names_w1() {
    let cases = [
        (
            "bprm_check",
            "hook bprm_check in class c: the launch guard is the [launch_guard] table, not an \
             object class",
        ),
        (
            "inode_create",
            "hook inode_create in class c needs policy version 2",
        ),
        (
            "path_unlink",
            "hook path_unlink is not available until the prevention module (W1)",
        ),
        (
            "file_write",
            "hook file_write in class c needs policy version 2",
        ),
    ];
    for (hook, want) in cases {
        let src = format!(
            "version = 1\n[[object_class]]\nid = \"c\"\nhook = \"{hook}\"\npaths = [\"/x\"]\n"
        );
        let errs = check_errors(&src);
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(errs[0].to_string(), want);
    }
}

#[test]
fn rejects_relative_paths_and_bad_globs() {
    let src = "version = 1\n[[object_class]]\nid = \"c\"\nhook = \"file_open\"\npaths = [\"etc/shadow\", \"/a/[\"]\nexclude = [\"[\"]\n";
    let errs = check_errors(src);
    assert_eq!(errs.len(), 3, "{errs:?}");
    assert!(
        matches!(&errs[0], CheckError::RelativePath { pattern, .. } if pattern == "etc/shadow")
    );
    assert!(matches!(&errs[1], CheckError::InvalidPattern { pattern, .. } if pattern == "/a/["));
    assert!(matches!(&errs[2], CheckError::InvalidPattern { pattern, .. } if pattern == "["));
}

/// Review M2: an `exclude` with a `/` is matched against the whole path, so
/// one that is neither absolute nor `~/` can never match and would silently
/// leave files in the class. A bare file-name glob stays valid.
#[test]
fn relative_exclude_with_slash_is_an_error() {
    let src = r#"
version = 1
[[object_class]]
id = "k"
hook = "file_open"
paths = ["~/.ssh/*"]
exclude = [".ssh/old", "*.pub", "~/.ssh/config", "/etc/x"]
"#;
    let errs = check_errors(src);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(
        matches!(&errs[0], CheckError::RelativePath { pattern, .. } if pattern == ".ssh/old"),
        "{errs:?}"
    );
}

#[test]
fn check_reports_every_error_not_just_the_first() {
    let src = "version = 3\n[[rule]]\nid = \"r\"\nobject_class = \"none\"\ntags = []\naction = \"allow\"\n";
    assert_eq!(check_errors(src).len(), 3);
}

// ---------------------------------------------------------------- version 2

fn class_c(version: u32, body: &str) -> String {
    format!("version = {version}\n[[object_class]]\nid = \"c\"\n{body}\npaths = [\"/x\"]\n")
}

#[test]
fn accepts_version_2_and_keeps_version_1() {
    assert_eq!(check(&parse_ok(CANARY_V1)), Ok(vec![]));
    assert_eq!(check(&parse_ok("version = 2\n")), Ok(vec![]));
    assert_eq!(
        check(&parse_ok(&class_c(2, "hook = \"file_open\""))),
        Ok(vec![])
    );
    let errs = check_errors("version = 3\n");
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(
        errs[0].to_string(),
        "unsupported policy version 3; this build understands versions 1 and 2"
    );
}

#[test]
fn each_new_hook_is_rejected_in_v1_and_accepted_in_v2() {
    assert_eq!(Hook::ALL.len(), 15);
    assert_eq!(Hook::ALL[0], Hook::FileOpen);
    assert_eq!(Hook::ALL[13], Hook::FileExec);
    assert_eq!(Hook::ALL[14], Hook::ExecTarget);
    for hook in &Hook::ALL[1..] {
        let name = hook.name();
        let body = format!("hook = \"{name}\"");
        let errs = check_errors(&class_c(1, &body));
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(
            errs[0].to_string(),
            format!("hook {name} in class c needs policy version 2")
        );
        let p = parse_ok(&class_c(2, &body));
        assert_eq!(check(&p), Ok(vec![]), "{name}");
        assert_eq!(p.object_class[0].hook.as_ref(), Some(hook));
        assert_eq!(p.object_class[0].hook_set(), vec![hook.clone()]);
    }
}

#[test]
fn hooks_key_needs_version_2() {
    let body = "hooks = [\"file_open\"]";
    let errs = check_errors(&class_c(1, body));
    assert_eq!(
        errs,
        vec![CheckError::NeedsVersion2 {
            class: "c".into(),
            what: "hooks".into()
        }]
    );
    assert_eq!(
        errs[0].to_string(),
        "hooks in class c needs policy version 2"
    );
    assert_eq!(check(&parse_ok(&class_c(2, body))), Ok(vec![]));
    // An unknown name in the list is still named.
    let errs = check_errors(&class_c(2, "hooks = [\"file_open\", \"path_unlink\"]"));
    assert_eq!(
        errs,
        vec![CheckError::HookUnavailable {
            class: "c".into(),
            hook: "path_unlink".into()
        }]
    );
}

#[test]
fn hook_and_hooks_together_rejected() {
    let errs = check_errors(&class_c(2, "hook = \"file_open\"\nhooks = [\"write\"]"));
    assert_eq!(errs, vec![CheckError::HookAndHooks { class: "c".into() }]);
    assert_eq!(
        errs[0].to_string(),
        "class c sets both hook and hooks; use one"
    );
}

#[test]
fn class_with_no_hook_rejected() {
    for (version, body) in [(1, ""), (2, ""), (2, "hooks = []")] {
        let errs = check_errors(&class_c(version, body));
        assert_eq!(
            errs,
            vec![CheckError::NoHook { class: "c".into() }],
            "{body}"
        );
    }
}

#[test]
fn aliases_expand() {
    let p = parse_ok(&class_c(2, "hooks = [\"write\", \"namespace\"]"));
    assert_eq!(check(&p), Ok(vec![]));
    assert_eq!(p.object_class[0].hooks, vec!["write", "namespace"]);
    // Everything but `file_open` and `file_exec`, in `Hook::ALL` order.
    assert_eq!(p.object_class[0].hook_set(), Hook::ALL[1..13].to_vec());
    assert_eq!(p.object_class[0].hook_set().len(), 12);

    let p = parse_ok(&class_c(2, "hooks = [\"inode_setattr\", \"write\"]"));
    assert_eq!(
        p.object_class[0].hook_set(),
        vec![
            Hook::FileWrite,
            Hook::InodeSetattr,
            Hook::InodeSetxattr,
            Hook::InodeRemovexattr
        ]
    );

    let p = parse_ok(&class_c(2, "hooks = [\"namespace\"]"));
    assert_eq!(p.object_class[0].hook_set(), Hook::ALL[5..13].to_vec());
    // An alias is a `hooks` word, not a hook name.
    let errs = check_errors(&class_c(2, "hook = \"write\""));
    assert_eq!(
        errs,
        vec![CheckError::HookUnavailable {
            class: "c".into(),
            hook: "write".into()
        }]
    );
}

/// Review focus 1: a version 1 path that ends in `/` keeps matching no
/// regular file; it must not silently become a directory class.
#[test]
fn v1_directory_looking_path_keeps_phase1_meaning() {
    for path in ["/etc/pam.d/", "/a/**", "/a/b"] {
        assert_eq!(path_kind(1, path), PathKind::File, "{path}");
    }
    assert_eq!(path_kind(2, "/etc/pam.d/"), PathKind::Dir);
    assert_eq!(path_kind(2, "~/"), PathKind::Dir);
    assert_eq!(path_kind(2, "/a/**"), PathKind::Tree);
    assert_eq!(path_kind(2, "/a/b"), PathKind::File);
    assert_eq!(path_kind(2, "/a/**/b"), PathKind::File);
    assert_eq!(TREE_DEPTH, 4);
    assert_eq!(MAX_NAMED_CHILDREN, 8);

    // The resolver has the directory, so only the version keeps it out.
    let r = FakeResolver::default().dir("/etc/pam.d/", &[ik(40)]);
    let src = "version = 1\n[[object_class]]\nid = \"pam\"\nhook = \"file_open\"\npaths = [\"/etc/pam.d/\"]\n";
    let c = compile(&parse_ok(src), &r).unwrap();
    assert!(c.obj_class.is_empty());
    assert!(c.dir_class.is_empty(), "{:?}", c.dir_class);
    assert_eq!(
        c.warnings,
        vec![Warning::EmptyClass {
            class: "pam".into()
        }]
    );
    let v2 = compile(&parse_ok(&src.replace("version = 1", "version = 2")), &r).unwrap();
    assert_eq!(v2.dir_class, vec![(ik(40), dc(1, 1))]);
}

#[test]
fn launch_guard_parses_and_rejects_unknown_keys() {
    let p = parse_ok("version = 2\n[launch_guard]\n");
    let g = p.launch_guard.as_ref().expect("a launch guard");
    assert_eq!(g.mode, Mode::Audit);
    assert!(g.parent_allow.is_empty());
    assert_eq!(check(&p), Ok(vec![]));

    let p = parse_ok(
        "version = 2\n[launch_guard]\nmode = \"enforce\"\nparent_allow = [{ exe = \"/usr/bin/cron\" }]\n",
    );
    assert_eq!(
        p.launch_guard,
        Some(LaunchGuard {
            mode: Mode::Enforce,
            parent_allow: vec![ParentAllow {
                exe: Some("/usr/bin/cron".into()),
                unit: None
            }],
        })
    );
    assert_eq!(check(&p), Ok(vec![]));
    assert_eq!(parse_ok("version = 2\n").launch_guard, None);

    for src in [
        "version = 2\n[launch_guard]\nmdoe = \"audit\"\n",
        "version = 2\n[launch_guard]\nparent_allow = [{ exe = \"/x\", cgroup = \"y\" }]\n",
    ] {
        match parse(src) {
            Err(PolicyError::Parse { line, message, .. }) => {
                assert_eq!(line, 3, "{message}");
                assert!(message.contains("unknown field"), "{message}");
            }
            other => panic!("expected a parse error for\n{src}\ngot {other:?}"),
        }
    }
}

#[test]
fn launch_guard_in_v1_rejected() {
    let errs = check_errors("version = 1\n[launch_guard]\n");
    assert_eq!(errs, vec![CheckError::LaunchGuardNeedsVersion2]);
    assert_eq!(errs[0].to_string(), "[launch_guard] needs policy version 2");
}

#[test]
fn bprm_check_hook_points_at_the_table() {
    for src in [
        class_c(2, "hook = \"bprm_check\""),
        class_c(2, "hooks = [\"file_open\", \"bprm_check\"]"),
    ] {
        let errs = check_errors(&src);
        assert_eq!(
            errs,
            vec![CheckError::BprmCheckIsATable { class: "c".into() }]
        );
        assert_eq!(
            errs[0].to_string(),
            "hook bprm_check in class c: the launch guard is the [launch_guard] table, not an \
             object class"
        );
    }
}

#[test]
fn parent_allow_unit_checked() {
    // K2 open item 6(b), owner ruling 2026-12-02: a systemd unit name.
    let p = parse_ok(
        "version = 2\n[launch_guard]\nparent_allow = [{ unit = \"ci-runner.service\" }]\n",
    );
    assert_eq!(check(&p), Ok(vec![]));
    // One entry names one thing: an exe or a unit.
    let errs = check_errors(
        "version = 2\n[launch_guard]\nparent_allow = [{ exe = \"/x\", unit = \"y.service\" }]\n",
    );
    assert_eq!(errs, vec![CheckError::ParentAllowBoth]);
    assert_eq!(
        errs[0].to_string(),
        "a parent_allow entry names both exe and unit; use one entry for each"
    );
    // A unit name is a cgroup leaf name: not empty, no `/`, at most
    // UNIT_MAX bytes.
    let long = "u".repeat(trueroot_common::UNIT_MAX) + ".service";
    for (unit, why) in [
        ("", "is empty"),
        ("system.slice/ci.service", "contains /"),
        (long.as_str(), "is over 126 bytes"),
    ] {
        let errs = check_errors(&format!(
            "version = 2\n[launch_guard]\nparent_allow = [{{ unit = \"{unit}\" }}]\n"
        ));
        assert_eq!(
            errs,
            vec![CheckError::UnitInvalid {
                unit: unit.into(),
                why
            }],
            "{unit:?}"
        );
    }
    let ok = "u".repeat(trueroot_common::UNIT_MAX);
    let p = parse_ok(&format!(
        "version = 2\n[launch_guard]\nparent_allow = [{{ unit = \"{ok}\" }}]\n"
    ));
    assert_eq!(check(&p), Ok(vec![]));
    // An entry that names nothing would allow nothing; say so.
    let errs = check_errors("version = 2\n[launch_guard]\nparent_allow = [{}]\n");
    assert_eq!(errs, vec![CheckError::ParentAllowEmpty]);
    assert_eq!(
        errs[0].to_string(),
        "a parent_allow entry names neither exe nor unit"
    );
}

/// `parent_allow` with `n` unit entries `u0.service`, `u1.service`, ...
fn units_policy(n: usize, extra: &str) -> String {
    let entries: Vec<String> = (0..n)
        .map(|i| format!("{{ unit = \"u{i}.service\" }}"))
        .chain((!extra.is_empty()).then(|| extra.to_string()))
        .collect();
    format!(
        "version = 2\n[launch_guard]\nparent_allow = [{}]\n",
        entries.join(", ")
    )
}

/// `LAUNCH_UNITS_*` holds 1024 units per policy set. More is an error at
/// check, never an apply that fails on a full map or drops units. A unit
/// named twice takes one entry.
#[test]
fn parent_allow_units_over_the_kernel_bound_are_rejected() {
    let p = parse_ok(&units_policy(1024, ""));
    assert_eq!(check(&p), Ok(vec![]));
    let p = parse_ok(&units_policy(1024, "{ unit = \"u7.service\" }"));
    assert_eq!(check(&p), Ok(vec![]));

    let errs = check_errors(&units_policy(1025, ""));
    assert_eq!(
        errs,
        vec![CheckError::TooManyParentUnits {
            count: 1025,
            max: trueroot_common::LAUNCH_UNITS_MAX
        }]
    );
    assert_eq!(
        errs[0].to_string(),
        "launch_guard parent_allow names 1025 units; the kernel holds at most 1024"
    );
}

/// `LAUNCH_PARENTS_*` holds 1024 executables per policy set. The count is
/// of resolved executables, so it is a compile error: two entries that
/// resolve to the same file take one slot.
#[test]
fn parent_allow_exes_over_the_kernel_bound_are_rejected() {
    let policy = |n: usize| {
        let entries: Vec<String> = (0..n)
            .map(|i| format!("{{ exe = \"/opt/ci/r{i}\" }}"))
            .collect();
        format!(
            "version = 2\n[launch_guard]\nparent_allow = [{}]\n",
            entries.join(", ")
        )
    };
    let mut r = FakeResolver::default();
    for i in 0..1025u64 {
        r = r.exe(&format!("/opt/ci/r{i}"), &[ik(10_000 + i)]);
    }
    let c = compile(&parse_ok(&policy(1024)), &r).unwrap();
    assert_eq!(c.launch.unwrap().parents.len(), 1024);

    // 1025 entries, two of them the same file.
    let r_dup = r.exe("/opt/ci/r1024", &[ik(10_000)]);
    let c = compile(&parse_ok(&policy(1025)), &r_dup).unwrap();
    assert_eq!(c.launch.unwrap().parents.len(), 1024);

    let mut r = FakeResolver::default();
    for i in 0..1025u64 {
        r = r.exe(&format!("/opt/ci/r{i}"), &[ik(10_000 + i)]);
    }
    match compile(&parse_ok(&policy(1025)), &r) {
        Err(PolicyError::Check(errs)) => {
            assert_eq!(errs.len(), 1, "{errs:?}");
            assert_eq!(
                errs[0].to_string(),
                "launch_guard parent_allow exes resolve to 1025 executables; the kernel holds \
                 at most 1024"
            );
        }
        Err(e) => panic!("expected a check error, got {e:?}"),
        Ok(c) => panic!(
            "expected a check error, compiled {} parents",
            c.launch.map_or(0, |l| l.parents.len())
        ),
    }
}

// ---------------------------------------------------------------- compile

#[test]
fn ssh_class_excludes_pub_known_hosts_config_authorized_keys() {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    std::fs::create_dir(&ssh).unwrap();
    for f in [
        "id_ed25519",
        "id_ed25519.pub",
        "known_hosts",
        "config",
        "authorized_keys",
        "work_key",
    ] {
        std::fs::write(ssh.join(f), f).unwrap();
    }
    let src = r#"
version = 1
[[object_class]]
id = "ssh-private-keys"
hook = "file_open"
paths = ["~/.ssh/*"]
exclude = ["*.pub", "known_hosts*", "config*", "authorized_keys"]
"#;
    let r = FsResolver::new(vec![home.path().to_path_buf()]).unwrap();
    let c = compile(&parse_ok(src), &r).unwrap();
    let key = |f: &str| fsid::inode_key_for(&ssh.join(f)).unwrap();
    let mut want = vec![(key("id_ed25519"), 1), (key("work_key"), 1)];
    want.sort_by_key(|(k, _)| (k.dev, k.ino));
    assert_eq!(c.obj_class, want);
    assert_eq!(c.class_ids, vec!["ssh-private-keys".to_string()]);
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
}

#[test]
fn fs_resolver_skips_directories_and_follows_symlinks() {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    std::fs::create_dir_all(ssh.join("sockets")).unwrap();
    let target = home.path().join("real_key");
    std::fs::write(&target, "k").unwrap();
    std::os::unix::fs::symlink(&target, ssh.join("linked_key")).unwrap();
    let r = FsResolver::new(vec![home.path().to_path_buf()]).unwrap();
    let got = r.paths(&["~/.ssh/*".into()], &[], &Hold::first(OBJ_CLASS_ROWS));
    let keys: Vec<_> = got.objects.iter().map(|f| f.key).collect();
    assert_eq!(keys, vec![fsid::inode_key_for(&target).unwrap()]);
}

/// Review C1: every key's device is the kernel's `s_dev`, taken from the
/// mount table (statx mount id + mountinfo), never from stat's `st_dev`
/// (which btrfs and overlayfs replace). A table that maps the file's mount
/// to a made-up 7:999 must show up in both object and opener keys.
#[test]
fn fs_resolver_keys_by_the_mount_table_not_st_dev() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join(".ssh")).unwrap();
    let key = home.path().join(".ssh/id_ed25519");
    std::fs::write(&key, "k").unwrap();
    let tool = home.path().join("tool");
    std::fs::write(&tool, "").unwrap();
    let mnt = fsid::statx(&key, 0).unwrap().stx_mnt_id;
    let fake = Mounts::parse(&format!("{mnt} 1 7:999 / / rw - fake fake rw\n"));
    let r = FsResolver::with_mounts(vec![home.path().to_path_buf()], fake);
    let dev = encode_kernel_dev(7, 999);
    let ino = |p: &Path| std::fs::metadata(p).unwrap().ino();
    let got: Vec<_> = r
        .paths(&["~/.ssh/*".into()], &[], &Hold::first(OBJ_CLASS_ROWS))
        .objects
        .into_iter()
        .map(|f| f.key)
        .collect();
    assert_eq!(
        got,
        vec![InodeKey {
            dev,
            ino: ino(&key)
        }]
    );
    assert_eq!(
        r.exe(tool.to_str().unwrap()),
        vec![InodeKey {
            dev,
            ino: ino(&tool)
        }]
    );
}

/// The policy compiler and the catalogue key one file the same way: both go
/// through `trueroot_common::fsid` (the catalogue via `Mounts::key`).
#[test]
fn fs_resolver_key_equals_fsid_key() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join(".ssh")).unwrap();
    let key = home.path().join(".ssh/id_ed25519");
    std::fs::write(&key, "k").unwrap();
    let r = FsResolver::new(vec![home.path().to_path_buf()]).unwrap();
    let got: Vec<_> = r
        .paths(&["~/.ssh/*".into()], &[], &Hold::first(OBJ_CLASS_ROWS))
        .objects
        .into_iter()
        .map(|f| f.key)
        .collect();
    let want = fsid::inode_key_for(&key).unwrap();
    assert_eq!(got, vec![want]);
    assert_eq!(r.exe(key.to_str().unwrap()), vec![want]);
}

/// Review I1: `rm -r ~/.ssh && ln -s /usr/lib64 ~/.ssh`, by the user or an
/// agent running as them, must not pull system files into a protected
/// class. The match is dropped and `compile` warns.
#[test]
fn symlinked_home_dir_pointing_outside_contributes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("libc.so.6"), "x").unwrap();
    std::os::unix::fs::symlink(outside.path(), home.path().join(".ssh")).unwrap();
    let src = r#"
version = 1
[[object_class]]
id = "ssh-private-keys"
hook = "file_open"
paths = ["~/.ssh/*"]
"#;
    let r = FsResolver::new(vec![home.path().to_path_buf()]).unwrap();
    let c = compile(&parse_ok(src), &r).unwrap();
    assert!(c.obj_class.is_empty(), "{:?}", c.obj_class);
    assert!(
        c.warnings.contains(&Warning::SymlinkEscapesHome {
            class: "ssh-private-keys".into(),
            path: home.path().join(".ssh/libc.so.6"),
            count: 1,
        }),
        "{:?}",
        c.warnings
    );
}

/// Review I1: `ln -s /usr/lib64/libc.so.6 ~/.ssh/x` is dropped the same
/// way, while a key linked from elsewhere inside the home is kept.
#[test]
fn symlinked_home_file_pointing_outside_is_dropped() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    std::fs::create_dir(&ssh).unwrap();
    std::fs::write(ssh.join("id_ed25519"), "k").unwrap();
    let lib = outside.path().join("libc.so.6");
    std::fs::write(&lib, "x").unwrap();
    std::os::unix::fs::symlink(&lib, ssh.join("x")).unwrap();
    let inside = home.path().join("keys/work");
    std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
    std::fs::write(&inside, "w").unwrap();
    std::os::unix::fs::symlink(&inside, ssh.join("work")).unwrap();

    let r = FsResolver::new(vec![home.path().to_path_buf()]).unwrap();
    let m = r.paths(&["~/.ssh/*".into()], &[], &Hold::first(OBJ_CLASS_ROWS));
    let mut got: Vec<_> = m.objects.iter().map(|f| f.key).collect();
    got.sort_by_key(|k| (k.dev, k.ino));
    let mut want = vec![
        fsid::inode_key_for(&ssh.join("id_ed25519")).unwrap(),
        fsid::inode_key_for(&inside).unwrap(),
    ];
    want.sort_by_key(|k| (k.dev, k.ino));
    assert_eq!(got, want);
    assert_eq!(m.escaped, vec![(ssh.join("x"), 1)]);
}

#[test]
fn fs_resolver_exe_resolves_absolute_paths() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("tool");
    std::fs::write(&exe, "").unwrap();
    let r = FsResolver::new(vec![]).unwrap();
    let want = fsid::inode_key_for(&exe).unwrap();
    assert_eq!(r.exe(exe.to_str().unwrap()), vec![want]);
    assert_eq!(r.exe(dir.path().join("missing").to_str().unwrap()), vec![]);
}

#[test]
fn fs_resolver_homes_from_passwd() {
    let passwd = "root:x:0:0::/root:/bin/sh\n\
                  daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                  user:x:1000:100::/home/user:/bin/zsh\n\
                  alice:x:1001:100::/home/alice:/bin/bash\n\
                  nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n\
                  garbage line\n\
                  rel:x:1002:100::relative:/bin/sh\n";
    let r = FsResolver::from_passwd(passwd).unwrap();
    let want: Vec<PathBuf> = ["/root", "/home/user", "/home/alice"]
        .iter()
        .map(PathBuf::from)
        .collect();
    assert_eq!(r.homes, want);
}

/// Web-runtime slice 2 (design §5.7): the accounts web servers run as are
/// homes too, whatever their uid, so `~/.ssh/authorized_keys`, `~/.netrc`,
/// the histories and `~/.bashrc` apply to them. A home of `/` is not one
/// (`~/.profile` would name `/.profile`); a shared home is listed once.
#[test]
fn homes_from_passwd_adds_web_service_accounts() {
    let passwd = "root:x:0:0::/root:/bin/sh\n\
                  www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
                  apache:x:48:48:Apache:/usr/share/httpd:/sbin/nologin\n\
                  nginx:x:996:994:Nginx:/var/lib/nginx:/sbin/nologin\n\
                  http:x:33:33::/srv/http:/usr/bin/nologin\n\
                  wwwrun:x:30:8:WWW daemon apache:/var/lib/wwwrun:/sbin/nologin\n\
                  lighttpd:x:997:995::/var/www:/sbin/nologin\n\
                  daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                  postgres:x:114:120::/var/lib/postgresql:/bin/bash\n\
                  user:x:1000:100::/home/user:/bin/zsh\n";
    let want: Vec<PathBuf> = [
        "/root",
        "/var/www",
        "/usr/share/httpd",
        "/var/lib/nginx",
        "/srv/http",
        "/var/lib/wwwrun",
        "/home/user",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    assert_eq!(homes_from_passwd(passwd), want);
    for slash in [
        "www-data:x:33:33::/:/usr/sbin/nologin\n",
        "nginx:x:9:9::rel:/bin/sh\n",
    ] {
        assert_eq!(
            homes_from_passwd(slash),
            [PathBuf::from("/root")],
            "{slash}"
        );
    }
}

#[test]
fn fs_resolver_full_path_exclude_and_multiple_homes() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    for h in [a.path(), b.path()] {
        std::fs::create_dir(h.join(".ssh")).unwrap();
        std::fs::write(h.join(".ssh/key"), "k").unwrap();
        std::fs::write(h.join(".ssh/old"), "o").unwrap();
    }
    let r = FsResolver::new(vec![a.path().to_path_buf(), b.path().to_path_buf()]).unwrap();
    let got = r.paths(
        &["~/.ssh/*".into()],
        &["~/.ssh/old".into()],
        &Hold::first(OBJ_CLASS_ROWS),
    );
    let mut names: Vec<_> = got.objects.iter().map(|f| f.path.clone()).collect();
    names.sort();
    let mut want = vec![a.path().join(".ssh/key"), b.path().join(".ssh/key")];
    want.sort();
    assert_eq!(names, want);
}

#[test]
fn compile_assigns_sorted_ids_and_rule_sets() {
    let src = r#"
version = 1
[[object_class]]
id = "zeta"
hook = "file_open"
paths = ["/z"]
[[object_class]]
id = "alpha"
hook = "file_open"
paths = ["/a"]
[[rule]]
id = "r.b"
object_class = "zeta"
tags = ["AGENT", "ORPHAN_OF"]
action = "deny"
mode = "enforce"
except_openers = ["ssh"]
[[rule]]
id = "r.a"
object_class = "zeta"
tags = ["PKG_MANAGER"]
action = "allow"
"#;
    let r = FakeResolver::default()
        .path("/z", &[ik(20), ik(21)])
        .path("/a", &[ik(10)])
        .exe("ssh", &[ik(99), ik(98)]);
    let c = compile(&parse_ok(src), &r).unwrap();
    assert_eq!(c.class_ids, vec!["alpha".to_string(), "zeta".to_string()]);
    assert_eq!(c.rule_ids, vec!["r.a".to_string(), "r.b".to_string()]);
    assert_eq!(c.obj_class, vec![(ik(10), 1), (ik(20), 2), (ik(21), 2)]);
    assert_eq!(c.rules.len(), 1, "class alpha has no rules");
    let (class, set) = c.rules[0];
    assert_eq!(class, 2);
    assert_eq!(set.n, 2);
    let e = set.rules;
    assert_eq!(
        (
            e[0].rule_idx,
            e[0].tag_mask,
            e[0].action,
            e[0].mode,
            e[0].opener_set
        ),
        (0, tags::PKG_MANAGER, 2, 0, 0)
    );
    assert_eq!(
        (
            e[1].rule_idx,
            e[1].tag_mask,
            e[1].action,
            e[1].mode,
            e[1].opener_set
        ),
        (1, tags::AGENT | tags::ORPHAN_OF, 1, 1, 2)
    );
    for unused in &e[2..] {
        assert_eq!(unused.tag_mask, 0);
    }
    let openers: Vec<_> = c.openers.iter().map(|o| (o.set, o.exe)).collect();
    assert_eq!(openers, vec![(2, ik(98)), (2, ik(99))]);
    assert_eq!(c.class_name(2), Some("zeta"));
    assert_eq!(c.class_name(0), None);
    assert_eq!(c.rule_name(1), Some("r.b"));
}

#[test]
fn compile_is_deterministic() {
    let class = |id: &str, path: &str| {
        format!("[[object_class]]\nid = \"{id}\"\nhook = \"file_open\"\npaths = [\"{path}\"]\n")
    };
    let rule_on = |id: &str, class: &str, extra: &str| {
        format!(
            "[[rule]]\nid = \"{id}\"\nobject_class = \"{class}\"\ntags = [\"AGENT\"]\naction = \"deny\"\n{extra}\n"
        )
    };
    let blocks = [
        class("b", "/b"),
        class("a", "/a"),
        rule_on("r2", "a", "except_openers = [\"ssh\", \"git\"]"),
        rule_on("r1", "b", ""),
        rule_on("r3", "a", "mode = \"enforce\""),
    ];
    let forward = format!("version = 1\n{}", blocks.concat());
    let reversed: String = blocks.iter().rev().cloned().collect();
    let reversed = format!("version = 1\n{reversed}");
    let r = FakeResolver::default()
        .path("/a", &[ik(5), ik(3)])
        .path("/b", &[ik(4)])
        .exe("ssh", &[ik(50)])
        .exe("git", &[ik(40), ik(50)]);
    let c1 = compile(&parse_ok(&forward), &r).unwrap();
    let c2 = compile(&parse_ok(&forward), &r).unwrap();
    let c3 = compile(&parse_ok(&reversed), &r).unwrap();
    assert_eq!(c1, c2);
    assert_eq!(c1, c3);
    // Duplicate opener inodes collapse to one key.
    assert_eq!(c1.openers.len(), 2);
}

/// G3: an inode two classes resolve to is dropped from both and reported;
/// the rest of the policy still compiles. `~/.netrc` hard-linked to a key
/// by an unprivileged process must not void the whole policy.
#[test]
fn compile_excludes_inode_in_two_classes_and_warns() {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    std::fs::create_dir(&ssh).unwrap();
    std::fs::write(ssh.join("id_ed25519"), "k").unwrap();
    std::fs::write(ssh.join("other"), "o").unwrap();
    std::fs::write(home.path().join("secret"), "s").unwrap();
    // `ln ~/.ssh/id_ed25519 ~/.netrc`
    std::fs::hard_link(ssh.join("id_ed25519"), home.path().join(".netrc")).unwrap();
    let src = r#"
version = 1
[[object_class]]
id = "netrc"
hook = "file_open"
paths = ["~/.netrc", "~/secret"]
[[object_class]]
id = "ssh"
hook = "file_open"
paths = ["~/.ssh/*"]
"#;
    let r = FsResolver::new(vec![home.path().to_path_buf()]).unwrap();
    let c = compile(&parse_ok(src), &r).expect("a collision must not fail the policy");
    let linked = fsid::inode_key_for(&ssh.join("id_ed25519")).unwrap();
    let have: Vec<_> = c.obj_class.iter().map(|(k, _)| *k).collect();
    assert!(!have.contains(&linked), "{have:?}");
    assert!(!c.obj_paths.iter().any(|(k, _)| *k == linked));
    for kept in [ssh.join("other"), home.path().join("secret")] {
        assert!(
            have.contains(&fsid::inode_key_for(&kept).unwrap()),
            "{kept:?}"
        );
    }
    let w = c
        .warnings
        .iter()
        .find(|w| matches!(w, Warning::ObjectInTwoClasses { .. }))
        .expect("a collision warning");
    let msg = w.to_string();
    for want in [
        "netrc",
        "ssh",
        ".netrc",
        "id_ed25519",
        &linked.ino.to_string(),
    ] {
        assert!(msg.contains(want), "{want:?} not in {msg}");
    }
}

#[test]
fn compile_excludes_shared_inode_with_fake_resolver() {
    let src = r#"
version = 1
[[object_class]]
id = "a"
hook = "file_open"
paths = ["/a"]
[[object_class]]
id = "b"
hook = "file_open"
paths = ["/b"]
"#;
    let r = FakeResolver::default()
        .path("/a", &[ik(1), ik(2)])
        .path("/b", &[ik(1), ik(3)]);
    let c = compile(&parse_ok(src), &r).unwrap();
    let have: Vec<_> = c.obj_class.iter().map(|(k, cid)| (k.ino, *cid)).collect();
    assert_eq!(have, vec![(2, 1), (3, 2)]);
    assert_eq!(
        c.warnings,
        vec![Warning::ObjectInTwoClasses {
            key: ik(1),
            first: "a".into(),
            first_path: "/a#1".into(),
            second: "b".into(),
            second_path: "/b#1".into(),
        }]
    );
}

#[test]
fn compile_warns_on_shared_inode_opener_for_audit_rule() {
    let r = FakeResolver::default()
        .path("/x", &[ik(1)])
        .shared_ino_exe("head", &[ik(9)]);
    let c = compile_x(
        &[rule(
            "r",
            "\"AGENT\"",
            "deny",
            "except_openers = [\"head\"]",
        )],
        &r,
    );
    assert_eq!(
        c.warnings,
        vec![Warning::OpenerKeyNotUnique {
            rule: "r".into(),
            name: "head".into()
        }]
    );
    // Still compiled: an audit rule only reports.
    assert_eq!(c.openers.len(), 1);
}

#[test]
fn compile_refuses_shared_inode_opener_for_enforce_rule() {
    let r = FakeResolver::default()
        .path("/x", &[ik(1)])
        .shared_ino_exe("head", &[ik(9)]);
    let src = format!(
        "{CLASS_X}{}",
        rule(
            "r",
            "\"AGENT\"",
            "deny",
            "mode = \"enforce\"\nexcept_openers = [\"head\"]"
        )
    );
    assert_eq!(
        compile(&parse_ok(&src), &r),
        Err(PolicyError::OpenerKeyNotUnique {
            rule: "r".into(),
            name: "head".into()
        })
    );
}

#[test]
fn compile_dedupes_an_inode_reached_twice_in_one_class() {
    let src = "version = 1\n[[object_class]]\nid = \"a\"\nhook = \"file_open\"\npaths = [\"/a\", \"/hardlink\"]\n";
    let r = FakeResolver::default()
        .path("/a", &[ik(1)])
        .path("/hardlink", &[ik(1)]);
    let c = compile(&parse_ok(src), &r).unwrap();
    assert_eq!(c.obj_class, vec![(ik(1), 1)]);
}

#[test]
fn compile_warns_on_empty_class_and_unresolved_opener() {
    let r = FakeResolver::default().exe("ssh", &[ik(9)]);
    let c = compile_x(
        &[rule(
            "r",
            "\"AGENT\"",
            "deny",
            "except_openers = [\"ssh\", \"nosuch\"]",
        )],
        &r,
    );
    assert_eq!(
        c.warnings,
        vec![
            Warning::EmptyClass { class: "x".into() },
            Warning::OpenersNotFound {
                names: vec!["nosuch".into()],
                rules: vec!["r".into()],
            },
        ]
    );
    assert_eq!(
        c.warnings[1].to_string(),
        "except_openers: 1 name resolves to no executable, so it excepts nothing: \
         \"nosuch\" (rules \"r\")"
    );
}

/// A host without several openers gets one warning naming them all, not
/// one per rule and entry (the shipped policy lists most names in two rules).
#[test]
fn compile_summarises_unresolved_openers_in_one_warning() {
    let r = FakeResolver::default().exe("ssh", &[ik(9)]);
    let openers = "except_openers = [\"ssh\", \"gh\", \"uv\"]";
    let c = compile_x(
        &[
            rule("b.install", "\"PKG_INSTALL\"", "deny", openers),
            rule("a.agent", "\"AGENT\"", "deny", openers),
        ],
        &r,
    );
    let lines: Vec<String> = c
        .warnings
        .iter()
        .map(ToString::to_string)
        .filter(|w| w.contains("except_openers"))
        .collect();
    assert_eq!(
        lines,
        vec![
            "except_openers: 2 names resolve to no executable, so they except nothing: \
             \"gh\", \"uv\" (rules \"a.agent\", \"b.install\")"
                .to_string()
        ]
    );
}

#[test]
fn compile_rejects_an_invalid_policy() {
    let p = parse_ok("version = 3\n");
    assert_eq!(
        compile(&p, &FakeResolver::default()),
        Err(PolicyError::Check(vec![CheckError::UnsupportedVersion(3)]))
    );
}

// ---------------------------------------------------------------- compile, version 2

/// `write` + `namespace`: every hook but `file_open`.
const WRITE_NS: u32 = 0x1ffe;

fn class2(id: &str, hooks: &str, paths: &str, extra: &str) -> String {
    format!("[[object_class]]\nid = \"{id}\"\n{hooks}\npaths = [{paths}]\n{extra}\n")
}

fn compile2(body: &str, r: &FakeResolver) -> CompiledPolicy {
    let src = format!("version = 2\n{body}");
    compile(&parse_ok(&src), r).unwrap_or_else(|e| panic!("compile failed: {e}\n{src}"))
}

fn name_key(dir: InodeKey, name: &str) -> NameKey {
    let mut key = NameKey { dir, name: [0; 32] };
    key.name[..name.len()].copy_from_slice(name.as_bytes());
    key
}

fn dc(class_id: u32, depth: u32) -> DirClass {
    DirClass { class_id, depth }
}

#[test]
fn compile_resolves_directory_entries_with_depth() {
    let body = class2(
        "sys",
        "hooks = [\"write\", \"namespace\"]",
        "\"/etc/pam.d/\", \"/etc/udev/**\", \"/etc/ld.so.preload\", \"/both/\", \"/both/**\", \"/gone/\"",
        "",
    );
    let r = FakeResolver::default()
        .dir("/etc/pam.d/", &[ik(10)])
        .dir("/etc/udev/", &[ik(11)])
        .dir("/both/", &[ik(12)])
        .path("/etc/ld.so.preload", &[ik(1)]);
    let c = compile2(&body, &r);
    assert_eq!(
        c.dir_class,
        vec![
            (ik(10), dc(1, 1)),
            (ik(11), dc(1, TREE_DEPTH)),
            // Named as `dir/` and as `dir/**`: the deeper one.
            (ik(12), dc(1, TREE_DEPTH)),
        ]
    );
    assert_eq!(c.obj_class, vec![(ik(1), 1)]);
    assert!(c.named.is_empty());
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);

    // Directories alone make a class non-empty; none at all is reported.
    let only_dir = class2("d", "hook = \"file_open\"", "\"/etc/pam.d/\"", "");
    assert!(compile2(&only_dir, &r).warnings.is_empty());
    let nothing = class2("d", "hook = \"file_open\"", "\"/gone/\", \"/gone/**\"", "");
    assert_eq!(
        compile2(&nothing, &r).warnings,
        vec![Warning::EmptyClass { class: "d".into() }]
    );
}

#[test]
fn compile_writes_named_children_for_absent_files() {
    let body = class2(
        "rc",
        "hooks = [\"write\", \"namespace\"]",
        "\"~/.bashrc\", \"~/.zshrc\", \"~/.config/*.conf\", \"/nodir/x\"",
        "",
    );
    // Two homes; only the first has a `.bashrc`.
    let r = FakeResolver::default()
        .dir("~/", &[ik(100), ik(101)])
        .path("~/.bashrc", &[ik(5)])
        .path("~#100/.bashrc", &[ik(5)]);
    let c = compile2(&body, &r);
    assert_eq!(c.obj_class, vec![(ik(5), 1)]);
    assert_eq!(
        c.named,
        vec![
            (name_key(ik(100), ".zshrc"), 1),
            (name_key(ik(101), ".bashrc"), 1),
            (name_key(ik(101), ".zshrc"), 1),
        ]
    );
    assert!(c.dir_class.is_empty());
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);

    // Names alone make a class non-empty.
    let absent = class2("rc", "hook = \"file_open\"", "\"~/.profile\"", "");
    let c = compile2(&absent, &r);
    assert_eq!(c.named.len(), 2);
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);

    // Version 1 has no named children: an absent file is just absent.
    let v1 = "version = 1\n[[object_class]]\nid = \"rc\"\nhook = \"file_open\"\npaths = [\"~/.zshrc\"]\n";
    let c = compile(&parse_ok(v1), &r).unwrap();
    assert!(c.named.is_empty());
    assert_eq!(c.warnings, vec![Warning::EmptyClass { class: "rc".into() }]);
}

#[test]
fn compile_rejects_a_ninth_named_child() {
    let class_with = |n: usize| {
        let paths: Vec<String> = (0..n).map(|i| format!("\"/etc/f{i}\"")).collect();
        format!(
            "version = 2\n{}",
            class2("c", "hook = \"file_open\"", &paths.join(", "), "")
        )
    };
    // Two directories: the limit counts names, not map entries.
    let r = FakeResolver::default().dir("/etc/", &[ik(1), ik(2)]);
    let c = compile(&parse_ok(&class_with(MAX_NAMED_CHILDREN)), &r).unwrap();
    assert_eq!(c.named.len(), 2 * MAX_NAMED_CHILDREN);
    let want = CheckError::TooManyNamedChildren {
        class: "c".into(),
        count: MAX_NAMED_CHILDREN + 1,
        max: MAX_NAMED_CHILDREN,
    };
    assert_eq!(
        want.to_string(),
        "class c names 9 files that do not exist; at most 8 are guarded by name"
    );
    assert_eq!(
        compile(&parse_ok(&class_with(MAX_NAMED_CHILDREN + 1)), &r),
        Err(PolicyError::Check(vec![want]))
    );

    // Plan decision 2: the kernel key holds 31 bytes of name.
    let long = "n".repeat(32);
    let src = format!(
        "version = 2\n{}",
        class2("c", "hook = \"file_open\"", &format!("\"/etc/{long}\""), "")
    );
    assert_eq!(
        compile(&parse_ok(&src), &r),
        Err(PolicyError::Check(vec![CheckError::NameTooLong {
            class: "c".into(),
            name: long,
            max: 31
        }]))
    );
}

#[test]
fn compile_writes_excludes_as_explicit_non_members() {
    let body = format!(
        "{}{}",
        class2(
            "ssh",
            "hook = \"file_open\"",
            "\"~/.ssh/\", \"/a/**\"",
            "exclude = [\"*.pub\"]"
        ),
        class2("pub", "hook = \"file_open\"", "\"/a/kept.pub\"", ""),
    );
    let r = FakeResolver::default()
        .dir("~/.ssh/", &[ik(50)])
        .dir("/a/", &[ik(51)])
        .path("~/.ssh/*", &[ik(1), ik(2)])
        .excluded("~/.ssh/*", &[ik(2)])
        // A tree is searched to its depth.
        .path("/a/*/*/*/*", &[ik(3), ik(4)])
        .excluded("/a/*/*/*/*", &[ik(3), ik(4)])
        // An excluded file that another class names stays in that class.
        .path("/a/kept.pub", &[ik(4)])
        .path("/a#51/kept.pub", &[ik(4)]);
    let c = compile2(&body, &r);
    assert_eq!(c.class_ids, vec!["pub".to_string(), "ssh".to_string()]);
    assert_eq!(c.dir_class, vec![(ik(50), dc(2, 1)), (ik(51), dc(2, 4))]);
    assert_eq!(
        c.obj_class,
        vec![(ik(2), CLASS_EXCLUDED), (ik(3), CLASS_EXCLUDED), (ik(4), 1)]
    );
    // Members inside a directory are found by the kernel's parent walk, so
    // they get no entry of their own.
    assert!(!c.obj_class.iter().any(|(k, _)| *k == ik(1)));
    let paths: Vec<_> = c.obj_paths.iter().map(|(k, _)| *k).collect();
    assert_eq!(paths, vec![ik(2), ik(3), ik(4)]);
    assert_eq!(c.class_name(CLASS_EXCLUDED), None);
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
}

#[test]
fn compile_sets_the_class_hook_mask_on_every_rule() {
    // The mask's bit order is `Hook::ALL`'s.
    let names: Vec<&str> = Hook::ALL.iter().map(Hook::name).collect();
    assert_eq!(names, hook_bit::NAMES);

    let rule_on = |id: &str, class: &str| {
        format!(
            "[[rule]]\nid = \"{id}\"\nobject_class = \"{class}\"\ntags = [\"AGENT\"]\naction = \"deny\"\n"
        )
    };
    let body = [
        class2("a", "hooks = [\"write\", \"namespace\"]", "\"/a\"", ""),
        class2("b", "hook = \"file_open\"", "\"/b\"", ""),
        class2(
            "c",
            "hooks = [\"inode_unlink\", \"file_open\"]",
            "\"/c\"",
            "",
        ),
        rule_on("r1", "a"),
        rule_on("r2", "a"),
        rule_on("r3", "b"),
    ]
    .concat();
    let r = FakeResolver::default()
        .path("/a", &[ik(1)])
        .path("/b", &[ik(2)])
        .path("/c", &[ik(3)]);
    let c = compile2(&body, &r);
    assert_eq!(
        c.class_hooks,
        vec![
            (1, WRITE_NS),
            (2, hook_bit::FILE_OPEN),
            (3, hook_bit::FILE_OPEN | hook_bit::INODE_UNLINK)
        ]
    );
    assert_eq!(c.rules.len(), 2);
    for (class, set) in &c.rules {
        let want = if *class == 1 {
            WRITE_NS
        } else {
            hook_bit::FILE_OPEN
        };
        let n = set.n as usize;
        assert_eq!(n, if *class == 1 { 2 } else { 1 });
        for e in &set.rules[..n] {
            assert_eq!(e.hooks, want, "class {class}");
        }
        for unused in &set.rules[n..] {
            assert_eq!(unused.hooks, 0);
        }
    }
}

/// Web-runtime slice 5: `file_exec` is its own bit, the last, set by no
/// alias; a class may list it alone or beside `file_open`.
#[test]
fn file_exec_is_its_own_hook_bit() {
    assert_eq!(Hook::FileExec.name(), "file_exec");
    assert_eq!(hook_bit::FILE_EXEC, 1 << 13);
    let p = parse_ok(&class_c(2, "hooks = [\"write\", \"namespace\"]"));
    assert!(!p.object_class[0].hook_set().contains(&Hook::FileExec));
    let body = [
        class2("x", "hooks = [\"file_exec\"]", "\"/x\"", ""),
        class2("y", "hooks = [\"file_open\", \"file_exec\"]", "\"/y\"", ""),
        "[[rule]]\nid = \"rx\"\nobject_class = \"x\"\ntags = [\"WEB_SPAWN\"]\naction = \"deny\"\n"
            .to_string(),
    ]
    .concat();
    let r = FakeResolver::default()
        .path("/x", &[ik(1)])
        .path("/y", &[ik(2)]);
    let c = compile2(&body, &r);
    assert_eq!(
        c.class_hooks,
        vec![
            (1, hook_bit::FILE_EXEC),
            (2, hook_bit::FILE_OPEN | hook_bit::FILE_EXEC)
        ]
    );
    assert_eq!(c.rules[0].1.rules[0].hooks, hook_bit::FILE_EXEC);
}

/// Issue #86: `exec_target` is its own bit, after `file_exec`, set by no
/// alias, and needs version 2.
#[test]
fn exec_target_is_its_own_hook_bit() {
    assert_eq!(Hook::ExecTarget.name(), "exec_target");
    assert_eq!(hook_bit::EXEC_TARGET, 1 << 14);
    let p = parse_ok(&class_c(2, "hooks = [\"write\", \"namespace\"]"));
    assert!(!p.object_class[0].hook_set().contains(&Hook::ExecTarget));
    let body = [
        class2("x", "hooks = [\"exec_target\"]", "\"/x\"", ""),
        "[[rule]]\nid = \"rx\"\nobject_class = \"x\"\ntags = [\"WEB_SPAWN\"]\naction = \"deny\"\n"
            .to_string(),
    ]
    .concat();
    let c = compile2(&body, &FakeResolver::default().path("/x", &[ik(1)]));
    assert_eq!(c.class_hooks, vec![(1, hook_bit::EXEC_TARGET)]);
    assert_eq!(c.rules[0].1.rules[0].hooks, hook_bit::EXEC_TARGET);
    let errs = check_errors(&class_c(1, "hook = \"exec_target\""));
    assert!(
        errs.iter()
            .any(|e| matches!(e, CheckError::NeedsVersion2 { .. })),
        "{errs:?}"
    );
}

/// A version 1 policy lowers to exactly what it did before version 2 existed.
#[test]
fn v1_policy_compiles_to_hook_mask_zero_and_no_dirs() {
    let r = FakeResolver::default()
        .path("/var/lib/trueroot/canary", &[ik(1)])
        // Nothing asks the resolver for directories in version 1.
        .dir("/var/lib/trueroot/", &[ik(9)])
        .dir("/etc/pam.d/", &[ik(8)]);
    let c = compile(&parse_ok(CANARY_V1), &r).unwrap();
    assert_eq!(c.obj_class, vec![(ik(1), 1)]);
    assert_eq!(c.class_hooks, vec![(1, 0)]);
    let (_, set) = c.rules[0];
    assert!(set.rules.iter().all(|e| e.hooks == 0));
    assert!(c.dir_class.is_empty() && c.named.is_empty());
    assert_eq!(c.launch, None);
    assert_eq!(c.class_ids, vec!["trueroot-canary".to_string()]);
    assert_eq!(c.rule_ids, vec!["audit.canary".to_string()]);

    let src = "version = 1\n[[object_class]]\nid = \"pam\"\nhook = \"file_open\"\npaths = [\"/etc/pam.d/\", \"/etc/pam.d/**\"]\nexclude = [\"x\"]\n";
    let c = compile(&parse_ok(src), &r).unwrap();
    assert!(c.dir_class.is_empty() && c.named.is_empty() && c.obj_class.is_empty());
}

fn self_paths() -> SelfPaths {
    SelfPaths {
        dirs: vec!["/var/lib/trueroot".into(), "/sys/fs/bpf/trueroot/".into()],
        files: vec![
            "/etc/trueroot/config.toml".into(),
            "/etc/trueroot/policy.toml".into(),
        ],
        ..SelfPaths::default()
    }
}

/// The state directory, the pin directory, an existing config file and a
/// policy file that does not exist yet.
fn self_resolver() -> FakeResolver {
    FakeResolver::default()
        .dir("/var/lib/trueroot/", &[ik(70)])
        .dir("/sys/fs/bpf/trueroot/", &[ik(71)])
        .path("/etc/trueroot/config.toml", &[ik(72)])
        .parent("/etc/trueroot/policy.toml", ik(73))
}

#[test]
fn compile_with_adds_the_self_class_last() {
    let src = format!(
        "{CLASS_X}[[object_class]]\nid = \"zzz\"\nhook = \"file_open\"\npaths = [\"/z\"]\n{}",
        rule("zz.last", "\"AGENT\"", "deny", "")
    );
    let p = parse_ok(&src);
    let r = self_resolver().path("/z", &[ik(1)]).path("/x", &[ik(2)]);
    let c = compile_with(&p, &r, &self_paths()).unwrap();

    assert_eq!(c.class_ids, vec!["x", "zzz", SELF_CLASS]);
    assert_eq!(c.class_name(3), Some("trueroot.self"));
    assert_eq!(c.rule_ids, vec!["zz.last", SELF_RULE, UNPLACED_RULE]);
    assert_eq!(c.rule_name(1), Some("self.protect"));
    assert_eq!(
        c.dir_class,
        vec![(ik(70), dc(3, TREE_DEPTH)), (ik(71), dc(3, TREE_DEPTH))]
    );
    assert_eq!(c.obj_class, vec![(ik(1), 2), (ik(2), 1), (ik(72), 3)]);
    assert_eq!(c.named, vec![(name_key(ik(73), "policy.toml"), 3)]);
    assert_eq!(c.class_hooks, vec![(1, 0), (2, 0), (3, WRITE_NS)]);

    let (class, set) = c.rules[c.rules.len() - 2];
    assert_eq!((class, set.n), (3, 1));
    let e = set.rules[0];
    assert_eq!(
        (
            e.rule_idx,
            e.tag_mask,
            e.action,
            e.mode,
            e.opener_set,
            e.hooks
        ),
        (1, tags::SELF_GUARDED, 1, 1, 0, WRITE_NS)
    );
    // Web-runtime slice 1 adds no deny: the web tags are not guarded.
    assert_eq!(
        e.tag_mask & (tags::WEB_RUNTIME | tags::WEB_SPAWN | tags::PKG_MANAGER),
        0
    );
    assert_eq!(
        evaluate(&c, 3, tags::ORPHAN_OF, ik(999)),
        Decision::Deny {
            rule: 1,
            mode: Mode::Enforce
        }
    );
    assert_eq!(
        evaluate(&c, 3, tags::PKG_MANAGER, ik(999)),
        Decision::NoMatch
    );
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);

    // `compile` is `compile_with` with nothing to protect: no self class.
    let plain = compile(&p, &r).unwrap();
    assert_eq!(plain, compile_with(&p, &r, &SelfPaths::default()).unwrap());
    assert_eq!(plain.class_ids, vec!["x", "zzz"]);
    assert_eq!(plain.rule_ids, vec!["zz.last"]);
    assert!(plain.dir_class.is_empty() && plain.named.is_empty());
    // The user's classes and rules keep their ids either way.
    assert_eq!(plain.rules[..], c.rules[..plain.rules.len()]);
}

/// A file opened by handle can have no name and no directory, so no entry of
/// a class can match it. The daemon's policy records it for each tag on the
/// hooks where a deny rule covers that tag, and never refuses it.
#[test]
fn compile_with_adds_an_audit_rule_for_files_without_a_place() {
    let body = format!(
        "{}{}{}{}",
        class2("keys", "hooks = [\"file_open\"]", "\"/k\"", ""),
        class2("open", "hooks = [\"inode_mknod\"]", "\"/o\"", ""),
        "[[rule]]\nid = \"keys.agent\"\nobject_class = \"keys\"\ntags = [\"AGENT\", \"PKG_MANAGER\"]\naction = \"deny\"\nmode = \"enforce\"\n",
        "[[rule]]\nid = \"open.web\"\nobject_class = \"open\"\ntags = [\"WEB_SPAWN\"]\naction = \"allow\"\n",
    );
    let p = parse_ok(&format!("version = 2\n{body}"));
    let r = self_resolver().path("/k", &[ik(1)]).path("/o", &[ik(2)]);
    let c = compile_with(&p, &r, &self_paths()).unwrap();

    let (class, set) = *c.rules.last().unwrap();
    assert_eq!((class, set.suffix), (CLASS_UNPLACED, 0));
    assert_eq!(c.class_name(class), Some(UNPLACED_CLASS));
    let entries = &set.rules[..set.n as usize];
    for e in entries {
        assert_eq!(c.rule_name(e.rule_idx), Some(UNPLACED_RULE));
        assert_eq!((e.action, e.mode, e.opener_set), (1, 0, 0));
    }
    // The self class covers every guarded tag on changes, the file's rule
    // two tags on opens. The allow rule's tag is in none: it reports
    // nothing worth a record.
    let got: Vec<(u32, u32)> = entries.iter().map(|e| (e.tag_mask, e.hooks)).collect();
    assert_eq!(
        got,
        [
            (tags::AGENT, WRITE_NS | hook_bit::FILE_OPEN),
            (tags::SELF_GUARDED & !tags::AGENT, WRITE_NS),
            (tags::PKG_MANAGER, hook_bit::FILE_OPEN),
        ]
    );
    assert_eq!(
        evaluate(&c, CLASS_UNPLACED, tags::AGENT, ik(999)),
        Decision::Deny {
            rule: entries[0].rule_idx,
            mode: Mode::Audit,
        }
    );
    assert_eq!(
        evaluate(&c, CLASS_UNPLACED, tags::WEB_SPAWN, ik(999)),
        Decision::NoMatch
    );
    // No class of a file, so not one of the listed ones.
    assert!(!c.class_ids.iter().any(|id| id == UNPLACED_CLASS));
    assert!(c.class_hooks.iter().all(|&(id, _)| id != CLASS_UNPLACED));

    // A version 1 class (hook mask 0) listens on `file_open`.
    let p = parse_ok(&format!(
        "{CLASS_X}{}",
        rule("x.deny", "\"AGENT\"", "deny", "")
    ));
    let c = compile_with(&p, &self_resolver(), &self_paths()).unwrap();
    let (_, set) = *c.rules.last().unwrap();
    assert_eq!(set.rules[0].hooks, WRITE_NS | hook_bit::FILE_OPEN);

    // `trueroot plan` compiles without the daemon's own classes.
    let plain = compile(&p, &self_resolver()).unwrap();
    assert!(plain.rules.iter().all(|&(id, _)| id != CLASS_UNPLACED));
    assert_eq!(plain.class_name(CLASS_UNPLACED), None);
}

#[test]
fn policy_cannot_name_the_unplaced_class() {
    let errs = check_errors(
        "version = 2\n[[object_class]]\nid = \"trueroot.unplaced\"\nhook = \"file_open\"\npaths = [\"/x\"]\n",
    );
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(
        errs[0].to_string(),
        "class id trueroot.unplaced is reserved"
    );
    let errs = check_errors(&format!(
        "{CLASS_X}{}",
        rule("unplaced.file", "\"AGENT\"", "allow", "")
    ));
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].to_string(), "rule id unplaced.file is reserved");
}

#[test]
fn policy_cannot_name_or_weaken_the_self_class() {
    let errs = check_errors(
        "version = 2\n[[object_class]]\nid = \"trueroot.self\"\nhook = \"file_open\"\npaths = [\"/x\"]\n",
    );
    assert_eq!(errs, vec![CheckError::ReservedClassId]);
    assert_eq!(errs[0].to_string(), "class id trueroot.self is reserved");

    let errs = check_errors(&format!(
        "{CLASS_X}{}",
        rule("self.protect", "\"AGENT\"", "allow", "")
    ));
    assert_eq!(errs, vec![CheckError::ReservedRuleId]);
    assert_eq!(errs[0].to_string(), "rule id self.protect is reserved");

    // A rule cannot attach to the class: the file does not define it.
    let errs = check_errors(
        "version = 2\n[[rule]]\nid = \"r\"\nobject_class = \"trueroot.self\"\ntags = [\"AGENT\"]\naction = \"allow\"\n",
    );
    assert_eq!(
        errs,
        vec![CheckError::DanglingObjectClass {
            rule: "r".into(),
            class: "trueroot.self".into()
        }]
    );

    // A class that lists trueroot's own files and directories does not take
    // them: the self class keeps each one.
    let body = format!(
        "{}{}",
        class2(
            "mine",
            "hooks = [\"write\"]",
            "\"/etc/trueroot/config.toml\", \"/etc/trueroot/policy.toml\", \"/var/lib/trueroot/\", \"/other\"",
            ""
        ),
        "[[rule]]\nid = \"allow.all\"\nobject_class = \"mine\"\ntags = [\"AGENT\"]\naction = \"allow\"\n"
    );
    let r = self_resolver()
        .dir("/etc/trueroot/", &[ik(73)])
        .path("/etc/trueroot#73/config.toml", &[ik(72)])
        .path("/other", &[ik(5)]);
    let p = parse_ok(&format!("version = 2\n{body}"));
    let c = compile_with(&p, &r, &self_paths()).unwrap();
    assert_eq!(c.class_ids, vec!["mine", SELF_CLASS]);
    assert_eq!(c.obj_class, vec![(ik(5), 1), (ik(72), 2)]);
    assert_eq!(
        c.dir_class,
        vec![(ik(70), dc(2, TREE_DEPTH)), (ik(71), dc(2, TREE_DEPTH))]
    );
    assert_eq!(c.named, vec![(name_key(ik(73), "policy.toml"), 2)]);
    assert_eq!(
        evaluate(&c, 2, tags::AGENT, ik(999)),
        Decision::Deny {
            rule: 1,
            mode: Mode::Enforce
        }
    );
}

/// Review of w1-build, finding 2: an `exclude` takes a file out of the class
/// that declared it only. A file under another class's directory (here the
/// self class's state directory, under the user's `/var/lib/**`) keeps that
/// class: it gets no `CLASS_EXCLUDED` entry, which would end the kernel's
/// lookup before the directory walk reaches the self class.
#[test]
fn an_exclude_removes_only_its_own_class() {
    let body = class2(
        "varlib",
        "hooks = [\"write\"]",
        "\"/var/lib/**\"",
        "exclude = [\"*.db\"]",
    );
    let r = self_resolver()
        .dir("/var/lib/", &[ik(60)])
        .path("/var/lib/*/*", &[ik(80), ik(81)])
        .excluded("/var/lib/*/*", &[ik(80), ik(81)])
        // ik(80) is in the state directory, ik(81) in /var/lib/other.
        .parent("/var/lib/*/*#80", ik(70))
        .parent("/var/lib/*/*#81", ik(61))
        .parent("/var/lib/*", ik(60));
    let p = parse_ok(&format!("version = 2\n{body}"));
    let c = compile_with(&p, &r, &self_paths()).unwrap();
    assert_eq!(c.class_ids, vec!["varlib", SELF_CLASS]);
    assert_eq!(
        c.dir_class,
        vec![
            (ik(60), dc(1, TREE_DEPTH)),
            (ik(70), dc(2, TREE_DEPTH)),
            (ik(71), dc(2, TREE_DEPTH))
        ]
    );
    assert_eq!(c.obj_class, vec![(ik(72), 2), (ik(81), CLASS_EXCLUDED)]);
}

/// Review of 8ad34b7, item 1: the kernel walks `d_parent`, which is the
/// resolved path. A file reached through a symlink into the state
/// directory (`/var/lib/foo -> /var/lib/trueroot/sub`) is under the self
/// class there, so varlib's exclude must not write `CLASS_EXCLUDED` over
/// it, though its lexical parents lead to `/var/lib`.
#[test]
fn an_exclude_walks_the_resolved_path() {
    let body = class2(
        "varlib",
        "hooks = [\"write\"]",
        "\"/var/lib/**\"",
        "exclude = [\"*.db\"]",
    );
    let r = self_resolver()
        .dir("/var/lib/", &[ik(60)])
        .path("/var/lib/*/*", &[ik(82)])
        .excluded("/var/lib/*/*", &[ik(82)])
        .canon("/var/lib/*/*#82", "/var/lib/trueroot/sub/x.db")
        // Lexical: /var/lib/foo (statx follows it to sub), then /var/lib.
        .parent("/var/lib/*/*#82", ik(74))
        .parent("/var/lib/*", ik(60))
        // Resolved: sub, then the state directory.
        .parent("/var/lib/trueroot/sub/x.db", ik(74))
        .parent("/var/lib/trueroot/sub", ik(70));
    let p = parse_ok(&format!("version = 2\n{body}"));
    let c = compile_with(&p, &r, &self_paths()).unwrap();
    assert_eq!(c.obj_class, vec![(ik(72), 2)]);
}

#[test]
fn compile_resolves_launch_parents_and_warns_on_missing() {
    let src = "version = 2\n[launch_guard]\nmode = \"enforce\"\nparent_allow = [{ exe = \"/usr/bin/cron\" }, { exe = \"/opt/ci/runner\" }, { exe = \"/usr/bin/atd\" }]\n";
    let r = FakeResolver::default()
        .exe("/usr/bin/cron", &[ik(30)])
        .exe("/usr/bin/atd", &[ik(20)]);
    let c = compile(&parse_ok(src), &r).unwrap();
    assert_eq!(
        c.launch,
        Some(CompiledLaunch {
            cfg: LaunchCfg {
                mode: 1,
                enabled: 1
            },
            parents: vec![
                ("/usr/bin/atd".into(), ik(20)),
                ("/usr/bin/cron".into(), ik(30))
            ],
            units: vec![],
            unresolved: vec!["/opt/ci/runner".into()],
        })
    );
    assert_eq!(
        c.warnings,
        vec![Warning::ParentAllowUnresolved {
            exe: "/opt/ci/runner".into()
        }]
    );
    assert_eq!(
        c.warnings[0].to_string(),
        "launch_guard parent_allow exe \"/opt/ci/runner\" resolves to no executable; it allows nothing"
    );

    let c = compile(&parse_ok("version = 2\n[launch_guard]\n"), &r).unwrap();
    assert_eq!(
        c.launch,
        Some(CompiledLaunch {
            cfg: LaunchCfg {
                mode: 0,
                enabled: 1
            },
            parents: vec![],
            units: vec![],
            unresolved: vec![],
        })
    );
    assert_eq!(
        compile(&parse_ok("version = 2\n"), &r).unwrap().launch,
        None
    );
}

#[test]
fn compile_lists_launch_units_once_in_file_order() {
    let src = "version = 2\n[launch_guard]\nmode = \"enforce\"\nparent_allow = [{ unit = \"gitlab-runner.service\" }, { exe = \"/usr/bin/cron\" }, { unit = \"actions.runner.o-r.r1.service\" }, { unit = \"gitlab-runner.service\" }]\n";
    let r = FakeResolver::default().exe("/usr/bin/cron", &[ik(30)]);
    let l = compile(&parse_ok(src), &r).unwrap().launch.unwrap();
    assert_eq!(
        l.units,
        vec![
            "gitlab-runner.service".to_string(),
            "actions.runner.o-r.r1.service".to_string()
        ]
    );
    assert_eq!(l.parents, vec![("/usr/bin/cron".into(), ik(30))]);
    assert!(l.unresolved.is_empty());
}

/// A directory two classes name is in neither, as a file would be
/// (`compile_excludes_shared_inode_with_fake_resolver`).
#[test]
fn directory_in_two_classes_is_excluded_and_warned() {
    let body = format!(
        "{}{}",
        class2("a", "hook = \"file_open\"", "\"/d/\"", ""),
        class2("b", "hook = \"file_open\"", "\"/link/**\", \"/e/\"", ""),
    );
    // `/link` is the same directory as `/d`.
    let r = FakeResolver::default()
        .dir("/d/", &[ik(9)])
        .dir("/link/", &[ik(9)])
        .dir("/e/", &[ik(8)]);
    let c = compile2(&body, &r);
    assert_eq!(c.dir_class, vec![(ik(8), dc(2, 1))]);
    assert_eq!(
        c.warnings,
        vec![Warning::ObjectInTwoClasses {
            key: ik(9),
            first: "a".into(),
            first_path: "/d#9".into(),
            second: "b".into(),
            second_path: "/link#9".into(),
        }]
    );

    // The same name under the same directory, too.
    let body = format!(
        "{}{}",
        class2(
            "a",
            "hook = \"file_open\"",
            "\"/etc/new\", \"/etc/a-only\"",
            ""
        ),
        class2("b", "hook = \"file_open\"", "\"/etc/new\"", ""),
    );
    let r = FakeResolver::default().dir("/etc/", &[ik(7)]);
    let c = compile2(&body, &r);
    assert_eq!(c.named, vec![(name_key(ik(7), "a-only"), 1)]);
    assert_eq!(
        c.warnings,
        vec![Warning::ObjectInTwoClasses {
            key: ik(7),
            first: "a".into(),
            first_path: "/etc#7/new".into(),
            second: "b".into(),
            second_path: "/etc#7/new".into(),
        }]
    );
}

/// The real resolver: directories, a name that does not exist yet and an
/// excluded file, in one home.
#[test]
fn v2_compile_on_a_real_home() {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    std::fs::create_dir_all(ssh.join("sockets")).unwrap();
    std::fs::write(ssh.join("id_ed25519"), "k").unwrap();
    std::fs::write(ssh.join("id_ed25519.pub"), "p").unwrap();
    std::fs::write(home.path().join(".bashrc"), "b").unwrap();
    // A directory link out of the home adds nothing, and is reported.
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), home.path().join("away")).unwrap();

    let src = r#"
version = 2
[[object_class]]
id = "cred.ssh"
hook = "file_open"
paths = ["~/.ssh/", "~/away/"]
exclude = ["*.pub"]
[[object_class]]
id = "persist.rc"
hooks = ["write", "namespace"]
paths = ["~/.bashrc", "~/.zshrc"]
"#;
    let r = FsResolver::new(vec![home.path().to_path_buf()]).unwrap();
    let c = compile(&parse_ok(src), &r).unwrap();
    let key = |p: &Path| fsid::inode_key_for(p).unwrap();
    assert_eq!(c.dir_class, vec![(key(&ssh), dc(1, 1))]);
    let mut want = vec![
        (key(&ssh.join("id_ed25519.pub")), CLASS_EXCLUDED),
        (key(&home.path().join(".bashrc")), 2),
    ];
    want.sort_by_key(|(k, _)| (k.dev, k.ino));
    assert_eq!(c.obj_class, want);
    assert_eq!(c.named, vec![(name_key(key(home.path()), ".zshrc"), 2)]);
    // The directory of every `dir_class` and `named` entry has its path, so
    // an event on a name that never had an inode can say where it is.
    let mut dirs = vec![
        (key(&ssh), ssh.clone()),
        (key(home.path()), home.path().to_path_buf()),
    ];
    dirs.sort_by_key(|(k, _)| (k.dev, k.ino));
    assert_eq!(c.dir_paths, dirs);
    let away = Warning::SymlinkEscapesHome {
        class: "cred.ssh".into(),
        path: home.path().join("away"),
        count: 1,
    };
    assert_eq!(c.warnings, [away]);

    let below = r
        .dirs(&["~/.ssh/*/".into()], &Hold::first(DIR_CLASS_ROWS))
        .objects;
    assert_eq!(below.len(), 1, "sockets only");
    assert_eq!(r.parent_of(&ssh.join("nope")), Some(key(&ssh)));
    assert_eq!(r.parent_of(&home.path().join("no/such/file")), None);
}

// ---------------------------------------------------------------- evaluate

#[test]
fn deny_overrides_allow_agent_plus_pkg_manager() {
    let r = FakeResolver::default().path("/x", &[ik(1)]);
    let c = compile_x(
        &[
            rule("allow.pm", "\"PKG_MANAGER\"", "allow", ""),
            rule("deny.agent", "\"AGENT\"", "deny", ""),
        ],
        &r,
    );
    let x = class_for(&c, "x");
    let deny = rule_for(&c, "deny.agent");
    let allow = rule_for(&c, "allow.pm");
    assert_eq!(
        evaluate(&c, x, tags::AGENT | tags::PKG_MANAGER, ik(100)),
        Decision::Deny {
            rule: deny,
            mode: Mode::Audit
        }
    );
    assert_eq!(
        evaluate(&c, x, tags::PKG_MANAGER, ik(100)),
        Decision::Allow { rule: allow }
    );
    assert_eq!(
        evaluate(&c, x, tags::AGENT, ik(100)),
        Decision::Deny {
            rule: deny,
            mode: Mode::Audit
        }
    );
}

#[test]
fn except_opener_skips_deny() {
    let r = FakeResolver::default()
        .path("/x", &[ik(1)])
        .exe("ssh", &[ik(50)]);
    let c = compile_x(
        &[rule(
            "deny.keys",
            "\"AGENT\", \"PKG_INSTALL\"",
            "deny",
            "mode = \"enforce\"\nexcept_openers = [\"ssh\"]",
        )],
        &r,
    );
    let x = class_for(&c, "x");
    // Not refused, and not unseen: the open is on record as excepted.
    assert_eq!(
        evaluate(&c, x, tags::AGENT, ik(50)),
        Decision::Excepted {
            rule: 0,
            mode: Mode::Enforce
        }
    );
    assert_eq!(
        evaluate(&c, x, tags::AGENT, ik(51)),
        Decision::Deny {
            rule: 0,
            mode: Mode::Enforce
        }
    );
    // The rule does not apply to this tag: there is nothing to except.
    assert_eq!(
        evaluate(&c, x, tags::WEB_RUNTIME, ik(50)),
        Decision::NoMatch
    );
}

/// An exception is the weakest answer: any rule that does apply is the one
/// reported. Of two exceptions, the enforce-mode deny's.
#[test]
fn an_exception_is_reported_only_when_nothing_else_applies() {
    let r = FakeResolver::default()
        .path("/x", &[ik(1)])
        .exe("ssh", &[ik(50)]);
    let ssh = "except_openers = [\"ssh\"]";
    let c = compile_x(
        &[
            rule("a.audit", "\"AGENT\"", "deny", ssh),
            rule(
                "b.enforce",
                "\"AGENT\"",
                "deny",
                &format!("mode = \"enforce\"\n{ssh}"),
            ),
            rule("c.allow", "\"PKG_MANAGER\"", "allow", ""),
        ],
        &r,
    );
    let x = class_for(&c, "x");
    assert_eq!(
        evaluate(&c, x, tags::AGENT, ik(50)),
        Decision::Excepted {
            rule: rule_for(&c, "b.enforce"),
            mode: Mode::Enforce
        }
    );
    assert_eq!(
        evaluate(&c, x, tags::AGENT | tags::PKG_MANAGER, ik(50)),
        Decision::Allow {
            rule: rule_for(&c, "c.allow")
        }
    );
}

#[test]
fn except_opener_is_per_rule() {
    // ssh is excepted from one deny but not from the other.
    let r = FakeResolver::default()
        .path("/x", &[ik(1)])
        .exe("ssh", &[ik(50)]);
    let c = compile_x(
        &[
            rule(
                "a.excepted",
                "\"AGENT\"",
                "deny",
                "except_openers = [\"ssh\"]",
            ),
            rule("b.strict", "\"AGENT\"", "deny", ""),
        ],
        &r,
    );
    let x = class_for(&c, "x");
    assert_eq!(
        evaluate(&c, x, tags::AGENT, ik(50)),
        Decision::Deny {
            rule: rule_for(&c, "b.strict"),
            mode: Mode::Audit
        }
    );
}

/// Review M1 (mutation A): an opener exception belongs to its own rule's
/// set. Two denies excepting *different* openers: ssh (50) is excepted from
/// the first only, so it still hits the second; git (60) the reverse.
#[test]
fn opener_exception_does_not_leak_into_another_rules_set() {
    let r = FakeResolver::default()
        .path("/x", &[ik(1)])
        .exe("ssh", &[ik(50)])
        .exe("git", &[ik(60)]);
    let c = compile_x(
        &[
            rule("a.ssh", "\"AGENT\"", "deny", "except_openers = [\"ssh\"]"),
            rule("b.git", "\"AGENT\"", "deny", "except_openers = [\"git\"]"),
        ],
        &r,
    );
    let x = class_for(&c, "x");
    let deny = |id: &str| Decision::Deny {
        rule: rule_for(&c, id),
        mode: Mode::Audit,
    };
    assert_eq!(evaluate(&c, x, tags::AGENT, ik(50)), deny("b.git"));
    assert_eq!(evaluate(&c, x, tags::AGENT, ik(60)), deny("a.ssh"));
    assert_eq!(evaluate(&c, x, tags::AGENT, ik(70)), deny("a.ssh"));
}

/// Review M1 (mutation B): among matching audit denies the lowest rule
/// index is reported, not the last one walked.
#[test]
fn first_of_two_matching_audit_denies_is_reported() {
    let r = FakeResolver::default().path("/x", &[ik(1)]);
    let c = compile_x(
        &[
            rule("a.first", "\"AGENT\"", "deny", ""),
            rule("b.second", "\"AGENT\"", "deny", ""),
        ],
        &r,
    );
    assert_eq!(
        evaluate(&c, class_for(&c, "x"), tags::AGENT, ik(7)),
        Decision::Deny {
            rule: rule_for(&c, "a.first"),
            mode: Mode::Audit
        }
    );
}

#[test]
fn enforce_deny_outranks_an_earlier_audit_deny() {
    let r = FakeResolver::default().path("/x", &[ik(1)]);
    let c = compile_x(
        &[
            rule("a.audit", "\"AGENT\"", "deny", ""),
            rule("b.enforce", "\"AGENT\"", "deny", "mode = \"enforce\""),
            rule("c.enforce", "\"AGENT\"", "deny", "mode = \"enforce\""),
        ],
        &r,
    );
    let x = class_for(&c, "x");
    assert_eq!(
        evaluate(&c, x, tags::AGENT, ik(7)),
        Decision::Deny {
            rule: rule_for(&c, "b.enforce"),
            mode: Mode::Enforce
        }
    );
}

#[test]
fn first_matching_rule_in_id_order_is_reported() {
    let r = FakeResolver::default().path("/x", &[ik(1)]);
    let c = compile_x(
        &[
            rule("b", "\"AGENT\"", "allow", ""),
            rule("a", "\"ORPHAN_OF\"", "allow", ""),
        ],
        &r,
    );
    let x = class_for(&c, "x");
    assert_eq!(
        evaluate(&c, x, tags::AGENT | tags::ORPHAN_OF, ik(7)),
        Decision::Allow {
            rule: rule_for(&c, "a")
        }
    );
}

#[test]
fn no_match_cases() {
    let r = FakeResolver::default().path("/x", &[ik(1)]);
    let c = compile_x(&[rule("d", "\"AGENT\", \"ORPHAN_OF\"", "deny", "")], &r);
    let x = class_for(&c, "x");
    // Untagged process.
    assert_eq!(evaluate(&c, x, 0, ik(7)), Decision::NoMatch);
    // Tags that the rule does not name.
    assert_eq!(
        evaluate(&c, x, tags::PKG_MANAGER | tags::PKG_INSTALL, ik(7)),
        Decision::NoMatch
    );
    // Class 0 = object in no class; an unknown class id.
    assert_eq!(evaluate(&c, 0, tags::ALL, ik(7)), Decision::NoMatch);
    assert_eq!(evaluate(&c, 99, tags::ALL, ik(7)), Decision::NoMatch);
    // Any one named tag is enough.
    assert!(matches!(
        evaluate(&c, x, tags::ORPHAN_OF, ik(7)),
        Decision::Deny { .. }
    ));
}

#[test]
fn shipped_policy_end_to_end() {
    let r = FakeResolver::default().path("/var/lib/trueroot/canary", &[ik(42)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let canary = class_for(&c, "trueroot-canary");
    assert_eq!(c.obj_class, vec![(ik(42), canary)]);
    let rule = c.rule_ids.iter().position(|x| x == "audit.canary").unwrap() as u32;
    for t in [tags::AGENT, tags::PKG_INSTALL, tags::ORPHAN_OF] {
        assert_eq!(
            evaluate(&c, canary, t, ik(7)),
            Decision::Deny {
                rule,
                mode: Mode::Audit
            }
        );
    }
    assert_eq!(
        evaluate(&c, canary, tags::PKG_MANAGER, ik(7)),
        Decision::NoMatch
    );
}

/// `audit.canary` in enforce is the simplest way to try enforcement, so it
/// names no tag that `check` keeps in audit: `HANDOFF` has its own rule.
#[test]
fn shipped_canary_rule_can_be_enforced() {
    let mut p = parse_ok(SHIPPED);
    let rule = p.rule.iter_mut().find(|r| r.id == "audit.canary").unwrap();
    rule.mode = Mode::Enforce;
    assert_eq!(check(&p), Ok(vec![]));
    let r = FakeResolver::default().path("/var/lib/trueroot/canary", &[ik(42)]);
    let c = compile(&p, &r).unwrap();
    let canary = class_for(&c, "trueroot-canary");
    for (tag, id, mode) in [
        (tags::AGENT, "audit.canary", Mode::Enforce),
        (tags::HANDOFF, CANARY_HANDOFF, Mode::Audit),
    ] {
        let rule = rule_for(&c, id);
        assert_eq!(
            evaluate(&c, canary, tag, ik(7)),
            Decision::Deny { rule, mode },
            "{id}"
        );
    }
}

// W4 Task 11: `[[dest_set]]` and `[[egress]]`.

/// The spec's example (W4 design, "Egress") under version 2, with a second,
/// any-port set.
const EGRESS_OK: &str = r#"
version = 2

[[dest_set]]
id = "registries"
names = ["pypi.org", "files.pythonhosted.org", "registry.npmjs.org"]
cidrs = ["127.0.0.0/8", "::1/128"]
ports = [443]

[[dest_set]]
id = "loopback"
cidrs = ["127.0.0.0/8", "::1/128"]
any_port = true

[[egress]]
id = "pkg-install-egress"
tags = ["PKG_INSTALL"]
allow = ["registries", "loopback"]
mode = "audit"
"#;

#[test]
fn egress_tables_parse_and_check() {
    let p = parse_ok(EGRESS_OK);
    assert_eq!(check(&p), Ok(vec![]));
}

/// A version-2 file of `sets` and `rules`, TOML text each.
fn egress_file(sets: &str, rules: &str) -> String {
    format!("version = 2\n{sets}\n{rules}\n")
}

/// One valid set `s` with `body` lines.
fn dest_set(id: &str, body: &str) -> String {
    format!("[[dest_set]]\nid = \"{id}\"\n{body}\n")
}

/// One valid audit rule allowing `allow`.
fn egress_rule(id: &str, allow: &str) -> String {
    format!("[[egress]]\nid = \"{id}\"\ntags = [\"PKG_INSTALL\"]\nallow = [{allow}]\n")
}

const SET_BODY: &str = "names = [\"pypi.org\"]\nports = [443]";

/// The errors of a file with one set `s` (`body`) and one rule allowing it.
fn one_set_errors(body: &str) -> Vec<CheckError> {
    check_errors(&egress_file(
        &dest_set("s", body),
        &egress_rule("r", "\"s\""),
    ))
}

#[test]
fn egress_check_egress_needs_version2() {
    let src = egress_file(&dest_set("s", SET_BODY), &egress_rule("r", "\"s\""))
        .replace("version = 2", "version = 1");
    assert_eq!(check_errors(&src), vec![CheckError::EgressNeedsVersion2]);
}

#[test]
fn egress_in_a_version_1_file_is_rejected() {
    let src = egress_file(&dest_set("s", SET_BODY), &egress_rule("r", "\"s\""))
        .replace("version = 2", "version = 1");
    assert!(check_errors(&src).contains(&CheckError::EgressNeedsVersion2));
}

#[test]
fn egress_check_duplicate_dest_set_id() {
    let sets = dest_set("s", SET_BODY) + &dest_set("s", SET_BODY);
    assert_eq!(
        check_errors(&egress_file(&sets, &egress_rule("r", "\"s\""))),
        vec![CheckError::DuplicateDestSetId("s".into())]
    );
}

#[test]
fn egress_check_duplicate_egress_id() {
    let rules = egress_rule("r", "\"s\"") + &egress_rule("r", "\"s\"");
    assert_eq!(
        check_errors(&egress_file(&dest_set("s", SET_BODY), &rules)),
        vec![CheckError::DuplicateEgressId("r".into())]
    );
}

#[test]
fn egress_check_too_many_egress_rules() {
    let rules: String = (0..9)
        .map(|i| egress_rule(&format!("r{i}"), "\"s\""))
        .collect();
    assert_eq!(
        check_errors(&egress_file(&dest_set("s", SET_BODY), &rules)),
        vec![CheckError::TooManyEgressRules { max: 8 }]
    );
}

#[test]
fn egress_check_too_many_dest_sets() {
    let sets: String = (0..9)
        .map(|i| dest_set(&format!("s{i}"), SET_BODY))
        .collect();
    assert_eq!(
        check_errors(&egress_file(&sets, &egress_rule("r", "\"s0\""))),
        vec![CheckError::TooManyDestSets { max: 8 }]
    );
}

#[test]
fn egress_check_too_many_names() {
    let names: Vec<String> = (0..17).map(|i| format!("\"h{i}.test\"")).collect();
    let body = format!("names = [{}]\nports = [443]", names.join(", "));
    assert_eq!(
        one_set_errors(&body),
        vec![CheckError::TooManyNames {
            set: "s".into(),
            max: 16
        }]
    );
}

#[test]
fn egress_check_too_many_cidrs() {
    let cidrs: Vec<String> = (0..5).map(|i| format!("\"10.0.{i}.0/24\"")).collect();
    let body = format!("cidrs = [{}]\nports = [443]", cidrs.join(", "));
    assert_eq!(
        one_set_errors(&body),
        vec![CheckError::TooManyCidrs {
            set: "s".into(),
            max: 4
        }]
    );
}

#[test]
fn egress_check_too_many_ports() {
    assert_eq!(
        one_set_errors("names = [\"pypi.org\"]\nports = [1, 2, 3, 4, 5]"),
        vec![CheckError::TooManyPorts {
            set: "s".into(),
            max: 4
        }]
    );
}

#[test]
fn egress_check_empty_ports() {
    assert_eq!(
        one_set_errors("names = [\"pypi.org\"]"),
        vec![CheckError::EmptyPorts { set: "s".into() }]
    );
}

#[test]
fn egress_check_ports_and_any_port() {
    assert_eq!(
        one_set_errors("names = [\"pypi.org\"]\nports = [443]\nany_port = true"),
        vec![CheckError::PortsAndAnyPort { set: "s".into() }]
    );
}

#[test]
fn egress_check_bad_port() {
    // Fifth-round ruling, W4 item 2: port 0 is a `check` error.
    assert_eq!(
        one_set_errors("names = [\"pypi.org\"]\nports = [443, 0]"),
        vec![CheckError::BadPort { set: "s".into() }]
    );
}

#[test]
fn egress_check_empty_dest_set() {
    assert_eq!(
        one_set_errors("ports = [443]"),
        vec![CheckError::EmptyDestSet { set: "s".into() }]
    );
}

#[test]
fn egress_check_bad_cidr() {
    // The last two have host bits set (fifth-round ruling, W4 item 3).
    for cidr in [
        "10.0.0.0",
        "10.0.0.0/33",
        "::1/129",
        "example.org/8",
        "10.0.0.0/x",
        "10.0.0.0/-1",
        "127.0.0.1/8",
        "2001:db8::1/32",
    ] {
        assert_eq!(
            one_set_errors(&format!("cidrs = [\"{cidr}\"]\nports = [443]")),
            vec![CheckError::BadCidr {
                set: "s".into(),
                cidr: cidr.into()
            }],
            "{cidr}"
        );
    }
}

#[test]
fn egress_check_bad_name() {
    let long = format!("{}.test", vec!["a".repeat(60); 5].join("."));
    let label = format!("{}.test", "a".repeat(64));
    for (name, why) in [
        ("", "empty"),
        (long.as_str(), "longer than 253 bytes"),
        (label.as_str(), "a label is longer than 63 bytes"),
        ("pÿpi.org", "not ASCII"),
        (
            "*.githubusercontent.com",
            "wildcards are not supported; a name is matched exactly",
        ),
        (".pypi.org", "empty label"),
        ("a..b", "empty label"),
        ("pypi.org.", "trailing dot"),
    ] {
        assert_eq!(
            one_set_errors(&format!("names = [\"{name}\"]\nports = [443]")),
            vec![CheckError::BadName {
                set: "s".into(),
                name: name.into(),
                why
            }],
            "{name:?}"
        );
    }
}

#[test]
fn egress_check_dangling_dest_set() {
    assert_eq!(
        check_errors(&egress_file(
            &dest_set("s", SET_BODY),
            &egress_rule("r", "\"s\", \"nope\"")
        )),
        vec![CheckError::DanglingDestSet {
            rule: "r".into(),
            set: "nope".into()
        }]
    );
}

#[test]
fn egress_check_empty_egress_tags() {
    let rule = "[[egress]]\nid = \"r\"\ntags = []\nallow = [\"s\"]\n";
    assert_eq!(
        check_errors(&egress_file(&dest_set("s", SET_BODY), rule)),
        vec![CheckError::EmptyEgressTags { rule: "r".into() }]
    );
}

#[test]
fn egress_check_empty_egress_allow() {
    assert_eq!(
        check_errors(&egress_file(
            &dest_set("s", SET_BODY),
            &egress_rule("r", "")
        )),
        vec![CheckError::EmptyEgressAllow { rule: "r".into() }]
    );
}

#[test]
fn egress_check_egress_enforce_unavailable() {
    let rule = egress_rule("r", "\"s\"") + "mode = \"enforce\"\n";
    let errs = check_errors(&egress_file(&dest_set("s", SET_BODY), &rule));
    assert_eq!(
        errs,
        vec![CheckError::EgressEnforceUnavailable { rule: "r".into() }]
    );
    let msg = errs[0].to_string();
    assert!(msg.contains("K-EG-1") && msg.contains("K-EG-2"), "{msg}");
}

#[test]
fn unknown_key_in_dest_set_is_a_parse_error() {
    let src = egress_file(
        &dest_set("s", "names = [\"pypi.org\"]\nportz = [443]"),
        &egress_rule("r", "\"s\""),
    );
    assert!(parse(&src).is_err());
}

#[test]
fn any_port_set_checks_clean() {
    let src = egress_file(
        &dest_set("s", "cidrs = [\"127.0.0.0/8\"]\nany_port = true"),
        &egress_rule("r", "\"s\""),
    );
    assert_eq!(check(&parse_ok(&src)), Ok(vec![]));
}

#[test]
fn uppercase_name_checks_clean() {
    let src = egress_file(
        &dest_set("s", "names = [\"PyPI.org\"]\nports = [443]"),
        &egress_rule("r", "\"s\""),
    );
    assert_eq!(check(&parse_ok(&src)), Ok(vec![]));
}

// W4 Task 12: `compile_egress` and `evaluate_egress`.

use trueroot_common::SessionRef;
use trueroot_common::net::{
    DnsHashKey, DnsKey, DnsVal, SET_PORTS_ANY, dns_name_hash, grade, in_scope, reason, v4_mapped,
    verdict,
};
use trueroot_policy::{
    CompiledEgress, EgressDecision, EgressQuery, compile_egress, evaluate_egress,
};

const KEY: DnsHashKey = DnsHashKey { k0: 1, k1: 2 };

fn egress_ok(src: &str, key: &DnsHashKey) -> CompiledEgress {
    compile_egress(&parse_ok(src), key).unwrap_or_else(|e| panic!("compile_egress: {e}\n{src}"))
}

#[test]
fn compile_egress_hashes_the_wire_form() {
    let src = egress_file(
        &dest_set("s", "names = [\"PyPI.org\"]\nports = [443]"),
        &egress_rule("r", "\"s\""),
    );
    let e = egress_ok(&src, &KEY);
    assert_eq!(e.sets[0].names[0], dns_name_hash(&KEY, b"\x04pypi\x03org"));
    assert_eq!(e.sets[0].n_names, 1);
}

#[test]
fn compile_egress_is_stable_for_a_fixed_key() {
    let s1 = dest_set(
        "s1",
        "names = [\"a.test\"]\ncidrs = [\"10.0.0.0/8\"]\nports = [443]",
    );
    let s2 = dest_set("s2", "names = [\"b.test\"]\nany_port = true");
    let r1 = egress_rule("r1", "\"s1\"");
    let r2 = egress_rule("r2", "\"s2\", \"s1\"");
    let a = egress_ok(&egress_file(&(s1.clone() + &s2), &(r1.clone() + &r2)), &KEY);
    let b = egress_ok(&egress_file(&(s2 + &s1), &(r2 + &r1)), &KEY);
    assert_eq!(a, b);

    let other = egress_ok(
        &egress_file(
            &(dest_set(
                "s1",
                "names = [\"a.test\"]\ncidrs = [\"10.0.0.0/8\"]\nports = [443]",
            ) + &dest_set("s2", "names = [\"b.test\"]\nany_port = true")),
            &(egress_rule("r1", "\"s1\"") + &egress_rule("r2", "\"s2\", \"s1\"")),
        ),
        &DnsHashKey { k0: 3, k1: 4 },
    );
    assert_ne!(other.sets[0].names, a.sets[0].names);
    let no_names = |mut e: CompiledEgress| {
        e.sets.iter_mut().for_each(|s| s.names = [0; 16]);
        e
    };
    assert_eq!(no_names(other), no_names(a));
}

#[test]
fn compile_egress_maps_cidrs() {
    let src = egress_file(
        &dest_set(
            "s",
            "cidrs = [\"127.0.0.0/8\", \"::1/128\", \"10.1.2.3/32\"]\nports = [443]",
        ),
        &egress_rule("r", "\"s\""),
    );
    let set = egress_ok(&src, &KEY).sets[0];
    assert_eq!(set.n_cidrs, 3);
    let mut m8 = [0xff; 16];
    m8[13..].fill(0);
    assert_eq!(set.cidrs[0].addr, v4_mapped([127, 0, 0, 0]));
    assert_eq!(set.cidrs[0].mask, m8);
    let mut v6_one = [0; 16];
    v6_one[15] = 1;
    assert_eq!(set.cidrs[1].addr, v6_one);
    assert_eq!(set.cidrs[1].mask, [0xff; 16]);
    assert_eq!(set.cidrs[2].addr, v4_mapped([10, 1, 2, 3]));
    assert_eq!(set.cidrs[2].mask, [0xff; 16]);
}

#[test]
fn compile_egress_ports() {
    let src = egress_file(
        &(dest_set("a", "names = [\"a.test\"]\nports = [443, 80]")
            + &dest_set("b", "names = [\"b.test\"]\nany_port = true")),
        &egress_rule("r", "\"a\", \"b\""),
    );
    let e = egress_ok(&src, &KEY);
    assert_eq!(e.sets[0].n_ports, 2);
    assert_eq!(e.sets[0].ports, [443, 80, 0, 0]);
    assert_eq!(e.sets[1].n_ports, SET_PORTS_ANY);
    assert_eq!(e.sets[1].ports, [0; 4]);
}

#[test]
fn compile_egress_indices() {
    let src = egress_file(
        &(dest_set("m", SET_BODY) + &dest_set("q", SET_BODY) + &dest_set("z", SET_BODY)),
        &(egress_rule("b", "\"z\", \"m\"") + &egress_rule("a", "\"q\"")),
    );
    let e = egress_ok(&src, &KEY);
    assert_eq!(e.rule_ids, ["a", "b"]);
    assert_eq!(e.set_ids, ["m", "q", "z"]);
    assert_eq!(e.rules[0].rule_idx, 0);
    assert_eq!(e.rules[1].rule_idx, 1);
    assert_eq!(e.rules[0].set_mask, 0b010);
    assert_eq!(e.rules[1].set_mask, 0b101);
    assert_eq!(e.rules[1].tag_mask, tags::PKG_INSTALL);
}

#[test]
fn compile_egress_refuses_a_zero_key_with_names() {
    let src = egress_file(&dest_set("s", SET_BODY), &egress_rule("r", "\"s\""));
    assert_eq!(
        compile_egress(&parse_ok(&src), &DnsHashKey { k0: 0, k1: 0 }),
        Err(PolicyError::EgressHashKeyUnset)
    );
}

#[test]
fn compile_egress_accepts_a_zero_key_without_names() {
    let src = egress_file(
        &dest_set("s", "cidrs = [\"10.0.0.0/8\"]\nports = [443]"),
        &egress_rule("r", "\"s\""),
    );
    let e = egress_ok(&src, &DnsHashKey { k0: 0, k1: 0 });
    assert_eq!(e.sets.len(), 1);
}

#[test]
fn compile_egress_refuses_a_file_that_fails_check() {
    let src = egress_file(
        &dest_set("s", "names = [\"a.test\"]"),
        &egress_rule("r", "\"s\""),
    );
    assert!(matches!(
        compile_egress(&parse_ok(&src), &KEY),
        Err(PolicyError::Check(_))
    ));
}

#[test]
fn compile_leaves_egress_empty() {
    let c = compile(&parse_ok(EGRESS_OK), &FakeResolver::default()).expect("compile");
    assert_eq!(c.egress, CompiledEgress::default());
}

/// Rule `r1` on PKG_INSTALL allows `A` (a.test, 10.0.0.0/8, 443) and `B`
/// (b.test, 8443); rule `r0` on AGENT allows `L` (127.0.0.0/8, any port).
const RESOLVERS: [[u8; 16]; 1] = [v4_mapped([192, 0, 2, 53])];

const EVAL_POLICY: &str = r#"
version = 2
[[dest_set]]
id = "A"
names = ["a.test"]
cidrs = ["10.0.0.0/8"]
ports = [443]
[[dest_set]]
id = "B"
names = ["b.test"]
ports = [8443]
[[dest_set]]
id = "L"
cidrs = ["127.0.0.0/8"]
any_port = true
[[egress]]
id = "r1"
tags = ["PKG_INSTALL"]
allow = ["A", "B"]
[[egress]]
id = "r0"
tags = ["AGENT"]
allow = ["L"]
"#;

const NO_SESSION: SessionRef = SessionRef {
    root_tgid: 0,
    _pad: 0,
    root_start_ns: 0,
};

#[test]
fn evaluate_egress_cases() {
    let e = egress_ok(EVAL_POLICY, &KEY);
    let a_hash = dns_name_hash(&KEY, b"\x01a\x04test");
    let resolver = RESOLVERS[0];
    let learned_addr = v4_mapped([192, 0, 2, 10]);
    let expired_addr = v4_mapped([192, 0, 2, 11]);
    let never_addr = v4_mapped([192, 0, 2, 12]);
    let net10 = v4_mapped([10, 9, 9, 9]);
    let lo = v4_mapped([127, 0, 0, 1]);
    let s = |t: u32| SessionRef {
        root_tgid: t,
        _pad: 0,
        root_start_ns: u64::from(t) * 1000,
    };
    let zero = SessionRef {
        root_tgid: 0,
        _pad: 0,
        root_start_ns: 0,
    };
    let q = |tags: u32, daddr: [u8; 16], dport: u16| EgressQuery {
        tags,
        tgid: 100,
        sessions: [s(1), zero],
        scope: 0,
        daddr,
        dport,
        now_ns: 1_000,
        dns_live: true,
        resolvers: &RESOLVERS,
    };
    // The learned row for `learned_addr`, asked by `q_tgid` from `q_session`.
    let row = |q_tgid: u32, q_session: SessionRef| {
        move |k: &DnsKey| {
            let v = DnsVal {
                expires_ns: 2_000,
                q_tgid,
                q_tags: 0,
                q_session,
            };
            if k.name_hash != a_hash {
                None
            } else if k.addr == learned_addr {
                Some(v)
            } else if k.addr == expired_addr {
                Some(DnsVal {
                    expires_ns: 500,
                    ..v
                })
            } else {
                None
            }
        }
    };
    let own = row(100, zero);
    let (same, other, zero_s) = (row(7, s(1)), row(7, s(2)), row(7, zero));
    let pkg = tags::PKG_INSTALL;
    let deny = |r: u8| EgressDecision {
        verdict: verdict::WOULD_DENY,
        reason: r,
        rule_idx: 1,
        ..EgressDecision::default()
    };
    let allowed = |rule_idx: u32| EgressDecision {
        verdict: verdict::ALLOWED,
        rule_idx,
        ..EgressDecision::default()
    };
    let by_name = |g: u8| EgressDecision {
        grade: g,
        name_hash: a_hash,
        ..allowed(1)
    };
    let no_dns = |mut q: EgressQuery<'static>| {
        q.dns_live = false;
        q
    };
    let with_sessions = |mut q: EgressQuery<'static>, sessions| {
        q.sessions = sessions;
        q
    };
    type Learned<'a> = &'a dyn Fn(&DnsKey) -> Option<DnsVal>;
    let cases: Vec<(u32, EgressQuery, Learned, EgressDecision)> = vec![
        (
            1,
            q(tags::PKG_MANAGER, net10, 443),
            &own,
            EgressDecision::default(),
        ),
        (2, q(pkg, resolver, 53), &own, allowed(1)),
        (3, q(pkg, resolver, 443), &own, deny(reason::NEVER_LEARNED)),
        (4, q(pkg, net10, 443), &own, allowed(1)),
        (5, q(pkg, net10, 8443), &own, deny(reason::PORT)),
        (
            6,
            q(pkg, learned_addr, 443),
            &own,
            by_name(grade::OWN_SOCKET),
        ),
        (7, q(pkg, learned_addr, 8443), &own, deny(reason::PORT)),
        (8, q(pkg, expired_addr, 443), &own, deny(reason::EXPIRED)),
        (
            9,
            q(pkg, never_addr, 443),
            &own,
            deny(reason::NEVER_LEARNED),
        ),
        (10, q(tags::AGENT, lo, 5000), &own, allowed(0)),
        (11, q(tags::AGENT | pkg, lo, 5000), &own, allowed(0)),
        (12, no_dns(q(pkg, net10, 443)), &own, allowed(1)),
        (
            13,
            no_dns(q(pkg, never_addr, 443)),
            &own,
            deny(reason::DNS_UNAVAILABLE),
        ),
        // From Task 9's record: with DNS learning down, an unexpired
        // learned row still allows...
        (
            14,
            no_dns(q(pkg, learned_addr, 443)),
            &own,
            by_name(grade::OWN_SOCKET),
        ),
        // ...and a CIDR on the wrong port reports DNS_UNAVAILABLE.
        (
            15,
            no_dns(q(pkg, net10, 8443)),
            &own,
            deny(reason::DNS_UNAVAILABLE),
        ),
        (
            16,
            q(pkg, learned_addr, 443),
            &own,
            by_name(grade::OWN_SOCKET),
        ),
        (
            17,
            q(pkg, learned_addr, 443),
            &same,
            by_name(grade::OWN_SOCKET),
        ),
        (
            18,
            q(pkg, learned_addr, 443),
            &other,
            by_name(grade::HOST_WIDE),
        ),
        // From Task 9's record: a zero session is no session.
        (
            19,
            q(pkg, learned_addr, 443),
            &zero_s,
            by_name(grade::HOST_WIDE),
        ),
        (
            20,
            with_sessions(q(pkg, learned_addr, 443), [s(1), s(3)]),
            &zero_s,
            by_name(grade::HOST_WIDE),
        ),
    ];
    for (n, query, learned, want) in cases {
        assert_eq!(evaluate_egress(&e, &query, learned), want, "row {n}");
    }
}

/// A network namespace reads its own rows, then the host's. The host reads
/// its own only.
#[test]
fn a_learned_row_counts_in_its_namespace() {
    let e = egress_ok(EVAL_POLICY, &KEY);
    let hash = dns_name_hash(&KEY, b"\x01a\x04test");
    let reason_in = |scope: u32, rows: &[(u32, u64)]| {
        let q = EgressQuery {
            tags: tags::PKG_INSTALL,
            tgid: 100,
            sessions: [NO_SESSION; 2],
            scope,
            daddr: v4_mapped([192, 0, 2, 10]),
            dport: 443,
            now_ns: 1_000,
            dns_live: true,
            resolvers: &[],
        };
        let learned = |k: &DnsKey| {
            let of = |s: u32| k.name_hash == in_scope(hash, s);
            let row = rows.iter().find(|(s, _)| of(*s))?;
            Some(DnsVal {
                expires_ns: row.1,
                q_tgid: 1,
                q_tags: 0,
                q_session: NO_SESSION,
            })
        };
        let d = evaluate_egress(&e, &q, &learned);
        if d.verdict == verdict::ALLOWED {
            assert_eq!(d.name_hash, hash, "the plain hash");
        }
        (d.verdict == verdict::WOULD_DENY).then_some(d.reason)
    };
    let (live, old) = (2_000, 500);
    assert_eq!(reason_in(0, &[(0, live)]), None);
    assert_eq!(reason_in(0, &[(5, live)]), Some(reason::NEVER_LEARNED));
    assert_eq!(reason_in(5, &[(5, live)]), None);
    assert_eq!(reason_in(5, &[(6, live)]), Some(reason::NEVER_LEARNED));
    assert_eq!(reason_in(5, &[(0, live)]), None);
    assert_eq!(reason_in(5, &[(5, old), (0, live)]), None);
    assert_eq!(reason_in(5, &[(5, old), (0, old)]), Some(reason::EXPIRED));
    assert_eq!(reason_in(5, &[(5, old)]), Some(reason::EXPIRED));
}

// W4 Task 13b: the shipped `PKG_INSTALL` egress audit rule compiles.
#[test]
fn shipped_egress_compiles() {
    let e = egress_ok(SHIPPED, &KEY);
    // Rules are sorted by id: `handoff-egress` (loopback only), then
    // `pkg-install-egress`.
    assert_eq!(e.rule_ids, ["handoff-egress", "pkg-install-egress"]);
    let lo = e.set_ids.iter().position(|s| s == "loopback").unwrap();
    assert_eq!(e.rules[0].tag_mask, tags::HANDOFF);
    assert_eq!(e.rules[0].set_mask, 1 << lo);
    assert_eq!(e.rules[1].tag_mask, tags::PKG_INSTALL);
    assert_eq!(e.rules[1].set_mask, 0b11);
    assert_eq!(e.sets.len(), 2);
    assert_eq!(e.sets[lo].n_ports, SET_PORTS_ANY);
    // A connect to 0.0.0.0 or :: goes to loopback, and the hook sees it
    // before the kernel puts that address in.
    let q = |daddr| EgressQuery {
        tags: tags::PKG_INSTALL,
        tgid: 100,
        sessions: [NO_SESSION; 2],
        scope: 0,
        daddr,
        dport: 8080,
        now_ns: 1_000,
        dns_live: true,
        resolvers: &[],
    };
    for (daddr, want) in [
        (v4_mapped([127, 0, 0, 1]), verdict::ALLOWED),
        (v4_mapped([0, 0, 0, 0]), verdict::ALLOWED),
        ([0; 16], verdict::ALLOWED),
        (v4_mapped([0, 0, 0, 1]), verdict::WOULD_DENY),
    ] {
        let d = evaluate_egress(&e, &q(daddr), &|_| None);
        assert_eq!(d.verdict, want, "{daddr:?}");
    }
}

// ---------------------------------------------------------------- [web]
// Web-runtime slice 2 (design 2026-12-04 §5.7): `[web] roots` and the
// `@web/` prefix, which expands once per root as `~/` does per home.

/// `NameKey.name` for `name`.
fn name_bytes(name: &str) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..name.len()].copy_from_slice(name.as_bytes());
    b
}

fn web_policy(roots: &str, paths: &str, exclude: &str) -> String {
    format!(
        "version = 2\n[web]\nroots = [{roots}]\n\n[[object_class]]\nid = \"app\"\n\
         hooks = [\"file_open\"]\npaths = [{paths}]\nexclude = [{exclude}]\n\n\
         [[rule]]\nid = \"app.spawn\"\nobject_class = \"app\"\ntags = [\"WEB_SPAWN\"]\n\
         action = \"deny\"\n"
    )
}

#[test]
fn web_paths_expand_once_per_root() {
    let src = web_policy(
        "\"/srv/a\", \"/srv/b/\"",
        "\"@web/.env\", \"@web/config/*.php\"",
        "",
    );
    let r = FakeResolver::default()
        .path("/srv/a/.env", &[ik(1)])
        .path("/srv/b/.env", &[ik(2)])
        .path("/srv/a/config/*.php", &[ik(3)])
        .path("/srv/b/config/*.php", &[ik(4)]);
    let c = compile(&parse_ok(&src), &r).unwrap();
    let cls = class_for(&c, "app");
    for i in 1..=4 {
        assert_eq!(obj_class_of(&c, ik(i)), Some(cls), "ik({i})");
    }
}

/// `@web/../x` names `x` in each root's parent, where WordPress may keep
/// `wp-config.php`; a root of `/` has no parent and gives nothing, and no
/// root gives a `//`.
#[test]
fn web_parent_form_and_slash_root() {
    let src = web_policy(
        "\"/\", \"/srv/www/html\"",
        "\"@web/.env\", \"@web/../wp-config.php\"",
        "",
    );
    let r = FakeResolver::default()
        .path("/.env", &[ik(1)])
        .path("/srv/www/html/.env", &[ik(2)])
        .path("/srv/www/wp-config.php", &[ik(3)])
        .path("//.env", &[ik(8)])
        .path("/wp-config.php", &[ik(9)]);
    let c = compile(&parse_ok(&src), &r).unwrap();
    let cls = class_for(&c, "app");
    for i in 1..=3 {
        assert_eq!(obj_class_of(&c, ik(i)), Some(cls), "ik({i})");
    }
    for i in [8, 9] {
        assert_eq!(obj_class_of(&c, ik(i)), None, "ik({i})");
    }
}

/// A doubled slash after `@web/` gives one slash, not `root//x`.
#[test]
fn web_paths_never_double_a_slash() {
    assert_eq!(
        expand_web("@web//.env", &["/srv/www/".to_string(), "/".to_string()]),
        ["/srv/www/.env", "/.env"]
    );
    assert_eq!(
        expand_web("@web/..//wp-config.php", &["/srv/www".to_string()]),
        ["/srv/wp-config.php"]
    );
}

/// On a real tree: present files are objects, an `@web/` exclude is
/// expanded too, and a plain name that does not exist is guarded by name
/// in the root (and, for the parent form, in its parent).
#[test]
fn web_paths_on_the_filesystem() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("site");
    std::fs::create_dir(&root).unwrap();
    for f in [".env", "keep.php", "skip.php"] {
        std::fs::write(root.join(f), "x\n").unwrap();
    }
    let src = web_policy(
        &format!("{:?}", root.display().to_string()),
        "\"@web/.env\", \"@web/*.php\", \"@web/db.inc\", \"@web/../wp-config.php\"",
        "\"@web/skip.php\"",
    );
    let c = compile(&parse_ok(&src), &FsResolver::new(vec![]).unwrap()).unwrap();
    let cls = class_for(&c, "app");
    let key = |p: &Path| fsid::inode_key_for(p).unwrap();
    for f in [".env", "keep.php"] {
        assert_eq!(obj_class_of(&c, key(&root.join(f))), Some(cls), "{f}");
    }
    assert_ne!(
        obj_class_of(&c, key(&root.join("skip.php"))),
        Some(cls),
        "an @web/ exclude is not applied"
    );
    for (dir, name) in [(root.as_path(), "db.inc"), (tmp.path(), "wp-config.php")] {
        let d = key(dir);
        assert!(
            c.named
                .iter()
                .any(|(k, id)| k.dir == d && k.name == name_bytes(name) && *id == cls),
            "{name} in {} is not guarded by name: {:?}",
            dir.display(),
            c.named
        );
    }
}

#[test]
fn web_paths_without_roots_give_an_empty_class() {
    let src = "version = 2\n[[object_class]]\nid = \"app\"\nhooks = [\"file_open\"]\n\
               paths = [\"@web/.env\"]\n";
    let c = compile(&parse_ok(src), &FakeResolver::default()).unwrap();
    assert_eq!(
        c.warnings,
        vec![Warning::EmptyClass {
            class: "app".into()
        }]
    );
}

#[test]
fn web_in_v1_rejected() {
    let errs = check_errors("version = 1\n[web]\nroots = [\"/var/www/html\"]\n");
    assert_eq!(errs, vec![CheckError::WebNeedsVersion2]);
    assert_eq!(errs[0].to_string(), "[web] needs policy version 2");
}

/// A root is absolute, with no `.`, `..` or empty component, so that an
/// expansion can never hold `//` or climb out of the root.
#[test]
fn web_roots_are_checked() {
    for bad in [
        "srv/www",
        "",
        "/srv//www",
        "/srv/./www",
        "/srv/../etc",
        "~/www",
    ] {
        let errs = check_errors(&format!("version = 2\n[web]\nroots = [{bad:?}]\n"));
        assert!(
            matches!(&errs[..], [CheckError::WebRootInvalid { root, .. }] if root == bad),
            "{bad:?}: {errs:?}"
        );
    }
    for good in [
        "/",
        "/var/www/html",
        "/var/www/html/",
        "/var/www/vhosts/*/httpdocs",
    ] {
        let p = parse_ok(&format!("version = 2\n[web]\nroots = [{good:?}]\n"));
        assert_eq!(check(&p), Ok(vec![]), "{good:?}");
    }
}

/// `@web/` is an anchored prefix like `~/`; anything else that does not
/// start with `/` is still relative.
#[test]
fn web_prefix_is_anchored_and_nothing_else_is() {
    let p = parse_ok(&web_policy(
        "\"/srv\"",
        "\"@web/.env\"",
        "\"@web/vendor/**\"",
    ));
    assert_eq!(check(&p), Ok(vec![]));
    for bad in ["@web", "@webroot/.env", "@home/.env"] {
        let errs = check_errors(&web_policy("\"/srv\"", &format!("{bad:?}"), ""));
        assert!(
            matches!(&errs[..], [CheckError::RelativePath { pattern, .. }] if pattern == bad),
            "{bad:?}: {errs:?}"
        );
    }
}

// ------------------------------------------------- shipped web rules
// Web-runtime slice 2 (design 2026-12-04 §5.3, §5.7), audit only.

/// The shipped policy with `[web] roots` set to `roots`.
fn shipped_with_roots(roots: &str) -> String {
    const LINE: &str = "roots = [\"/var/www/html\"]";
    assert!(
        SHIPPED.contains(LINE),
        "the shipped [web] roots line changed"
    );
    SHIPPED.replace(LINE, &format!("roots = [{roots}]"))
}

/// Every `.web` rule matches the runtime and what it runs, in audit (owner
/// ruling D1, 2026-12-09: audit now); a process with neither web tag is not
/// matched by it. A `WEB_SPAWN_ONLY` rule does not match the runtime. In `cred.system`
/// only `unix_chkpwd` is excepted (a PHP app's PAM check); every other
/// class excepts nothing, since deploys run outside the web lineage (owner
/// ruling Q3, 2026-12-04).
#[test]
fn shipped_web_rules_match_both_web_tags_in_audit() {
    let p = parse_ok(SHIPPED);
    let c = compile(&p, &FakeResolver::default()).unwrap();
    for class in WEB_RULED {
        let id = format!("{class}.web");
        let r = p.rule.iter().find(|r| r.id == id).expect(&id);
        assert_eq!((r.action, r.mode), (Action::Deny, Mode::Audit), "{id}");
        let openers: &[&str] = if *class == "cred.system" {
            &["unix_chkpwd"]
        } else {
            &[]
        };
        assert_eq!(r.except_openers, openers, "{id}");
        let cls = class_for(&c, class);
        for t in [tags::WEB_SPAWN, tags::WEB_RUNTIME | tags::WEB_SPAWN] {
            assert_eq!(
                evaluate(&c, cls, t, ik(99)),
                Decision::Deny {
                    rule: rule_for(&c, &id),
                    mode: Mode::Audit,
                },
                "{id} tags {t:#x}"
            );
        }
        let runtime = evaluate(&c, cls, tags::WEB_RUNTIME, ik(99));
        if WEB_SPAWN_ONLY.contains(&id.as_str()) {
            assert_eq!(runtime, Decision::NoMatch, "{id}: the runtime alone");
        } else {
            assert_eq!(
                runtime,
                Decision::Deny {
                    rule: rule_for(&c, &id),
                    mode: Mode::Audit,
                },
                "{id}: the runtime alone"
            );
        }
        assert_eq!(
            evaluate(&c, cls, tags::PKG_MANAGER, ik(99)),
            Decision::NoMatch,
            "{id}"
        );
    }
}

/// `persist.php`: the PHP configuration trees (Unit 42's
/// `auto_prepend_file` edit) and `/usr/lib/php/`, where it hid the shell,
/// for writes and names, by an agent, an install or a web lineage.
#[test]
fn shipped_persist_php_guards_php_config() {
    let r = FakeResolver::default()
        .dir("/etc/php/", &[ik(1)])
        .dir("/opt/plesk/php/", &[ik(2)])
        .dir("/usr/lib/php/", &[ik(3)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "persist.php");
    for (k, depth, dir) in [
        (ik(1), TREE_DEPTH, "/etc/php/**"),
        (ik(2), TREE_DEPTH, "/opt/plesk/php/**"),
        (ik(3), 1, "/usr/lib/php/"),
    ] {
        assert!(
            c.dir_class.contains(&(k, dc(cls, depth))),
            "{dir} not in persist.php: {:?}",
            c.dir_class
        );
    }
    for (t, rule) in [
        (tags::AGENT, "persist.php.agent"),
        (tags::PKG_INSTALL, "persist.php.install"),
        (tags::ORPHAN_OF, "persist.php.install"),
        (tags::WEB_SPAWN, "persist.php.web"),
    ] {
        assert_eq!(
            evaluate(&c, cls, t, ik(99)),
            Decision::Deny {
                rule: rule_for(&c, rule),
                mode: Mode::Audit,
            },
            "{rule}"
        );
    }
}

/// `web.appcfg`: a root's app config, present or not, is guarded against
/// what the runtime runs and not against the runtime, which includes its
/// own config (design §5.7).
#[test]
fn shipped_web_appcfg_guards_spawn_reads_not_the_runtime() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("html");
    std::fs::create_dir(&root).unwrap();
    let env = root.join(".env");
    std::fs::write(&env, "DB_PASSWORD=x\n").unwrap();
    let src = shipped_with_roots(&format!("{:?}", root.display().to_string()));
    let c = compile(&parse_ok(&src), &FsResolver::new(vec![]).unwrap()).unwrap();
    let cls = class_for(&c, "web.appcfg");
    assert_eq!(
        obj_class_of(&c, fsid::inode_key_for(&env).unwrap()),
        Some(cls)
    );
    let dir = fsid::inode_key_for(&root).unwrap();
    let up = fsid::inode_key_for(tmp.path()).unwrap();
    for (d, name) in [
        (dir, "wp-config.php"),
        (dir, "db.inc"),
        (up, "wp-config.php"),
    ] {
        assert!(
            c.named
                .iter()
                .any(|(k, id)| k.dir == d && k.name == name_bytes(name) && *id == cls),
            "absent {name} is not guarded by name: {:?}",
            c.named
        );
    }
    assert_eq!(
        evaluate(&c, cls, tags::WEB_RUNTIME, ik(99)),
        Decision::NoMatch
    );
    assert_eq!(
        evaluate(&c, cls, tags::WEB_RUNTIME | tags::WEB_SPAWN, ik(99)),
        Decision::Deny {
            rule: rule_for(&c, "web.appcfg.spawn"),
            mode: Mode::Audit,
        }
    );
    let hooks = parse_ok(&src)
        .object_class
        .iter()
        .find(|c| c.id == "web.appcfg")
        .unwrap()
        .hook_set();
    for h in [
        Hook::FileOpen,
        Hook::InodeCreate,
        Hook::InodeRename,
        Hook::InodeLink,
    ] {
        assert!(hooks.contains(&h), "web.appcfg lacks {h:?}");
    }
}

/// The slice 4 globs (owner ruling Q-A (b), 2026-12-09), in `web.appcfg`.
const WEB_APPCFG_GLOBS: [&str; 4] = [
    "\"@web/.env.*\",",
    "\"@web/../config/database*.yml\",",
    "\"@web/../config/master*.key\",",
    "\"@web/WEB-INF/classes/application*.yml\",",
];

/// `src` without the [`WEB_APPCFG_GLOBS`] lines.
fn without_appcfg_globs(src: &str) -> String {
    src.lines()
        .filter(|l| !WEB_APPCFG_GLOBS.contains(&l.trim()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Web-runtime slice 4, owner ruling Q-A (b): Symfony and Node `.env.*`,
/// Rails `config/database*.yml` and `config/master*.key` (the app root is
/// the web root's parent) and Spring `application*.yml` are guarded when
/// they exist at apply; a neighbour they do not name is not.
#[test]
fn shipped_web_appcfg_globs_guard_existing_framework_config() {
    let tmp = tempfile::tempdir().unwrap();
    let site = tmp.path().join("site");
    let root = site.join("public");
    std::fs::create_dir_all(root.join("WEB-INF/classes")).unwrap();
    std::fs::create_dir_all(site.join("config")).unwrap();
    let guarded = [
        root.join(".env.local"),
        root.join(".env.production"),
        site.join("config/database.yml"),
        site.join("config/master.key"),
        root.join("WEB-INF/classes/application.yml"),
        root.join("WEB-INF/classes/application-prod.yml"),
    ];
    let other = [site.join("config/storage.yml"), root.join("index.php")];
    for f in guarded.iter().chain(&other) {
        std::fs::write(f, "x\n").unwrap();
    }
    let src = shipped_with_roots(&format!("{:?}", root.display().to_string()));
    let c = compile(&parse_ok(&src), &FsResolver::new(vec![]).unwrap()).unwrap();
    let cls = class_for(&c, "web.appcfg");
    for f in &guarded {
        assert_eq!(
            obj_class_of(&c, fsid::inode_key_for(f).unwrap()),
            Some(cls),
            "{} is not guarded",
            f.display()
        );
    }
    for f in &other {
        assert_eq!(
            obj_class_of(&c, fsid::inode_key_for(f).unwrap()),
            None,
            "{} is guarded",
            f.display()
        );
    }
}

/// The slice 4 globs take no `NAMED` row and no absent-name slot: on the
/// G-26 worst case (9 homes with an empty `~/.aws`, plus a web home whose
/// root has every layout's directory, the Rails `config` beside it and no
/// config file), `NAMED` is the same with and without them and still fits.
#[test]
fn web_appcfg_globs_take_no_named_rows() {
    const NAMED: usize = trueroot_common::NAMED_MAX;
    for line in WEB_APPCFG_GLOBS {
        assert!(SHIPPED.contains(line), "web.appcfg lacks {line}");
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut homes: Vec<PathBuf> = (0..9)
        .map(|i| {
            let h = tmp.path().join(format!("u{i}"));
            std::fs::create_dir_all(h.join(".aws")).unwrap();
            h
        })
        .collect();
    let www = tmp.path().join("www");
    for d in [
        "html/config",
        "html/app/etc",
        "html/sites/default",
        "html/WEB-INF/classes",
        "config",
    ] {
        std::fs::create_dir_all(www.join(d)).unwrap();
    }
    homes.push(www.clone());
    let html = www.join("html").display().to_string();
    let with = shipped_with_roots(&format!("{html:?}"));
    let r = FsResolver::new(homes).unwrap();
    let a = compile(&parse_ok(&with), &r).unwrap_or_else(|e| panic!("{e}"));
    let b = compile(&parse_ok(&without_appcfg_globs(&with)), &r).unwrap_or_else(|e| panic!("{e}"));
    let rows = |c: &CompiledPolicy| {
        let mut v: Vec<_> = c.named.iter().map(|(k, id)| (k.dir, k.name, *id)).collect();
        v.sort();
        v
    };
    assert_eq!(rows(&a), rows(&b), "the globs changed NAMED");
    assert!(a.named.len() <= NAMED, "named {}/{NAMED}", a.named.len());
    println!("worst case named {}/{NAMED}", a.named.len());
}

/// `MAX_NAMED_CHILDREN` counts distinct names, so `web.appcfg` lists at
/// most that many plain names: a root with every app layout's directory
/// and no config file in it compiles, on any number of roots.
#[test]
fn shipped_web_appcfg_fits_the_named_limit_on_any_root() {
    let tmp = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    for site in ["a", "b", "c"] {
        let root = tmp.path().join(site);
        for d in ["config", "app/etc", "sites/default", "WEB-INF/classes"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        roots.push(format!("{:?}", root.display().to_string()));
    }
    let src = shipped_with_roots(&roots.join(", "));
    let c = compile(&parse_ok(&src), &FsResolver::new(vec![]).unwrap())
        .unwrap_or_else(|e| panic!("{e}"));
    let cls = class_for(&c, "web.appcfg");
    let names: std::collections::BTreeSet<[u8; 32]> = c
        .named
        .iter()
        .filter(|(_, id)| *id == cls)
        .map(|(k, _)| k.name)
        .collect();
    assert!(names.len() <= MAX_NAMED_CHILDREN, "{}", names.len());
    assert!(
        names.contains(&name_bytes("settings.php")),
        "sites/*/settings.php"
    );
}

// ------------------------------------------------- shipped file_exec classes
// Web-runtime slice 5 (design §5.2), audit only (owner ruling D1).

/// The tools design §5.2 names for payload and lateral work.
const WEB_DENY_TOOLS: &[&str] = &[
    "nc",
    "ncat",
    "socat",
    "telnet",
    "curl",
    "wget",
    "ssh",
    "scp",
    "base64",
    "xxd",
    "pkexec",
    "gcc",
    "cc",
    "python*",
    "perl",
    "gs-netcat",
    "mkfifo",
];

/// `exec.web-deny`: each tool in `/usr/bin`, written as a glob so that an
/// absent one costs no `NAMED` row, guarded on `file_exec` only: an exec of
/// it by `WEB_SPAWN` or by `WEB_RUNTIME` itself (a runtime that execs a tool
/// with no shell) is matched, a read of it is not, and no other tag is.
#[test]
fn shipped_exec_web_deny_guards_payload_tools_on_exec_only() {
    let p = parse_ok(SHIPPED);
    let class = p
        .object_class
        .iter()
        .find(|c| c.id == "exec.web-deny")
        .expect("exec.web-deny");
    assert_eq!(class.hook_set(), vec![Hook::FileExec]);
    let mut want: Vec<String> = Vec::new();
    for tool in WEB_DENY_TOOLS {
        let glob = class
            .paths
            .iter()
            .find(|g| {
                let name = g.strip_prefix("/usr/bin/").unwrap_or("");
                name.replace(['[', ']'], "") == *tool
            })
            .unwrap_or_else(|| panic!("no /usr/bin glob for {tool}: {:?}", class.paths));
        assert!(glob.contains(['*', '[']), "{glob} is not a glob");
        want.push(glob.clone());
    }
    assert_eq!(class.paths.len(), want.len(), "{:?}", class.paths);

    let r = FakeResolver::default().path(&want[4], &[ik(5)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "exec.web-deny");
    assert_eq!(obj_class_of(&c, ik(5)), Some(cls));
    assert!(c.named.iter().all(|(_, id)| *id != cls), "a NAMED row");
    let (_, set) = c.rules.iter().find(|(id, _)| *id == cls).unwrap();
    assert!(
        set.rules[..set.n as usize]
            .iter()
            .all(|e| e.hooks == hook_bit::FILE_EXEC)
    );
    let id = rule_for(&c, "exec.web-deny.spawn");
    for t in [
        tags::WEB_SPAWN,
        tags::WEB_RUNTIME,
        tags::WEB_RUNTIME | tags::WEB_SPAWN,
    ] {
        assert_eq!(
            evaluate(&c, cls, t, ik(99)),
            Decision::Deny {
                rule: id,
                mode: Mode::Audit
            },
            "tags {t:#x}"
        );
    }
    for t in [tags::AGENT, tags::PKG_INSTALL] {
        assert_eq!(
            evaluate(&c, cls, t, ik(99)),
            Decision::NoMatch,
            "tags {t:#x}"
        );
    }
}

/// `exec.web-loader` (issue #86): the ELF loader, matched only when it is
/// the program `execve` names (`exec_target`), never on `file_exec` (the
/// kernel's `PT_INTERP` open of it for every dynamic exec). Each path is a
/// glob, so an absent loader costs no `NAMED` row; same tags and mode as
/// `exec.web-deny.spawn`.
#[test]
fn shipped_exec_web_loader_guards_the_loader_as_exec_target_only() {
    let p = parse_ok(SHIPPED);
    let class = p
        .object_class
        .iter()
        .find(|c| c.id == "exec.web-loader")
        .expect("exec.web-loader");
    let hooks: Vec<String> = class
        .hook_set()
        .iter()
        .map(|h| h.name().to_owned())
        .collect();
    assert_eq!(hooks, ["exec_target"]);
    for loader in [
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/ld-linux-aarch64.so.1",
        "/lib/ld-musl-x86_64.so.1",
    ] {
        let name = Path::new(loader).file_name().unwrap().to_str().unwrap();
        assert!(
            class.paths.iter().any(|g| {
                let (dir, pat) = g.rsplit_once('/').unwrap();
                Path::new(loader).parent() == Some(Path::new(dir))
                    && glob::Pattern::new(pat).unwrap().matches(name)
            }),
            "no glob for {loader}: {:?}",
            class.paths
        );
    }
    assert!(
        class.paths.iter().all(|g| g.contains(['*', '['])),
        "{:?}",
        class.paths
    );

    let r = FakeResolver::default().path(&class.paths[0], &[ik(7)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "exec.web-loader");
    assert_eq!(obj_class_of(&c, ik(7)), Some(cls));
    assert!(c.named.iter().all(|(_, id)| *id != cls), "a NAMED row");
    let (_, set) = c.rules.iter().find(|(id, _)| *id == cls).unwrap();
    assert!(
        set.rules[..set.n as usize]
            .iter()
            .all(|e| hook_bit::name(e.hooks) == Some("exec_target")),
        "{:?}",
        &set.rules[..set.n as usize]
    );
    let id = rule_for(&c, "exec.web-loader.spawn");
    for t in [
        tags::WEB_SPAWN,
        tags::WEB_RUNTIME,
        tags::WEB_RUNTIME | tags::WEB_SPAWN,
    ] {
        assert_eq!(
            evaluate(&c, cls, t, ik(99)),
            Decision::Deny {
                rule: id,
                mode: Mode::Audit
            },
            "tags {t:#x}"
        );
    }
    for t in [tags::AGENT, tags::PKG_INSTALL] {
        assert_eq!(
            evaluate(&c, cls, t, ik(99)),
            Decision::NoMatch,
            "tags {t:#x}"
        );
    }
}

/// `web.staged`: an exec from `/tmp`, `/var/tmp` or `/dev/shm` by
/// `WEB_SPAWN`, on `file_exec` only, as trees.
#[test]
fn shipped_web_staged_guards_temp_dirs_on_exec_only() {
    let r = FakeResolver::default()
        .dir("/tmp/", &[ik(1)])
        .dir("/var/tmp/", &[ik(2)])
        .dir("/dev/shm/", &[ik(3)]);
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    let cls = class_for(&c, "web.staged");
    for k in [ik(1), ik(2), ik(3)] {
        assert!(
            c.dir_class.contains(&(k, dc(cls, TREE_DEPTH))),
            "{k:?}: {:?}",
            c.dir_class
        );
    }
    assert!(c.class_hooks.contains(&(cls, hook_bit::FILE_EXEC)));
    assert_eq!(
        evaluate(&c, cls, tags::WEB_SPAWN, ik(99)),
        Decision::Deny {
            rule: rule_for(&c, "web.staged.spawn"),
            mode: Mode::Audit
        }
    );
    assert_eq!(
        evaluate(&c, cls, tags::WEB_RUNTIME, ik(99)),
        Decision::NoMatch
    );
}

// ------------------------------------------------- name-suffix predicate
// Web-runtime slice 5 (design §5.3): a class lists name suffixes, and a
// `suffix_only` rule applies only to a name that ends with one of them.

#[test]
fn suffixes_need_version_2_and_fit_the_kernel() {
    use trueroot_common::{MAX_SUFFIXES, SUFFIX_MAX_LEN};
    let errs = check_errors(&class_c(1, "hook = \"file_open\"\nsuffixes = [\".php\"]"));
    assert!(
        errs.contains(&CheckError::NeedsVersion2 {
            class: "c".into(),
            what: "suffixes".into()
        }),
        "{errs:?}"
    );
    let many: Vec<String> = (0..=MAX_SUFFIXES).map(|i| format!("\".s{i}\"")).collect();
    let errs = check_errors(&class_c(
        2,
        &format!("hooks = [\"namespace\"]\nsuffixes = [{}]", many.join(", ")),
    ));
    assert_eq!(
        errs,
        vec![CheckError::TooManySuffixes {
            class: "c".into(),
            count: MAX_SUFFIXES + 1,
            max: MAX_SUFFIXES
        }]
    );
    let long = "x".repeat(SUFFIX_MAX_LEN + 1);
    for (bad, why) in [
        ("", "is empty"),
        ("a/b", "contains / or NUL"),
        (long.as_str(), "is longer than 16 bytes"),
    ] {
        let errs = check_errors(&class_c(
            2,
            &format!("hooks = [\"namespace\"]\nsuffixes = [{bad:?}]"),
        ));
        assert_eq!(
            errs,
            vec![CheckError::SuffixInvalid {
                class: "c".into(),
                suffix: bad.into(),
                why
            }],
            "{bad:?}"
        );
    }
    let body = format!(
        "{}[[rule]]\nid = \"r\"\nobject_class = \"c\"\ntags = [\"WEB_RUNTIME\"]\naction = \
         \"deny\"\nsuffix_only = true\n",
        class_c(2, "hooks = [\"namespace\"]")
    );
    assert_eq!(
        check_errors(&body),
        vec![CheckError::SuffixOnlyWithoutSuffixes {
            rule: "r".into(),
            class: "c".into()
        }]
    );
    let ok = class_c(
        2,
        "hooks = [\"namespace\"]\nsuffixes = [\".php\", \".user.ini\"]",
    );
    assert_eq!(check(&parse_ok(&ok)), Ok(vec![]));
}

/// The class's suffixes as `NAMED` rows under its suffix set's key (dev
/// `SUFFIX_DEV`, no real device); classes listing the same suffixes share
/// one set. The `RuleSet` holds the length mask, which slots are gated and
/// the set.
const SUFFIX_BODY: &str = r#"[[object_class]]
id = "up"
hooks = ["namespace"]
paths = ["/up/**"]
suffixes = [".php", ".phtml", ".user.ini"]

[[object_class]]
id = "up2"
hooks = ["namespace"]
paths = ["/up2/**"]
suffixes = [".user.ini", ".php", ".phtml", ".php"]

[[rule]]
id = "a.gated"
object_class = "up"
tags = ["WEB_RUNTIME"]
action = "deny"
suffix_only = true

[[rule]]
id = "b.all"
object_class = "up"
tags = ["WEB_SPAWN"]
action = "deny"
"#;

#[test]
fn suffixes_compile_to_named_rows_and_a_gate() {
    use trueroot_common::{SUFFIX_DEV, suffix};
    let r = FakeResolver::default().dir("/up/", &[ik(1)]);
    let c = compile2(SUFFIX_BODY, &r);
    let cls = class_for(&c, "up");
    let dir = InodeKey {
        dev: SUFFIX_DEV,
        ino: 1,
    };
    let mut rows: Vec<(NameKey, u32)> = c
        .named
        .iter()
        .copied()
        .filter(|(k, _)| k.dir.dev == SUFFIX_DEV)
        .collect();
    rows.sort();
    let mut want: Vec<(NameKey, u32)> = [".php", ".phtml", ".user.ini"]
        .iter()
        .map(|s| (name_key(dir, s), cls))
        .collect();
    want.sort();
    assert_eq!(rows, want);
    let (_, set) = c.rules.iter().find(|(id, _)| *id == cls).unwrap();
    let lens = (1 << (4 - 1)) | (1 << (6 - 1)) | (1 << (9 - 1));
    assert_eq!(
        set.suffix,
        lens | (1 << suffix::GATE_SHIFT) | (1 << suffix::SET_SHIFT)
    );
    assert_eq!(set.suffix & suffix::LEN_MASK, lens);
    // `up2` has no rules, so no rule set: its suffixes are set 1's rows.
    assert!(c.rules.iter().all(|(id, _)| *id != class_for(&c, "up2")));
}

#[test]
fn evaluate_name_applies_a_gated_rule_only_to_a_suffix() {
    let r = FakeResolver::default().dir("/up/", &[ik(1)]);
    let c = compile2(SUFFIX_BODY, &r);
    let cls = class_for(&c, "up");
    let gated = Decision::Deny {
        rule: rule_for(&c, "a.gated"),
        mode: Mode::Audit,
    };
    for name in ["zz.php", ".php", "a.b.phtml", ".user.ini", "x.user.ini"] {
        assert_eq!(
            evaluate_name(&c, cls, tags::WEB_RUNTIME, ik(99), Some(name)),
            gated,
            "{name}"
        );
    }
    // Case-sensitive, and the dot is part of the suffix.
    for name in ["a.jpg", "zz.PHP", "user.ini", "php", "x.php.jpg"] {
        assert_eq!(
            evaluate_name(&c, cls, tags::WEB_RUNTIME, ik(99), Some(name)),
            Decision::NoMatch,
            "{name}"
        );
    }
    // No name (an exec, an open): a gated rule does not apply.
    assert_eq!(
        evaluate_name(&c, cls, tags::WEB_RUNTIME, ik(99), None),
        Decision::NoMatch
    );
    // An ungated rule applies to any name.
    let all = Decision::Deny {
        rule: rule_for(&c, "b.all"),
        mode: Mode::Audit,
    };
    assert_eq!(
        evaluate_name(&c, cls, tags::WEB_SPAWN, ik(99), Some("a.jpg")),
        all
    );
    assert_eq!(evaluate(&c, cls, tags::WEB_SPAWN, ik(99)), all);
    assert_eq!(
        evaluate(&c, cls, tags::WEB_RUNTIME, ik(99)),
        Decision::NoMatch
    );
}

// ------------------------------------------------- names in any directory
// Files whose directory cannot be listed when the policy is applied (a
// repository's): a class's `names`.

const NAMES_BODY: &str = r#"[[object_class]]
id = "hooks"
hooks = ["file_write", "inode_link", "inode_rename", "inode_symlink"]
paths = []
names = [".git/hooks/"]
exclude = ["pre-commit.sample"]

[[object_class]]
id = "tools"
hooks = ["file_write", "inode_rename"]
paths = []
names = [".mcp.json", ".vscode/tasks.json"]

[[rule]]
id = "hooks.agent"
object_class = "hooks"
tags = ["AGENT"]
action = "deny"

[[rule]]
id = "tools.agent"
object_class = "tools"
tags = ["AGENT"]
action = "deny"
"#;

#[test]
fn names_match_in_any_directory_and_near_misses_do_not() {
    let c = compile2(NAMES_BODY, &FakeResolver::default());
    assert_eq!(c.warnings, vec![], "a class of names is not empty");
    let (hooks, tools) = (class_for(&c, "hooks"), class_for(&c, "tools"));
    for (path, want) in [
        ("/r/.git/hooks/pre-commit", Some(hooks)),
        ("/a/b/c/.git/hooks/post-checkout", Some(hooks)),
        // Renaming or linking a whole directory into place.
        ("/r/.git/hooks", Some(hooks)),
        ("/r/.mcp.json", Some(tools)),
        ("/.mcp.json", Some(tools)),
        ("/r/.vscode/tasks.json", Some(tools)),
        // Excluded: git never runs a sample.
        ("/r/.git/hooks/pre-commit.sample", None),
        // Near misses.
        ("/r/notgit/hooks/x", None),
        ("/r/.gitx/hooks/x", None),
        ("/r/.git/hooks2/x", None),
        ("/r/.git/hooks/sub/x", None),
        ("/r/hooks/pre-commit", None),
        ("/r/.git/config", None),
        ("/r/.mcp.json.bak", None),
        ("/r/x.mcp.json", None),
        ("/r/.MCP.json", None),
        // A directory of that name: what is inside it is not in the class.
        ("/r/.mcp.json/x", None),
        ("/r/tasks.json", None),
        ("/r/vscode/tasks.json", None),
        ("/r/a-long-directory/tasks.json", None),
        // Cut to eight bytes these would be a listed directory.
        ("/r/.vscodeXY/tasks.json", None),
        ("/r/.vscode/sub/tasks.json", None),
    ] {
        assert_eq!(class_in_any_dir(&c, path), want, "{path}");
    }
    assert_eq!(
        evaluate(&c, hooks, tags::AGENT, ik(1)),
        Decision::Deny {
            rule: rule_for(&c, "hooks.agent"),
            mode: Mode::Audit
        }
    );
    assert_eq!(evaluate(&c, hooks, 0, ik(1)), Decision::NoMatch);
}

#[test]
fn names_that_the_kernel_cannot_match_are_refused() {
    let one = |names: &str, hooks: &str, extra: &str| {
        check_errors(&format!(
            "version = 2\n[[object_class]]\nid = \"c\"\nhooks = [{hooks}]\n{extra}\nnames = [{names}]\n"
        ))
    };
    let (w, none) = ("\"file_write\"", "paths = []");
    let long = "x".repeat(31);
    for bad in [
        "",
        "/",
        "//",
        "/a/",
        "/..",
        "a/",
        "a//",
        "/a/b",
        "a/b/c",
        "a/b/c/",
        "~/a",
        "./a",
        "a/..",
        "*.json",
        ".git/hooks/*",
        "a?",
        "ninechars/x",
        long.as_str(),
    ] {
        let errs = one(&format!("{bad:?}"), w, none);
        assert!(
            matches!(&errs[..], [CheckError::NameInvalid { name, .. }] if name == bad),
            "{bad:?}: {errs:?}"
        );
    }
    for hook in ["file_open", "file_exec", "exec_target"] {
        let errs = one("\"a\"", &format!("{hook:?}"), none);
        assert!(
            matches!(&errs[..], [CheckError::NamesWith { what, .. }] if what.contains(hook)),
            "{hook}: {errs:?}"
        );
    }
    assert!(matches!(
        &one("\"a\"", w, "paths = [\"/x\"]")[..],
        [CheckError::NamesWith { .. }]
    ));
    // Entries that make one row, which could hold either answer.
    let errs = one("\"a\"", w, &format!("{none}\nexclude = [\"a\"]"));
    assert!(
        matches!(&errs[..], [CheckError::NameInvalid { name, .. }] if name == "a"),
        "{errs:?}"
    );
    let same_row = format!(
        "{NAMES_BODY}[[object_class]]\nid = \"z\"\nhooks = [{w}]\n{none}\nnames = [\".git/hooks\"]\n"
    );
    let errs = check_errors(&format!("version = 2\n{same_row}"));
    assert!(
        matches!(&errs[..], [CheckError::NameInTwoClasses { second, .. }] if second == "z"),
        "{errs:?}"
    );
    // An exclusion the compiler could not turn into a row is not dropped
    // in silence.
    for bad in ["*.sample", ".git/hooks/"] {
        let errs = one("\"a\"", w, &format!("{none}\nexclude = [{bad:?}]"));
        assert!(
            matches!(&errs[..], [CheckError::NameInvalid { name, .. }] if name == bad),
            "{bad}: {errs:?}"
        );
    }
    let two = format!(
        "{NAMES_BODY}[[object_class]]\nid = \"z\"\nhooks = [{w}]\n{none}\nnames = [\".mcp.json\"]\n"
    );
    assert_eq!(
        check_errors(&format!("version = 2\n{two}")),
        vec![CheckError::NameInTwoClasses {
            name: ".mcp.json".into(),
            first: "tools".into(),
            second: "z".into()
        }]
    );
    assert!(
        check_errors(&format!("version = 1\n[[object_class]]\nid = \"c\"\nhook = \"file_open\"\n{none}\nnames = [\"a\"]\n"))
            .contains(&CheckError::NeedsVersion2 {
                class: "c".into(),
                what: "names".into()
            })
    );
}

/// `/file` is that name directly in the root of a filesystem, wherever that
/// is mounted: the kernel calls every such directory `/`. The paths here are
/// what is below the mount point.
#[test]
fn a_name_in_the_root_of_a_filesystem_matches_there_only() {
    let c = compile2(
        r#"
[[object_class]]
id = "knob"
hooks = ["file_write"]
paths = []
names = ["/enforce"]
"#,
        &FakeResolver::default(),
    );
    let knob = class_for(&c, "knob");
    for (path, want) in [
        ("/enforce", Some(knob)),
        ("/r/enforce", None),
        ("/r/s/enforce", None),
        ("/enforce/x", None),
        ("/enforced", None),
        ("/enforc", None),
    ] {
        assert_eq!(class_in_any_dir(&c, path), want, "{path}");
    }
}

/// The kernel settings the shipped policy records a write to. A path here
/// starts at the root of the file's own filesystem, as the kernel sees it:
/// `/enforce` is selinuxfs, `/register` binfmt_misc, `/sys/kernel/..` procfs.
#[test]
fn shipped_policy_records_writes_to_kernel_settings() {
    let c = compile(&parse_ok(SHIPPED), &FakeResolver::default()).unwrap();
    let class =
        |path: &str| class_in_any_dir(&c, path).map(|id| c.class_ids[(id - 1) as usize].as_str());
    let (helper, mac) = (Some("kernel.helper"), Some("kernel.mac"));
    for (path, want) in [
        ("/sys/kernel/core_pattern", helper),
        ("/sys/kernel/modprobe", helper),
        ("/sys/kernel/hotplug", helper),
        ("/sys/kernel/poweroff_cmd", helper),
        // sysfs
        ("/kernel/uevent_helper", helper),
        // binfmt_misc
        ("/register", helper),
        // A version 1 cgroup hierarchy has it in its root only.
        ("/release_agent", helper),
        // selinuxfs
        ("/enforce", mac),
        ("/disable", mac),
        ("/load", mac),
        // securityfs, the root of apparmorfs, and sysfs
        ("/apparmor/.replace", mac),
        ("/apparmor/.remove", mac),
        ("/.replace", mac),
        ("/.remove", mac),
        ("/module/apparmor/parameters/mode", mac),
        // Near misses: other settings, and the names in ordinary places.
        ("/sys/kernel/core_uses_pid", None),
        ("/sys/kernel/hostname", None),
        ("/sys/kernel/modules_disabled", None),
        ("/sys/fs/file-max", None),
        ("/sbin/modprobe", None),
        ("/etc/core_pattern", None),
        ("/status", None),
        ("/python3.13", None),
        ("/cgroup.procs", None),
        ("/notify_on_release", None),
        ("/r/register", None),
        ("/r/release_agent", None),
        ("/r/enforce", None),
        ("/r/disable", None),
        ("/r/load", None),
        ("/r/.replace", None),
        ("/.load", None),
        ("/access", None),
        ("/apparmor/.load", None),
        ("/apparmor/.access", None),
        ("/apparmor/profiles", None),
        ("/module/zswap/parameters/enabled", None),
        ("/etc/apparmor.d/local/x", None),
    ] {
        assert_eq!(class(path), want, "{path}");
    }
    for id in ["kernel.helper", "kernel.mac"] {
        let cls = class_for(&c, id);
        for (tag, who) in [
            (tags::AGENT, "agent"),
            (tags::PKG_INSTALL, "install"),
            (tags::ORPHAN_OF, "install"),
            (tags::WEB_RUNTIME, "web"),
            (tags::WEB_SPAWN, "web"),
            (tags::HANDOFF, "handoff"),
        ] {
            assert_eq!(
                evaluate(&c, cls, tag, ik(9)),
                Decision::Deny {
                    rule: rule_for(&c, &format!("{id}.{who}")),
                    mode: Mode::Audit
                },
                "{id} {who}"
            );
        }
        // The system's own work: a package manager started by no tagged
        // process, systemd, a container runtime.
        for tag in [0, tags::PKG_MANAGER] {
            assert_eq!(evaluate(&c, cls, tag, ik(9)), Decision::NoMatch, "{id}");
        }
    }
}

/// The kernel looks a file's own name up before its directory's. So a
/// setting's name must not match in a directory that another class guards
/// with a `dir/sub/` entry: the file would leave that class, and its hooks.
#[test]
fn shipped_kernel_names_take_no_file_from_another_class() {
    let p = parse_ok(SHIPPED);
    let c = compile(&p, &FakeResolver::default()).unwrap();
    let (kernel, others): (Vec<_>, Vec<_>) = p
        .object_class
        .iter()
        .partition(|o| o.id.starts_with("kernel."));
    let files: Vec<&str> = kernel
        .iter()
        .flat_map(|o| &o.names)
        .filter_map(|n| n.rsplit('/').next().filter(|f| !f.is_empty()))
        .collect();
    let mut checked = 0;
    for o in others {
        for dir in o.names.iter().filter(|n| n.ends_with('/')) {
            for file in &files {
                let path = format!("/r/{dir}{file}");
                assert_eq!(
                    class_in_any_dir(&c, &path),
                    Some(class_for(&c, &o.id)),
                    "{path}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "no class with a dir/sub/ entry");
}

/// Every per-repository name the shipped policy lists, what it leaves out,
/// and who is recorded.
#[test]
fn shipped_policy_guards_repository_files_by_name() {
    let c = compile(&parse_ok(SHIPPED), &FakeResolver::default()).unwrap();
    let class =
        |path: &str| class_in_any_dir(&c, path).map(|id| c.class_ids[(id - 1) as usize].as_str());
    for (path, want) in [
        ("/r/.git/hooks/pre-commit", Some("persist.repo-hooks")),
        ("/r/.git/hooks/pre-commit.sample", None),
        ("/r/.git/hooks/sendemail-validate.sample", None),
        // cargo's built-in git writes this one. By whole name only: what is
        // next to it is still recorded.
        ("/r/.git/hooks/README.sample", None),
        ("/r/.git/hooks/README", Some("persist.repo-hooks")),
        ("/r/.git/hooks/README.sample.sh", Some("persist.repo-hooks")),
        ("/r/.git/hooks/other.sample", Some("persist.repo-hooks")),
        ("/r/.git/hooks/post-checkout", Some("persist.repo-hooks")),
        ("/r/.mcp.json", Some("persist.repo-tools")),
        ("/r/.vscode/tasks.json", Some("persist.repo-tools")),
        ("/r/.cursor/mcp.json", Some("persist.repo-tools")),
        ("/r/.cursor/hooks.json", Some("persist.repo-tools")),
        ("/r/.cursor/rules/a.mdc", None),
        ("/r/.vscode/settings.json", None),
        ("/r/.git/config", Some("persist.repo-settings")),
        ("/r/.git/config.lock", None),
        ("/r/.claude/settings.json", Some("persist.repo-settings")),
        (
            "/r/.claude/settings.local.json",
            Some("persist.repo-settings"),
        ),
        ("/r/CLAUDE.md", None),
    ] {
        assert_eq!(class(path), want, "{path}");
    }
    for id in [
        "persist.repo-hooks",
        "persist.repo-tools",
        "persist.repo-settings",
    ] {
        let cls = class_for(&c, id);
        for (tag, who) in [(tags::AGENT, "agent"), (tags::PKG_INSTALL, "install")] {
            assert_eq!(
                evaluate(&c, cls, tag, ik(9)),
                Decision::Deny {
                    rule: rule_for(&c, &format!("{id}.{who}")),
                    mode: Mode::Audit
                },
                "{id}"
            );
        }
        assert_eq!(evaluate(&c, cls, 0, ik(9)), Decision::NoMatch, "{id}");
    }
}

/// Debian and Ubuntu ship git's own copy, which `git worktree add`, `pull`
/// and `stash` run, as a second file; Fedora's is under `/usr/libexec`. All
/// are excepted for the files git checks out, and none for hooks.
#[test]
fn shipped_repo_rules_except_every_system_git() {
    let gits = [
        ("git", ik(60)),
        ("/usr/lib/git-core/git", ik(61)),
        ("/usr/libexec/git-core/git", ik(62)),
    ];
    let r = gits.iter().fold(FakeResolver::default(), |r, (name, key)| {
        r.exe(name, &[*key])
    });
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    for (id, excepted) in [
        ("persist.repo-hooks", false),
        ("persist.repo-tools", true),
        ("persist.repo-settings", true),
    ] {
        for tag in [tags::AGENT, tags::PKG_INSTALL] {
            for (name, key) in gits {
                let d = evaluate(&c, class_for(&c, id), tag, key);
                let got = matches!(d, Decision::Excepted { .. });
                assert_eq!(got, excepted, "{id} {tag} {name}: {d:?}");
            }
        }
    }
}

/// The kernel map of `names` rows has a fixed size. Past it the apply would
/// fail, so `policy check` has to say so.
#[test]
fn more_names_than_the_kernel_map_holds_is_an_error() {
    use trueroot_common::ANY_DIR_MAX;
    // `d/s/` takes two rows and an exclusion one.
    let src = |files: usize| {
        let names: String = (0..files).map(|i| format!("\"f{i}\", ")).collect();
        format!(
            "version = 2\n[[object_class]]\nid = \"c\"\nhooks = [\"file_write\"]\npaths = []\n\
             names = [{names}\"d/s/\"]\nexclude = [\"x\"]\n"
        )
    };
    let full = compile(&parse_ok(&src(ANY_DIR_MAX - 3)), &FakeResolver::default()).unwrap();
    assert_eq!(full.any_dir.len(), ANY_DIR_MAX);
    match compile(&parse_ok(&src(ANY_DIR_MAX - 2)), &FakeResolver::default()) {
        Err(e @ PolicyError::Check(_)) => {
            let msg = e.to_string();
            assert!(msg.contains("65") && msg.contains("64"), "{msg}");
        }
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------------- shipped docroot classes
// Web-runtime slice 5 (design §5.3), audit only (owner ruling D1).

/// Design §5.3's names, with `.php[0-9]` as the versions PHP has shipped.
const WEB_SUFFIXES: &[&str] = &[
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".php7",
    ".php8",
    ".phtml",
    ".phar",
    ".pht",
    ".phps",
    ".jsp",
    ".jspx",
    ".war",
    ".htaccess",
    ".user.ini",
];

/// `web.docroot` (each root's tree) and `web.uploads` (the upload trees
/// below it, roots of their own so the walk's depth reaches their files):
/// what the runtime runs may not write, name or exec anything there; the
/// runtime itself is recorded only for a name with a script or config
/// suffix.
#[test]
fn shipped_docroot_classes_gate_the_runtime_by_suffix() {
    let p = parse_ok(SHIPPED);
    let r = FakeResolver::default()
        .dir("/var/www/html/", &[ik(1)])
        .dir("/var/www/html/wp-content/uploads/", &[ik(2)])
        .dir("/var/www/html/uploads/", &[ik(3)])
        .dir("/var/www/html/sites/default/files/", &[ik(4)])
        .dir("/var/www/html/pub/media/", &[ik(5)]);
    let c = compile(&p, &r).unwrap();
    for (class, keys) in [
        ("web.docroot", &[ik(1)][..]),
        ("web.uploads", &[ik(2), ik(3), ik(4), ik(5)][..]),
    ] {
        let def = p.object_class.iter().find(|x| x.id == class).unwrap();
        assert_eq!(def.suffixes, WEB_SUFFIXES, "{class}");
        let cls = class_for(&c, class);
        for k in keys {
            assert!(
                c.dir_class.contains(&(*k, dc(cls, TREE_DEPTH))),
                "{class} {k:?}: {:?}",
                c.dir_class
            );
        }
        let hooks = c.class_hooks.iter().find(|(id, _)| *id == cls).unwrap().1;
        for bit in [
            hook_bit::FILE_WRITE,
            hook_bit::INODE_CREATE,
            hook_bit::INODE_RENAME,
            hook_bit::FILE_EXEC,
        ] {
            assert!(hooks & bit != 0, "{class} lacks hook bit {bit:#x}");
        }
        assert_eq!(hooks & hook_bit::FILE_OPEN, 0, "{class}: reads are free");
        let runtime = p
            .rule
            .iter()
            .find(|r| r.id == format!("{class}.runtime"))
            .unwrap();
        assert!(runtime.suffix_only);
        let rt = Decision::Deny {
            rule: rule_for(&c, &format!("{class}.runtime")),
            mode: Mode::Audit,
        };
        let sp = Decision::Deny {
            rule: rule_for(&c, &format!("{class}.spawn")),
            mode: Mode::Audit,
        };
        for name in [
            "zz.php",
            "x.phtml",
            "a.php7",
            ".user.ini",
            ".htaccess",
            "shell.war",
        ] {
            assert_eq!(
                evaluate_name(&c, cls, tags::WEB_RUNTIME, ik(99), Some(name)),
                rt,
                "{class} runtime {name}"
            );
        }
        for name in ["a.jpg", "cache.html", "zz.php.jpg", "zz.PHP"] {
            assert_eq!(
                evaluate_name(&c, cls, tags::WEB_RUNTIME, ik(99), Some(name)),
                Decision::NoMatch,
                "{class} runtime {name}"
            );
            assert_eq!(
                evaluate_name(&c, cls, tags::WEB_SPAWN, ik(99), Some(name)),
                sp,
                "{class} spawn {name}"
            );
        }
        assert_eq!(
            evaluate_name(
                &c,
                cls,
                tags::AGENT | tags::PKG_INSTALL,
                ik(99),
                Some("zz.php")
            ),
            Decision::NoMatch,
            "{class}: deploys run outside the web lineage"
        );
    }
}

/// `RuleSet.suffix` holds a suffix set id in 8 bits.
#[test]
fn more_suffix_sets_than_the_rule_set_holds_is_an_error() {
    use trueroot_common::suffix;
    let body: String = (0..=suffix::MAX_SETS)
        .map(|i| {
            class2(
                &format!("c{i}"),
                "hooks = [\"namespace\"]",
                "\"/x\"",
                &format!("suffixes = [\".s{i}\"]"),
            )
        })
        .collect();
    let src = format!("version = 2\n{body}");
    match compile(&parse_ok(&src), &FakeResolver::default()) {
        Err(PolicyError::Check(errs)) => assert_eq!(
            errs,
            vec![CheckError::TooManySuffixSets {
                count: suffix::MAX_SETS + 1,
                max: suffix::MAX_SETS
            }]
        ),
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------- untagged_paths (issue #83, B2)

/// A class over the directory `/d/` (key 10), whose file `/d/a` (key 11)
/// is the decoy.
const DECOY_CLASS: &str =
    "[[object_class]]\nid = \"d\"\nhooks = [\"file_open\"]\npaths = [\"/d/\"]\n";

/// The decoy rule on class `d`, plus `extra` lines.
fn decoy_rule(extra: &str) -> String {
    format!(
        "[[rule]]\nid = \"decoy\"\nobject_class = \"d\"\nuntagged_paths = [\"/d/a\"]\n\
         action = \"deny\"\nmode = \"audit\"\n{extra}\n"
    )
}

/// A tagged rule on class `d`.
const DECOY_TAGGED: &str = "[[rule]]\nid = \"d.tagged\"\nobject_class = \"d\"\n\
                            tags = [\"PKG_INSTALL\"]\naction = \"deny\"\nmode = \"audit\"\n";

fn decoy_src(rules: &str) -> String {
    format!("version = 2\n{DECOY_CLASS}{rules}")
}

fn decoy_resolver() -> FakeResolver {
    FakeResolver::default()
        .dir("/d/", &[ik(10)])
        .path("/d/a", &[ik(11)])
        .parent("/d/a#11", ik(10))
}

fn decoy_entry(c: &CompiledPolicy, rule: &str, opener_set: u32) -> UntaggedEntry {
    UntaggedEntry {
        class_id: class_for(c, "d"),
        rule_idx: rule_for(c, rule),
        opener_set,
        _pad: 0,
    }
}

/// U1: the field parses, a rule with it needs no `tags`, and it checks.
#[test]
fn untagged_paths_parses_and_checks() {
    let p = parse_ok(&decoy_src(&decoy_rule("")));
    assert_eq!(p.rule[0].untagged_paths, vec!["/d/a".to_string()]);
    assert!(p.rule[0].tags.is_empty());
    assert_eq!(check(&p), Ok(vec![]));
}

/// U2: an untagged rule is audit only.
#[test]
fn untagged_enforce_refused() {
    let src = decoy_src(&decoy_rule("").replace("\"audit\"", "\"enforce\""));
    assert_eq!(
        check_errors(&src),
        vec![CheckError::UntaggedEnforce {
            rule: "decoy".into()
        }]
    );
}

/// U3: one rule has one meaning: tags or untagged_paths, not both.
#[test]
fn untagged_with_tags_refused() {
    let src = decoy_src(&decoy_rule("tags = [\"AGENT\"]"));
    assert_eq!(
        check_errors(&src),
        vec![CheckError::UntaggedWithTags {
            rule: "decoy".into()
        }]
    );
}

/// U4: an untagged rule records; it cannot allow.
#[test]
fn untagged_allow_refused() {
    let src = decoy_src(&decoy_rule("").replace("\"deny\"", "\"allow\""));
    assert_eq!(
        check_errors(&src),
        vec![CheckError::UntaggedAllow {
            rule: "decoy".into()
        }]
    );
}

/// U5: each entry names one file by its absolute path: no `~`, no `@web`,
/// no glob character, no trailing `/`.
#[test]
fn untagged_path_not_explicit_refused() {
    for path in [
        "~/x", "/a/*", "/a/?", "/a/[b]", "/a/", "@web/x", "x", "/a/~b",
    ] {
        let src = decoy_src(&decoy_rule("").replace("\"/d/a\"", &format!("{path:?}")));
        assert_eq!(
            check_errors(&src),
            vec![CheckError::UntaggedPathNotExplicit {
                rule: "decoy".into(),
                path: path.into()
            }],
            "{path}"
        );
    }
}

#[test]
fn too_many_untagged_paths_refused() {
    let paths: Vec<String> = (0..=UNTAGGED_OBJ_MAX)
        .map(|i| format!("\"/d/{i}\""))
        .collect();
    let src = decoy_src(&decoy_rule("").replace("\"/d/a\"", &paths.join(", ")));
    assert_eq!(
        check_errors(&src),
        vec![CheckError::TooManyUntaggedPaths {
            count: UNTAGGED_OBJ_MAX + 1,
            max: UNTAGGED_OBJ_MAX
        }]
    );
}

#[test]
fn untagged_suffix_only_refused() {
    let src = format!(
        "version = 2\n{}suffixes = [\".x\"]\n{}",
        DECOY_CLASS,
        decoy_rule("suffix_only = true")
    );
    assert_eq!(
        check_errors(&src),
        vec![CheckError::UntaggedSuffixOnly {
            rule: "decoy".into()
        }]
    );
}

/// U6: a rule with neither `tags` nor `untagged_paths` is still refused,
/// whether `tags` is empty or left out.
#[test]
fn empty_tags_still_refused() {
    let no_tags = "[[rule]]\nid = \"r\"\nobject_class = \"d\"\naction = \"deny\"\n";
    for rule in [no_tags.to_string(), format!("{no_tags}tags = []\n")] {
        assert_eq!(
            check_errors(&decoy_src(&rule)),
            vec![CheckError::EmptyTags { rule: "r".into() }],
            "{rule}"
        );
    }
}

/// An untagged rule takes no `RuleSet` slot: a class may hold
/// `MAX_RULES_PER_CLASS` tagged rules and an untagged one.
#[test]
fn untagged_rule_takes_no_rule_slot() {
    let tagged: String = (0..MAX_RULES_PER_CLASS)
        .map(|i| DECOY_TAGGED.replace("d.tagged", &format!("d.t{i}")))
        .collect();
    let p = parse_ok(&decoy_src(&format!("{tagged}{}", decoy_rule(""))));
    assert_eq!(check(&p), Ok(vec![]));
}

/// U7: the decoy's inode, with its class, rule and opener set; the class's
/// rule set holds the tagged rule only.
#[test]
fn untagged_obj_compiled() {
    let r = decoy_resolver().exe("/usr/bin/restic", &[ik(50)]);
    let src = format!(
        "{DECOY_TAGGED}{}",
        decoy_rule("except_openers = [\"/usr/bin/restic\"]")
    );
    let c = compile2(&format!("{DECOY_CLASS}{src}"), &r);
    let set = rule_for(&c, "decoy") + 1;
    assert_eq!(
        c.untagged_obj,
        vec![(ik(11), decoy_entry(&c, "decoy", set))]
    );
    assert_eq!(c.untagged_paths, vec![(ik(11), PathBuf::from("/d/a#11"))]);
    let (_, rules) = c
        .rules
        .iter()
        .find(|(id, _)| *id == class_for(&c, "d"))
        .expect("class d's rule set");
    assert_eq!(rules.n, 1);
    assert_eq!(rules.rules[0].rule_idx, rule_for(&c, "d.tagged"));
    assert!(c.openers.contains(&OpenerKey {
        set,
        _pad: 0,
        exe: ik(50)
    }));
    // The decoy is not moved out of its class's directory.
    assert_eq!(c.dir_class, vec![(ik(10), dc(class_for(&c, "d"), 1))]);
    assert!(c.obj_class.is_empty());
}

/// A decoy named by a file entry of its class is covered by that entry.
#[test]
fn untagged_path_in_a_file_entry_compiled() {
    let class = "[[object_class]]\nid = \"d\"\nhooks = [\"file_open\"]\npaths = [\"/e/key\"]\n";
    let r = FakeResolver::default().path("/e/key", &[ik(30)]);
    let rule = decoy_rule("").replace("\"/d/a\"", "\"/e/key\"");
    let c = compile2(&format!("{class}{rule}"), &r);
    assert_eq!(c.untagged_obj, vec![(ik(30), decoy_entry(&c, "decoy", 0))]);
    assert_eq!(c.obj_class, vec![(ik(30), class_for(&c, "d"))]);
}

/// Owner decision 4: trueroot's own executable is excepted from every
/// untagged rule, with or without `except_openers`.
#[test]
fn untagged_rule_excepts_trueroot() {
    let r = decoy_resolver().exe("/usr/bin/trueroot", &[ik(90)]);
    let s = SelfPaths {
        exe: Some("/usr/bin/trueroot".into()),
        ..SelfPaths::default()
    };
    let c = compile_with(&parse_ok(&decoy_src(&decoy_rule(""))), &r, &s).unwrap();
    let set = rule_for(&c, "decoy") + 1;
    assert_eq!(
        c.untagged_obj,
        vec![(ik(11), decoy_entry(&c, "decoy", set))]
    );
    assert_eq!(
        c.openers,
        vec![OpenerKey {
            set,
            _pad: 0,
            exe: ik(90)
        }]
    );
    assert_eq!(c.warnings, vec![]);
}

fn decoy_skipped(rule: &str, path: &str, what: &'static str) -> Warning {
    Warning::UntaggedPathSkipped {
        rule: rule.into(),
        path: path.into(),
        what,
    }
}

/// U8: a decoy its class does not cover, or that does not exist, is a
/// warning, and the rest of the policy compiles.
#[test]
fn untagged_path_outside_class_is_left_out() {
    let r = decoy_resolver()
        .path("/elsewhere/a", &[ik(12)])
        .parent("/elsewhere/a#12", ik(20));
    let rule = decoy_rule("").replace("\"/d/a\"", "\"/elsewhere/a\"");
    let c = compile2(&format!("{DECOY_CLASS}{rule}{DECOY_TAGGED}"), &r);
    let what = "not a file its object_class covers";
    assert_eq!(
        c.warnings,
        vec![decoy_skipped("decoy", "/elsewhere/a", what)]
    );
    assert!(c.untagged_obj.is_empty());
    assert_eq!(c.dir_class, vec![(ik(10), dc(class_for(&c, "d"), 1))]);
}

/// The same for a decoy in a directory of its class that a file entry of
/// another class reaches as well.
#[test]
fn a_decoy_another_class_also_names_is_left_out() {
    let r = decoy_resolver().path("/w/a", &[ik(11)]).open("/w");
    let other = class2("w", "hook = \"file_open\"", "\"/w/a\"", "");
    let c = compile2(&format!("{DECOY_CLASS}{other}{}", decoy_rule("")), &r);
    let what = "not a file its object_class covers";
    assert_eq!(c.warnings, vec![decoy_skipped("decoy", "/d/a", what)]);
    assert!(c.untagged_obj.is_empty());
}

#[test]
fn untagged_path_missing_warns() {
    let r = FakeResolver::default().dir("/d/", &[ik(10)]);
    let c = compile2(
        &format!("{DECOY_CLASS}{}{DECOY_TAGGED}", decoy_rule("")),
        &r,
    );
    assert_eq!(
        c.warnings,
        vec![Warning::UntaggedPathMissing {
            rule: "decoy".into(),
            path: "/d/a".into()
        }]
    );
    assert!(c.untagged_obj.is_empty());
    assert_eq!(c.dir_class, vec![(ik(10), dc(class_for(&c, "d"), 1))]);
}

/// Two rules that name one inode, by one path or by two: the kernel map
/// holds one rule per inode, and the first keeps it.
#[test]
fn untagged_inode_in_two_rules_is_the_first_ones() {
    let r = decoy_resolver()
        .path("/d/b", &[ik(11)])
        .parent("/d/b#11", ik(10));
    for path in ["/d/a", "/d/b"] {
        let second = decoy_rule("")
            .replace("id = \"decoy\"", "id = \"decoy2\"")
            .replace("/d/a", path);
        let c = compile2(&format!("{DECOY_CLASS}{}{second}", decoy_rule("")), &r);
        assert_eq!(
            c.warnings,
            vec![decoy_skipped("decoy2", path, "a file another rule names")]
        );
        assert_eq!(c.untagged_obj, vec![(ik(11), decoy_entry(&c, "decoy", 0))]);
    }
}

/// U9: the reference evaluator's untagged lookup, as the kernel's: a
/// listed inode gives its rule, an unlisted inode of the same class and an
/// excepted opener give none. The tagged walk is unchanged for a tag of 0.
#[test]
fn eval_untagged_matches_kernel_contract() {
    let r = decoy_resolver()
        .exe("/usr/bin/restic", &[ik(50)])
        .path("/d/b", &[ik(13)]);
    let src = format!(
        "{DECOY_TAGGED}{}",
        decoy_rule("except_openers = [\"/usr/bin/restic\"]")
    );
    let c = compile2(&format!("{DECOY_CLASS}{src}"), &r);
    let decoy = rule_for(&c, "decoy");
    assert_eq!(evaluate_untagged(&c, ik(11), ik(99)), Some(decoy));
    assert_eq!(evaluate_untagged(&c, ik(13), ik(99)), None);
    assert_eq!(evaluate_untagged(&c, ik(11), ik(50)), None);
    assert_eq!(
        evaluate(&c, class_for(&c, "d"), 0, ik(99)),
        Decision::NoMatch
    );
}

// ------------------------------------------- more rows than a map holds

const OBJ_CLASS_ROWS: usize = 4096;
const DIR_CLASS_ROWS: usize = 1024;

/// Whether a row of `c` did not fit its map.
fn left_out(c: &CompiledPolicy) -> bool {
    c.warnings
        .iter()
        .any(|w| matches!(w, Warning::LeftOut { .. }))
}

/// Creates `n` empty files `<i>.pub` in `dir`.
fn pub_files(dir: &Path, n: usize) {
    std::fs::create_dir_all(dir).unwrap();
    for i in 0..n {
        std::fs::write(dir.join(format!("{i:05}.pub")), "").unwrap();
    }
}

/// Excluded files give way to members, and every home gets its share of
/// what is left, the same on each compile.
#[test]
fn excluded_files_share_the_rows_members_leave() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    pub_files(&a.path().join(".ssh"), OBJ_CLASS_ROWS + 100);
    pub_files(&b.path().join(".ssh"), 3);
    std::fs::write(a.path().join(".netrc"), "").unwrap();
    let src = format!(
        "version = 2\n{}{}",
        class2("net", "hook = \"file_open\"", "\"~/.netrc\"", ""),
        class2(
            "ssh",
            "hook = \"file_open\"",
            "\"~/.ssh/\"",
            "exclude = [\"*.pub\"]"
        ),
    );
    let r = FsResolver::new(vec![a.path().into(), b.path().into()]).unwrap();
    let c = compile(&parse_ok(&src), &r).unwrap();
    assert_eq!(c.obj_class.len(), OBJ_CLASS_ROWS);
    assert_eq!(c.obj_paths.len(), OBJ_CLASS_ROWS);
    let class_of = |p: PathBuf| {
        let key = fsid::inode_key_for(&p).unwrap();
        c.obj_class.iter().find(|(k, _)| *k == key).map(|e| e.1)
    };
    assert_eq!(
        class_of(a.path().join(".netrc")),
        Some(class_for(&c, "net"))
    );
    for i in 0..3 {
        let p = b.path().join(format!(".ssh/{i:05}.pub"));
        assert_eq!(class_of(p), Some(CLASS_EXCLUDED), "{i}");
    }
    // Path order within a home.
    let kept = OBJ_CLASS_ROWS - 1 - 3;
    for (i, want) in [(kept - 1, Some(CLASS_EXCLUDED)), (kept, None)] {
        let p = a.path().join(format!(".ssh/{i:05}.pub"));
        assert_eq!(class_of(p), want, "{i}");
    }
    assert_eq!(c, compile(&parse_ok(&src), &r).unwrap());
}

/// A file with two names is not excluded if one of them is in a directory of
/// another class, whichever the search finds first.
#[test]
fn a_name_in_another_class_keeps_a_file_from_being_excluded() {
    let t = tempfile::tempdir().unwrap();
    let at = |name: &str| t.path().join(name);
    for dir in ["v/app", "srv/d"] {
        std::fs::create_dir_all(at(dir)).unwrap();
    }
    std::fs::write(at("v/app/key"), "").unwrap();
    std::fs::hard_link(at("v/app/key"), at("srv/d/key")).unwrap();
    let app = class2("a", "hooks = [\"write\"]", &quote(t.path(), "/v/app/"), "");
    let dirs = format!("\"~/**\", {}", quote(t.path(), "/srv/d/"));
    let both = class2("c", "hooks = [\"write\"]", &dirs, "exclude = [\"key\"]");
    let r = FsResolver::new(vec![at("v")]).unwrap();
    let c = compile(&parse_ok(&format!("version = 2\n{app}{both}")), &r).unwrap();
    assert_eq!(obj_class_of(&c, key_of(&at("v/app/key"))), None);
    assert_eq!(guard_of(&c, &at("v/app/key")), Some("a"));
}

/// A link makes a second name of an excluded file only within its home.
#[test]
fn a_link_counts_as_a_name_only_in_its_own_home() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    for home in [&a, &b] {
        std::fs::create_dir_all(home.join("t")).unwrap();
        std::fs::write(home.join("t/x.pub"), "").unwrap();
        std::fs::write(home.join("t/y.pub"), "").unwrap();
    }
    std::os::unix::fs::symlink(b.join("t/x.pub"), a.join("t/x")).unwrap();
    std::os::unix::fs::symlink("y.pub", a.join("t/y")).unwrap();
    let r = FsResolver::new(vec![a.clone(), b.clone()]).unwrap();
    let (files, _) = r.excluded_files(&[("~/t/".into(), 1)], &["*.pub".into()], 9);
    let mut paths: Vec<_> = files.into_iter().map(|f| f.path).collect();
    paths.sort();
    assert_eq!(
        paths,
        [a.join("t/x.pub"), b.join("t/x.pub"), b.join("t/y.pub")]
    );
}

/// A resolver whose directory gains a file with each search.
struct Growing(std::cell::Cell<u64>);

impl Resolver for Growing {
    fn paths(&self, globs: &[String], _exclude: &[String], _hold: &Hold) -> Matches {
        let n = if globs.is_empty() {
            0
        } else {
            self.0.get() + 1
        };
        self.0.set(n);
        Matches {
            objects: (0..n)
                .map(|i| Found::new(format!("/d/{i}"), ik(i)))
                .collect(),
            ..Matches::default()
        }
    }
    fn dirs(&self, _globs: &[String], _hold: &Hold) -> Matches {
        Matches {
            objects: vec![Found::new("/d", ik(99))],
            ..Matches::default()
        }
    }
    fn exe(&self, _name: &str) -> Vec<InodeKey> {
        vec![]
    }
}

/// A file that appears between two searches is not taken for an excluded
/// one: no `exclude` matches its name.
#[test]
fn a_file_that_appears_while_searching_is_not_excluded() {
    let src = "version = 2\n[[object_class]]\nid = \"x\"\nhook = \"file_open\"\n\
               paths = [\"/d/\"]\nexclude = [\"*.pub\"]\n";
    let c = compile(&parse_ok(src), &Growing(0.into())).unwrap();
    assert_eq!(c.obj_class, []);
}

/// For each home at most `max` excluded files are looked up, the first in
/// path order, and the rest are counted. One that a member is a link to is a
/// member.
#[test]
fn excluded_files_are_held_up_to_a_maximum_for_each_home() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (a.path().join("t"), b.path().join("t"));
    pub_files(&a, 10);
    std::fs::hard_link(a.join("00001.pub"), a.join("member")).unwrap();
    pub_files(&b, 1);
    pub_files(&b.join("sub"), 1);
    pub_files(&b.join("sub/below"), 1);
    std::os::unix::fs::symlink(b.join("sub"), b.join("link")).unwrap();
    let homes = [&a, &b].map(|t| t.parent().unwrap().to_path_buf());
    let r = FsResolver::new(homes.to_vec()).unwrap();
    let (files, more) = r.excluded_files(&[("~/t/".into(), 2)], &["*.pub".into()], 3);
    let mut files: Vec<PathBuf> = files.into_iter().map(|f| f.path).collect();
    files.sort();
    let mut want = vec![
        a.join("00000.pub"),
        a.join("00002.pub"),
        b.join("00000.pub"),
        b.join("sub/00000.pub"),
    ];
    want.sort();
    assert_eq!((files, more), (want, 7));
}

/// What the policy names in full comes before what a wildcard finds.
#[test]
fn a_named_directory_comes_before_those_a_wildcard_finds() {
    let home = tempfile::tempdir().unwrap();
    for i in 0..DIR_CLASS_ROWS + 10 {
        std::fs::create_dir_all(home.path().join(format!(".a/{i:05}"))).unwrap();
    }
    std::fs::create_dir(home.path().join(".z")).unwrap();
    let src = format!(
        "version = 2\n{}",
        class2("c", "hook = \"file_open\"", "\"~/.a/*/\", \"~/.z/\"", "")
    );
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let c = compile(&parse_ok(&src), &r).unwrap();
    assert_eq!(c.dir_class.len(), DIR_CLASS_ROWS);
    let z = fsid::inode_key_for(&home.path().join(".z")).unwrap();
    assert!(c.dir_class.iter().any(|(k, _)| *k == z));
}

/// What a path only root can change reaches keeps its row, whichever other
/// path of the class reached it first.
#[test]
fn a_root_only_path_keeps_its_row_however_else_it_is_reached() {
    let keys = |n: usize| (1000..1000 + n as u64).map(ik).collect::<Vec<_>>();
    let one = |paths: &str| {
        format!(
            "version = 2\n{}",
            class2("c", "hook = \"file_open\"", paths, "")
        )
    };
    let mut files = keys(OBJ_CLASS_ROWS + 10);
    files.push(ik(9999));
    let r = FakeResolver::default()
        .path("/a/*", &files)
        .path("/etc/k/*", &[ik(9999)])
        .open("/a");
    let c = compile(&parse_ok(&one("\"/a/*\", \"/etc/k/*\"")), &r).unwrap();
    assert_eq!(c.obj_class.len(), OBJ_CLASS_ROWS);
    assert!(c.obj_class.iter().any(|(k, _)| *k == ik(9999)));

    let mut dirs = keys(DIR_CLASS_ROWS + 10);
    dirs.push(ik(9999));
    let r = FakeResolver::default()
        .dir("/a/*/", &dirs)
        .dir("/etc/k/", &[ik(9999)])
        .open("/a");
    let c = compile(&parse_ok(&one("\"/a/*/\", \"/etc/k/\"")), &r).unwrap();
    assert_eq!(c.dir_class.len(), DIR_CLASS_ROWS);
    assert!(c.dir_class.iter().any(|(k, _)| *k == ik(9999)));
}

/// How many names are absent in a home depends on the home, so neither
/// their number nor a long one is a reason to refuse the policy.
#[test]
fn absent_names_in_a_home_do_not_refuse_the_policy() {
    let home = tempfile::tempdir().unwrap();
    let long = "n".repeat(32);
    let mut paths: Vec<String> = (0..=MAX_NAMED_CHILDREN)
        .map(|i| format!("\"~/.f{i}\""))
        .collect();
    paths.push(format!("\"~/{long}\""));
    let src = format!(
        "version = 2\n{}",
        class2("c", "hook = \"file_open\"", &paths.join(", "), "")
    );
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let c = compile(&parse_ok(&src), &r).unwrap();
    assert_eq!(c.named.len(), MAX_NAMED_CHILDREN + 1);
    assert_eq!(c.warnings.len(), 1, "{:?}", c.warnings);
    assert!(c.warnings[0].to_string().contains(&long));
}

/// A decoy in a home that its class does not cover, or that another rule
/// names, is left out with a warning; the rest of the policy compiles.
#[test]
fn a_decoy_in_a_home_does_not_refuse_the_policy() {
    let home = tempfile::tempdir().unwrap();
    let d = home.path().join("d");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(home.path().join("other"), "").unwrap();
    std::fs::write(d.join("a"), "").unwrap();
    std::os::unix::fs::symlink(home.path().join("other"), d.join("away")).unwrap();
    std::os::unix::fs::symlink(d.join("a"), d.join("same")).unwrap();
    let decoy = |id: &str, name: &str| {
        format!(
            "[[rule]]\nid = \"{id}\"\nobject_class = \"c\"\nuntagged_paths = [{:?}]\n\
             action = \"deny\"\n",
            d.join(name).display().to_string()
        )
    };
    let src = format!(
        "version = 2\n{}{}{}{}",
        class2("c", "hook = \"file_open\"", "\"~/d/\"", ""),
        decoy("d1", "a"),
        decoy("d2", "away"),
        decoy("d3", "same"),
    );
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let c = compile(&parse_ok(&src), &r).unwrap();
    assert_eq!(c.untagged_obj.len(), 1);
    assert_eq!(c.untagged_obj[0].1.rule_idx, rule_for(&c, "d1"));
    assert_eq!(c.warnings.len(), 2, "{:?}", c.warnings);
}

/// More homes than `NAMED` has rows for: the policy loads, each home keeps
/// its share of the names, and the suffix rows stay.
#[test]
fn the_shipped_policy_loads_with_more_homes_than_fit() {
    let root = tempfile::tempdir().unwrap();
    let homes: Vec<PathBuf> = (0..60).map(|i| root.path().join(format!("u{i}"))).collect();
    for home in &homes {
        std::fs::create_dir(home).unwrap();
    }
    let r = FsResolver::new(homes.clone()).unwrap();
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    assert!(left_out(&c));
    assert_eq!(c.named.len(), trueroot_common::NAMED_MAX);
    let suffixes = |k: &NameKey| k.dir.dev == trueroot_common::SUFFIX_DEV;
    assert_eq!(c.named.iter().filter(|(k, _)| suffixes(k)).count(), 15);
    let share = |home: &PathBuf| {
        let key = fsid::inode_key_for(home).unwrap();
        c.named.iter().filter(|(k, _)| k.dir == key).count()
    };
    let shares: Vec<usize> = homes.iter().map(share).collect();
    let (min, max) = (shares.iter().min().unwrap(), shares.iter().max().unwrap());
    assert!(*min > 0 && max - min <= 1, "{shares:?}");
}

/// A file in two classes is in neither, so as a decoy it is left out.
#[test]
fn a_decoy_in_two_classes_does_not_refuse_the_policy() {
    let r = FakeResolver::default()
        .path("/d/a", &[ik(1)])
        .path("/other/*", &[ik(1)]);
    let class = |id: &str, path: &str| class2(id, "hook = \"file_open\"", path, "");
    let c = compile2(
        &format!(
            "{}{}{}",
            class("d", "\"/d/a\""),
            class("o", "\"/other/*\""),
            decoy_rule("")
        ),
        &r,
    );
    assert!(c.untagged_obj.is_empty());
    assert!(
        c.warnings
            .iter()
            .any(|w| matches!(w, Warning::UntaggedPathSkipped { .. })),
        "{:?}",
        c.warnings
    );
}

/// The suffix lists alone can be more than `NAMED` holds.
#[test]
fn more_suffix_rows_than_named_holds_is_refused() {
    let body: String = (0..100)
        .map(|i| {
            let list: Vec<String> = (0..6).map(|s| format!("\".s{i}x{s}\"")).collect();
            class2(
                &format!("c{i}"),
                "hooks = [\"namespace\"]",
                "\"/x\"",
                &format!("suffixes = [{}]", list.join(", ")),
            )
        })
        .collect();
    match compile(
        &parse_ok(&format!("version = 2\n{body}")),
        &FakeResolver::default(),
    ) {
        Err(PolicyError::Check(errs)) => assert!(
            matches!(
                errs[..],
                [CheckError::TooManyRows {
                    map: "NAMED",
                    count: 600,
                    ..
                }]
            ),
            "{errs:?}"
        ),
        other => panic!("{other:?}"),
    }
}

/// `root_only`: nothing in a temporary directory is, and `/etc` is.
#[test]
fn root_only_needs_every_directory_above_to_be_roots() {
    let t = tempfile::tempdir().unwrap();
    let r = FsResolver::new(vec![t.path().into()]).unwrap();
    assert!(r.root_only(Path::new("/etc/x")));
    assert!(!r.root_only(&t.path().join("x")));
    assert!(!r.root_only(Path::new("/no/such/x")));
    // A link leads where its target's directory lets others decide.
    let link = ["/", "/etc", "/run"]
        .iter()
        .flat_map(|dir| std::fs::read_dir(dir).unwrap().flatten())
        .find(|e| e.file_type().is_ok_and(|t| t.is_symlink()))
        .expect("a link in a directory of root's")
        .path();
    assert!(!r.root_only(&link), "{link:?}");
    assert!(!r.root_only(&link.join("")), "{link:?}/");
    assert_eq!(r.home_of(&t.path().join("a/b")), Some(t.path()));
    assert_eq!(r.home_of(Path::new("/etc/x")), None);
}

/// Rows only root can make are the operator's: too many of them refuse the
/// policy, with or without the self class, so `policy check` and the daemon
/// agree.
#[test]
fn a_policy_too_large_by_itself_is_refused() {
    let refused = |src: &str, r: &FakeResolver, map: &str| {
        for s in [SelfPaths::default(), self_paths()] {
            match compile_with(&parse_ok(src), r, &s) {
                Err(PolicyError::Check(errs)) => {
                    assert_eq!(errs.len(), 1, "{errs:?}");
                    assert!(errs[0].to_string().contains(map), "{errs:?}");
                }
                Err(e) => panic!("{map}: {e}"),
                Ok(_) => panic!("{map}: compiled"),
            }
        }
    };
    let keys = |n: usize| (1000..1000 + n as u64).map(ik).collect::<Vec<_>>();
    let one = |path: &str| {
        format!(
            "version = 2\n{}",
            class2("c", "hook = \"file_open\"", path, "")
        )
    };
    let r = self_resolver().path("/x/*", &keys(OBJ_CLASS_ROWS));
    refused(&one("\"/x/*\""), &r, "OBJ_CLASS");
    let r = self_resolver().dir("/x/*/", &keys(DIR_CLASS_ROWS));
    refused(&one("\"/x/*/\""), &r, "DIR_CLASS");
    refused(&one("\"/x/*/absent\""), &r, "NAMED");

    let r = self_resolver()
        .path("/x", &[ik(1)])
        .exe("tool", &keys(1025));
    let src = format!(
        "{CLASS_X}{}",
        rule("r", "\"AGENT\"", "deny", "except_openers = [\"tool\"]")
    );
    refused(&src, &r, "OPENERS");

    refused(&classes_with_a_rule(1024), &self_resolver(), "RULES");
}

/// A policy of `n` classes, each with one rule.
fn classes_with_a_rule(n: usize) -> String {
    let classes: String = (0..n)
        .map(|i| {
            format!(
                "[[object_class]]\nid = \"c{i}\"\nhook = \"file_open\"\npaths = [\"/c{i}\"]\n\
                 [[rule]]\nid = \"r{i}\"\nobject_class = \"c{i}\"\ntags = [\"AGENT\"]\n\
                 action = \"deny\"\n"
            )
        })
        .collect();
    format!("version = 1\n{classes}")
}

/// The daemon adds the rows of both built-in classes to `RULES`; `policy
/// check` compiles without them and has to leave them room.
#[test]
fn the_built_in_classes_fit_next_to_the_most_classes() {
    let r = self_resolver();
    let most = parse_ok(&classes_with_a_rule(RULES_MAX - 2));
    assert_eq!(compile(&most, &r).unwrap().rules.len(), RULES_MAX - 2);
    let c = compile_with(&most, &r, &self_paths()).unwrap();
    assert_eq!(c.rules.len(), RULES_MAX);
    let ids: BTreeSet<u32> = c.rules.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids.len(), RULES_MAX);
    assert!(ids.contains(&CLASS_UNPLACED));

    let more = parse_ok(&classes_with_a_rule(RULES_MAX - 1));
    for s in [SelfPaths::default(), self_paths()] {
        match compile_with(&more, &r, &s) {
            Err(PolicyError::Check(errs)) => assert!(
                matches!(
                    errs[..],
                    [CheckError::TooManyRows { map: "RULES", count, max }]
                        if count == RULES_MAX - 1 && max == RULES_MAX - 2
                ),
                "{errs:?}"
            ),
            Err(e) => panic!("{e}"),
            Ok(c) => panic!("compiled to {} rows of {RULES_MAX}", c.rules.len()),
        }
    }
}

const NAMED_ROWS: usize = 512;

/// What `c` leaves out, as (class, map, count), sorted.
fn counts(c: &CompiledPolicy) -> Vec<(&str, &str, usize)> {
    let left_out = |w| match w {
        &Warning::LeftOut {
            ref class,
            map,
            count,
            ..
        } => Some((class.as_str(), map, count)),
        _ => None,
    };
    let mut counts: Vec<_> = c.warnings.iter().filter_map(left_out).collect();
    counts.sort_unstable();
    counts
}

/// Of what a wildcard finds in a home, no more is held than the map has
/// rows, in path order; what is spelled out, and other homes, are held
/// besides.
#[test]
fn what_wildcards_find_is_held_up_to_the_rows_of_the_map() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    pub_files(&a.join("t"), OBJ_CLASS_ROWS + 5);
    pub_files(&b.join("t"), 2);
    std::fs::write(a.join("t/z"), "").unwrap();
    // Another name of the last file is the first path: it takes its row.
    std::fs::hard_link(
        a.join(format!("t/{:05}.pub", OBJ_CLASS_ROWS + 4)),
        a.join("t/00000"),
    )
    .unwrap();
    let r = FsResolver::new(vec![a.clone(), b.clone()]).unwrap();
    let m = r.paths(
        &["~/t/*".into(), "~/t/z".into()],
        &[],
        &Hold::first(OBJ_CLASS_ROWS),
    );
    assert_eq!(m.more, 5);
    let paths: BTreeSet<_> = m.objects.iter().map(|f| f.path.clone()).collect();
    assert_eq!(paths.len(), m.objects.len());
    let mut want: BTreeSet<_> = (0..OBJ_CLASS_ROWS - 1)
        .map(|i| a.join(format!("t/{i:05}.pub")))
        .collect();
    want.extend([a.join("t/00000"), a.join("t/z")]);
    want.extend([b.join("t/00000.pub"), b.join("t/00001.pub")]);
    assert_eq!(paths, want);
}

/// What is not held is part of what the policy reports as left out.
#[test]
fn what_is_not_held_is_reported_as_left_out() {
    let home = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    std::fs::create_dir(other.path().join("d")).unwrap();
    for i in 0..DIR_CLASS_ROWS + 3 {
        std::fs::create_dir_all(home.path().join(format!("t/{i:05}"))).unwrap();
    }
    pub_files(&home.path().join("f"), OBJ_CLASS_ROWS + 7);
    let body = [
        class2("d", "hook = \"file_open\"", "\"~/t/*/\"", ""),
        class2("f", "hook = \"file_open\"", "\"~/f/*\"", ""),
        class2("n", "hook = \"file_open\"", "\"~/t/*/absent\"", ""),
    ]
    .concat();
    let homes = vec![home.path().into(), other.path().into()];
    let r = FsResolver::new(homes).unwrap();
    let c = compile(&parse_ok(&format!("version = 2\n{body}")), &r).unwrap();
    assert_eq!(
        counts(&c),
        [
            ("d", "DIR_CLASS", 3),
            ("f", "OBJ_CLASS", 7),
            ("n", "NAMED", DIR_CLASS_ROWS + 3 - NAMED_ROWS),
        ]
    );
    // The rows of `n` are for the first directories.
    assert_eq!(c.named.len(), NAMED_ROWS);
}

/// Directories that hold the file do not use up the names of those that
/// do not.
#[test]
fn a_name_is_guarded_behind_any_number_of_directories_that_have_it() {
    let home = tempfile::tempdir().unwrap();
    for i in 0..DIR_CLASS_ROWS + 1 {
        pub_files(&home.path().join(format!("t/{i:05}")), 1);
    }
    let last = home.path().join("t/z");
    std::fs::create_dir(&last).unwrap();
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let (found, more) = r.dirs_without("~/t/*/", "00000.pub", &Hold::first(NAMED_ROWS));
    let found: Vec<_> = found.into_iter().map(|f| (f.path, f.key)).collect();
    let key = fsid::inode_key_for(&last).unwrap();
    assert_eq!((found, more), (vec![(last, key)], 0));
}

/// Links that leave their home: one entry for each home, the first path
/// with the count.
#[test]
fn links_that_leave_a_home_are_counted() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    std::fs::write(dir.path().join("o"), "").unwrap();
    for (home, names) in [(&a, &["3", "1", "2"][..]), (&b, &["9"])] {
        std::fs::create_dir(home).unwrap();
        for name in names {
            std::os::unix::fs::symlink(dir.path().join("o"), home.join(name)).unwrap();
        }
    }
    let r = FsResolver::new(vec![a.clone(), b.clone()]).unwrap();
    let m = r.paths(&["~/*".into()], &[], &Hold::first(OBJ_CLASS_ROWS));
    assert_eq!(m.escaped, [(a.join("1"), 3), (b.join("9"), 1)]);
    let warning = |count| Warning::SymlinkEscapesHome {
        class: "x".into(),
        path: "/h/1".into(),
        count,
    };
    assert!(!warning(1).to_string().contains("more"));
    let three = warning(3).to_string();
    assert!(
        three.contains("\"/h/1\", like 2 more in that home,"),
        "{three}"
    );
}

/// The resolver's own walk finds what `glob` does.
#[test]
fn patterns_match_what_glob_matches() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("d[1]");
    for sub in ["a/x", "a/.y", "b/x", ".c/x"] {
        std::fs::create_dir_all(d.join(sub)).unwrap();
        std::fs::write(d.join(sub).join("f.k"), "").unwrap();
    }
    std::fs::write(d.join("a/file"), "").unwrap();
    std::os::unix::fs::symlink("a", d.join("link")).unwrap();
    std::os::unix::fs::symlink("nowhere", d.join("dangling")).unwrap();
    let r = FsResolver::new(vec![]).unwrap();
    let options = glob::MatchOptions {
        require_literal_separator: true,
        ..Default::default()
    };
    for tail in [
        "*",
        "*/",
        "a/*",
        "*/*",
        "*/x/f.k",
        "*/*/*",
        "?/x/*.k",
        ".*",
        ".*/x",
        ".*/",
        "[ab]/x/f.k",
        "a/./x/f.k",
        "a/../b/*/*",
        "nowhere/*",
        "a/file/*",
        "a/file/",
        "a//x/*",
        "link/*/f.k",
        "**/f.k",
        "[",
        "a/***",
    ] {
        let pattern = format!("{}/{tail}", glob::Pattern::escape(d.to_str().unwrap()));
        let all: BTreeSet<PathBuf> = glob::glob_with(&pattern, options)
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        let globs = [pattern];
        // By key: of two paths to one directory the first stands for both.
        let of = |want: fn(&Path) -> bool| -> BTreeSet<InodeKey> {
            let key = |p: &PathBuf| fsid::inode_key_for(p).unwrap();
            all.iter().filter(|p| want(p)).map(key).collect()
        };
        let got = |found: Matches| -> BTreeSet<InodeKey> {
            found.objects.into_iter().map(|f| f.key).collect()
        };
        let files = got(r.paths(&globs, &[], &Hold::first(OBJ_CLASS_ROWS)));
        assert_eq!(files, of(Path::is_file), "{tail}");
        assert_eq!(
            got(r.dirs(&globs, &Hold::first(DIR_CLASS_ROWS))),
            of(Path::is_dir),
            "{tail}"
        );
    }
}

/// A resolver that notes how many excluded files it may return.
struct Asked(std::cell::Cell<usize>);

impl Resolver for Asked {
    fn paths(&self, _globs: &[String], _exclude: &[String], _hold: &Hold) -> Matches {
        Matches::default()
    }
    fn excluded_files(
        &self,
        _globs: &[(String, u32)],
        _exclude: &[String],
        max: usize,
    ) -> (Vec<Found>, usize) {
        self.0.set(max);
        (Vec::new(), 2)
    }
    fn exe(&self, _name: &str) -> Vec<InodeKey> {
        vec![]
    }
}

#[test]
fn compile_asks_for_no_more_excluded_files_than_rows() {
    let body = class2(
        "x",
        "hook = \"file_open\"",
        "\"/d/\"",
        "exclude = [\"*.pub\"]",
    );
    let r = Asked(0.into());
    let c = compile(&parse_ok(&format!("version = 2\n{body}")), &r).unwrap();
    assert_eq!(r.0.get(), OBJ_CLASS_ROWS);
    assert_eq!(counts(&c), [("x", "OBJ_CLASS", 2)]);
}

/// The last row root may use, and the one after it.
#[test]
fn roots_rows_fit_up_to_those_kept_for_the_self_class() {
    for (map, paths, max) in [
        ("OBJ_CLASS", "/d/*", 4080),
        ("DIR_CLASS", "/d/*/", 1008),
        ("NAMED", "/d/*/absent", 496),
    ] {
        for count in [max, max + 1] {
            let keys: Vec<_> = (1..=count as u64).map(ik).collect();
            let r = FakeResolver::default()
                .path("/d/*", &keys)
                .dir("/d/*/", &keys);
            let body = class2("x", "hook = \"file_open\"", &format!("\"{paths}\""), "");
            let got = compile(&parse_ok(&format!("version = 2\n{body}")), &r);
            let want = CheckError::TooManyRows { map, count, max };
            match got {
                Ok(c) => {
                    let rows = c.obj_class.len() + c.dir_class.len() + c.named.len();
                    assert_eq!((rows, counts(&c)), (max, vec![]), "{map}");
                    assert_eq!(count, max, "{map}");
                }
                Err(PolicyError::Check(e)) => {
                    assert_eq!((count, e), (max + 1, vec![want]), "{map}");
                }
                Err(e) => panic!("{map}: {e}"),
            }
        }
    }
}

/// The same rows while a directory does not answer. What is excluded there then
/// counts as a member, which could otherwise get the policy
/// refused.
#[test]
fn too_many_rows_of_root_are_no_error_while_a_directory_does_not_answer() {
    for (map, paths, max) in [
        ("OBJ_CLASS", "/d/*", OBJ_CLASS_ROWS),
        ("DIR_CLASS", "/d/*/", DIR_CLASS_ROWS),
        ("NAMED", "/d/*/absent", NAMED_ROWS),
    ] {
        let keys: Vec<_> = (0..=max as u64).map(ik).collect();
        let r = FakeResolver::default()
            .path("/d/*", &keys)
            .dir("/d/*/", &keys)
            .held("/d/held");
        let body = class2("x", "hook = \"file_open\"", &format!("\"{paths}\""), "");
        let got = compile(&parse_ok(&format!("version = 2\n{body}")), &r);
        let c = got.unwrap_or_else(|e| panic!("{map}: {e}"));
        let rows = c.obj_class.len() + c.dir_class.len() + c.named.len();
        assert_eq!((rows, counts(&c)), (max, vec![("x", map, 1)]), "{map}");
    }
}

// ------------------------------- a path that others than root can point

/// Compiles classes `a` and `b` with these paths and `homes`. The links are
/// in a temporary directory; what they lead to is only looked up.
fn compile_ab(a: &str, b: &str, homes: Vec<PathBuf>) -> CompiledPolicy {
    let class = |id: &str, paths: &str| class2(id, "hooks = [\"write\"]", paths, "");
    let src = format!("version = 2\n{}{}", class("a", a), class("b", b));
    compile(&parse_ok(&src), &FsResolver::new(homes).unwrap()).unwrap()
}

fn quote(path: &Path, end: &str) -> String {
    format!("\"{}{end}\"", path.display())
}

/// The classes that gave way, with the class each left its path to.
fn kept(c: &CompiledPolicy) -> Vec<(&str, &str)> {
    c.warnings
        .iter()
        .filter_map(|w| match w {
            Warning::KeptByOtherClass { class, kept, .. } => Some((class.as_str(), kept.as_str())),
            _ => None,
        })
        .collect()
}

fn link(target: impl AsRef<Path>, at: &Path) {
    std::os::unix::fs::symlink(target, at).unwrap();
}

/// A file that a class holds through its directory has no row of its own, so
/// nothing collides. A row for it would still come before the directory.
#[test]
fn a_link_takes_nothing_out_of_a_directory_only_root_can_write() {
    let t = tempfile::tempdir().unwrap();
    // A file, a directory that is nearer than the class's own, and a name
    // that does not exist in one.
    let file = t.path().join("file");
    link("/etc/passwd", &file);
    let dir = t.path().join("dir");
    link("/usr/bin", &dir);
    for (roots, others) in [
        ("\"/etc/\"", quote(&file, "")),
        ("\"/usr/**\"", quote(&dir, "/")),
        ("\"/usr/**\"", quote(&dir, "/trueroot-absent")),
    ] {
        for roots_first in [true, false] {
            let (c, want) = if roots_first {
                (compile_ab(roots, &others, vec![]), ("b", "a"))
            } else {
                (compile_ab(&others, roots, vec![]), ("a", "b"))
            };
            let what = format!("{others} in {}: {:?}", want.0, c.warnings);
            assert_eq!(kept(&c), [want], "{what}");
            let id = class_for(&c, want.0);
            assert!(c.obj_class.iter().all(|e| e.1 != id), "{what}");
            assert!(c.dir_class.iter().all(|e| e.1.class_id != id), "{what}");
            assert!(c.named.iter().all(|e| e.1 != id), "{what}");
        }
    }
}

/// [`FsResolver`], as if every link below the path were by someone who does
/// not own what it leads to: a test cannot make files of a second user.
struct LinksOfOthers(FsResolver, PathBuf);

impl LinksOfOthers {
    fn not_own(&self, found: &Found) -> Found {
        let mut found = found.clone();
        if let Some(link) = &mut found.link
            && found.path.starts_with(&self.1)
        {
            (link.own, link.by) = (false, None);
        }
        found
    }
    /// What `search` finds when it, too, sees whose the links are.
    fn search(&self, hold: &Hold, search: impl Fn(&Hold) -> Matches) -> Matches {
        let mut found = search(&Hold {
            max: hold.max,
            grade: &|found| (hold.grade)(&self.not_own(found)),
        });
        found.objects = found.objects.iter().map(|f| self.not_own(f)).collect();
        found
    }
}

impl Resolver for LinksOfOthers {
    fn paths(&self, globs: &[String], exclude: &[String], hold: &Hold) -> Matches {
        self.search(hold, |hold| self.0.paths(globs, exclude, hold))
    }
    fn dirs(&self, globs: &[String], hold: &Hold) -> Matches {
        self.search(hold, |hold| self.0.dirs(globs, hold))
    }
    fn excluded_files(
        &self,
        globs: &[(String, u32)],
        exclude: &[String],
        max: usize,
    ) -> (Vec<Found>, usize) {
        self.0.excluded_files(globs, exclude, max)
    }
    fn parent_of(&self, path: &Path) -> Option<InodeKey> {
        self.0.parent_of(path)
    }
    fn home_of(&self, path: &Path) -> Option<&Path> {
        self.0.home_of(path)
    }
    fn root_only(&self, path: &Path) -> bool {
        self.0.root_only(path)
    }
    fn exe(&self, name: &str) -> Vec<InodeKey> {
        self.0.exe(name)
    }
}

/// Nor out of a directory of another user. A user's links to files of their
/// own (dotfile managers make them) do give those the class of the link.
#[test]
fn a_link_takes_nothing_out_of_someone_elses_directory() {
    let (t, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    std::fs::create_dir(other.path().join("dir")).unwrap();
    std::fs::write(other.path().join("dir/file"), "").unwrap();
    link(other.path().join("dir/file"), &t.path().join("file"));
    link(other.path().join("dir"), &t.path().join("dir"));
    let links = [("file", ""), ("dir", "/"), ("dir/absent", "")]
        .map(|(name, end)| quote(&t.path().join(name), end));
    let src = format!(
        "version = 2\n{}{}",
        class2("a", "hooks = [\"write\"]", &quote(other.path(), "/**"), ""),
        class2("b", "hooks = [\"write\"]", &links.join(", "), ""),
    );
    let r = FsResolver::new(vec![]).unwrap();
    let c = compile(&parse_ok(&src), &r).unwrap();
    assert!(kept(&c).is_empty(), "{:?}", c.warnings);
    assert_eq!((c.obj_class.len(), c.named.len()), (1, 1));

    let c = compile(&parse_ok(&src), &LinksOfOthers(r, "/".into())).unwrap();
    assert_eq!(kept(&c), [("b", "a")]);
    assert!(c.obj_class.is_empty() && c.named.is_empty(), "{c:?}");
    let a = class_for(&c, "a");
    assert!(c.dir_class.iter().all(|e| e.1.class_id == a));
}

/// The self class holds what is in its directories the same way.
#[test]
fn a_link_takes_nothing_out_of_the_self_class() {
    let t = tempfile::tempdir().unwrap();
    link("/etc/passwd", &t.path().join("link"));
    let paths = quote(&t.path().join("link"), "");
    let src = format!(
        "version = 2\n{}",
        class2("a", "hooks = [\"write\"]", &paths, "")
    );
    let s = SelfPaths {
        dirs: vec!["/etc".into()],
        ..SelfPaths::default()
    };
    let r = FsResolver::new(vec![]).unwrap();
    let c = compile_with(&parse_ok(&src), &r, &s).unwrap();
    assert!(c.obj_class.is_empty(), "{:?}", c.obj_class);
    assert_eq!(kept(&c), [("a", SELF_CLASS)]);
}

/// The policy's own nesting stays: a file or directory with a class of its
/// own, in a directory of another class that others than root can write.
/// So does a link in there to a file of the same owner.
#[test]
fn a_path_inside_another_class_keeps_its_own() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("env.prod"), "").unwrap();
    link("env.prod", &t.path().join(".env"));
    std::fs::write(t.path().join("config"), "").unwrap();
    std::fs::create_dir(t.path().join("uploads")).unwrap();
    let own: Vec<String> = [
        (".env", ""),
        ("config", ""),
        ("absent", ""),
        ("uploads", "/"),
    ]
    .iter()
    .map(|(name, end)| quote(&t.path().join(name), end))
    .collect();
    let c = compile_ab(&quote(t.path(), "/**"), &own.join(", "), vec![]);
    let taken = Warning::TakenByLink {
        class: "b".into(),
        from: "a".into(),
        count: 1,
        path: t.path().join(".env"),
    };
    assert_eq!(c.warnings, [taken]);
    let b = class_for(&c, "b");
    assert_eq!(c.obj_class.iter().filter(|e| e.1 == b).count(), 2);
    assert_eq!(c.dir_class.iter().filter(|e| e.1.class_id == b).count(), 1);
    assert_eq!(c.named.iter().filter(|e| e.1 == b).count(), 1);
}

/// Root's home counts as root's here. `/etc` stands in for it.
#[test]
fn a_link_takes_nothing_out_of_roots_home() {
    let t = tempfile::tempdir().unwrap();
    link("/etc/passwd", &t.path().join("link"));
    let paths = quote(&t.path().join("link"), "");
    let c = compile_ab("\"~/passwd\"", &paths, vec!["/etc".into()]);
    let key = fsid::inode_key_for(Path::new("/etc/passwd")).unwrap();
    assert_eq!(c.obj_class, [(key, class_for(&c, "a"))]);
    assert_eq!(kept(&c), [("b", "a")]);
}

/// Between places that others than root can write, the class whose path is
/// no link keeps the file. Two links, two hard links and two paths of
/// root's say nothing about which is right: neither class gets it.
#[test]
fn a_link_gives_way_and_equals_cancel_out() {
    let t = tempfile::tempdir().unwrap();
    let at = |name: &str| t.path().join(name);
    std::fs::write(at("file"), "").unwrap();
    std::fs::hard_link(at("file"), at("hard")).unwrap();
    link(at("file"), &at("link1"));
    link(at("file"), &at("link2"));
    let key = fsid::inode_key_for(&at("file")).unwrap();
    for (a, b, owner) in [
        ("file", "link1", Some("a")),
        ("link1", "file", Some("b")),
        ("link1", "link2", None),
        ("file", "hard", None),
    ] {
        let c = compile_ab(&quote(&at(a), ""), &quote(&at(b), ""), vec![]);
        let want: Vec<_> = owner.iter().map(|id| (key, class_for(&c, id))).collect();
        assert_eq!(c.obj_class, want, "{a} {b}");
        assert_eq!(c.warnings.len(), 1, "{a} {b}: {:?}", c.warnings);
    }
    let c = compile_ab("\"/etc/passwd\"", "\"/etc/pass[w]d\"", vec![]);
    assert!(c.obj_class.is_empty());
    assert!(matches!(
        c.warnings[..],
        [Warning::ObjectInTwoClasses { .. }]
    ));
}

/// A class that also reaches the file by root's path has root's claim to it,
/// whichever path it lists first. A third class's link changes nothing.
#[test]
fn a_class_is_held_to_its_best_path() {
    let t = tempfile::tempdir().unwrap();
    let at = t.path().join("link");
    link("/etc/passwd", &at);
    let both = format!("{}, \"/etc/passwd\"", quote(&at, ""));
    let c = compile_ab(&both, &quote(&at, ""), vec![]);
    assert_eq!(c.obj_paths[0].1, Path::new("/etc/passwd"));
    assert_eq!(kept(&c), [("b", "a")]);
}

#[test]
fn route_follows_links_to_who_can_change_them() {
    let t = tempfile::tempdir().unwrap();
    let r = FsResolver::new(vec![]).unwrap();
    let at = |name: &str| t.path().join(name).display().to_string();
    std::fs::create_dir(at("dir")).unwrap();
    std::fs::write(at("dir/file"), "").unwrap();
    for (target, name) in [
        ("/etc", "etc"),
        ("dir", "own"),
        ("own", "twice"),
        ("loop", "loop"),
        ("/no/such", "dangling"),
    ] {
        link(target, Path::new(&at(name)));
    }
    let find = |path: &str| {
        let mut found = r
            .paths(&[path.into()], &[], &Hold::first(OBJ_CLASS_ROWS))
            .objects;
        found.extend(
            r.dirs(&[format!("{path}/")], &Hold::first(DIR_CLASS_ROWS))
                .objects,
        );
        assert!(found.len() < 2, "{path}");
        found.pop()
    };
    let key = |path: &str| fsid::inode_key_for(Path::new(path)).unwrap();
    for root in ["/", "/etc", "/etc/passwd", "/usr/bin", "/usr/../etc"] {
        let found = find(root).unwrap();
        assert_eq!((found.route, found.link), (Route::Root, None), "{root}");
    }
    for place in ["dir", "dir/file", "dir/../dir"] {
        let found = find(&at(place)).unwrap();
        assert_eq!((found.route, found.link), (Route::InPlace, None), "{place}");
        assert_eq!(found.key, key(&at(place)));
    }
    // By whoever runs this: their own to `dir`, not to root's `/etc`.
    for (name, target, own) in [
        ("own", at("dir"), true),
        ("twice/file", at("dir/file"), true),
        ("dir/../own/file", at("dir/file"), true),
        ("etc", "/etc".into(), false),
        ("etc/passwd", "/etc/passwd".into(), false),
    ] {
        let found = find(&at(name)).unwrap();
        assert_eq!((found.route, found.key), (Route::Link, key(&target)));
        let parent = Path::new(&target).parent().unwrap().to_str().unwrap();
        assert_eq!(found.dirs[0], key(parent), "{name}");
        let link = found.link.unwrap();
        assert_eq!(link.dirs[0], key(&at(".")), "{name}");
        assert_eq!((link.own, link.to_roots), (own, !own), "{name}");
    }
    for nowhere in ["loop", "dangling", "dir/file/x", "absent"] {
        assert_eq!(find(&at(nowhere)), None, "{nowhere}");
    }
}

/// Swaps `path` with `other` for as long as `run` takes.
fn swapping(path: &Path, other: &Path, run: impl FnOnce()) {
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    let (a, b) = (c(path), c(other));
    let stop = AtomicBool::new(false);
    /// Also when `run` panics, or the scope would wait for ever.
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            let at = libc::AT_FDCWD;
            while !stop.load(Ordering::Relaxed) {
                // SAFETY: both paths are NUL-terminated and outlive the call.
                let rc = unsafe {
                    libc::renameat2(at, a.as_ptr(), at, b.as_ptr(), libc::RENAME_EXCHANGE)
                };
                assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
            }
        });
        let _stop = Stop(&stop);
        run();
    });
}

/// The route and the key of a path are of the same object, also while the
/// path changes.
#[test]
fn a_link_swapped_during_the_compile_takes_nothing() {
    for (roots, end, target) in [
        ("\"/etc/\"", "", "/etc/passwd"),
        ("\"/usr/**\"", "/", "/usr/bin"),
        ("\"/usr/**\"", "/trueroot-absent", "/usr/bin"),
    ] {
        let t = tempfile::tempdir().unwrap();
        let (path, other) = (t.path().join("path"), t.path().join("other"));
        if end.is_empty() {
            std::fs::write(&path, "").unwrap();
        } else {
            std::fs::create_dir(&path).unwrap();
        }
        link(target, &other);
        let key = fsid::inode_key_for(Path::new(target)).unwrap();
        let (mut taken, mut gave_way, mut theirs, mut runs) = (0, 0, 0, 0);
        swapping(&path, &other, || {
            while runs < 3000 || ((gave_way == 0 || theirs == 0) && runs < 100_000) {
                runs += 1;
                let c = compile_ab(roots, &quote(&path, end), vec![]);
                let b = class_for(&c, "b");
                let objs = c.obj_class.iter().filter(|e| e.1 == b).map(|e| e.0);
                let dirs = c.dir_class.iter().filter(|e| e.1.class_id == b);
                let names = c.named.iter().filter(|e| e.1 == b).map(|e| e.0.dir);
                let rows: Vec<_> = objs.chain(dirs.map(|e| e.0)).chain(names).collect();
                taken += usize::from(rows.contains(&key));
                theirs += usize::from(!rows.is_empty() && !rows.contains(&key));
                gave_way += usize::from(!kept(&c).is_empty());
            }
        });
        assert_eq!(taken, 0, "{target} taken in {taken} of {runs} for {end:?}");
        assert!(gave_way > 0 && theirs > 0, "{gave_way} {theirs} of {runs}");
    }
}

/// Only a file with an excluded name is excluded, also while the path
/// changes.
#[test]
fn an_excluded_path_swapped_during_the_compile_excludes_nothing_else() {
    let t = tempfile::tempdir().unwrap();
    let (path, other) = (t.path().join("d/path"), t.path().join("other"));
    std::fs::create_dir(t.path().join("d")).unwrap();
    std::fs::write(&path, "").unwrap();
    link("/etc/passwd", &other);
    let src = format!(
        "version = 2\n{}{}",
        class2("a", "hooks = [\"write\"]", "\"/etc/\"", ""),
        class2(
            "b",
            "hooks = [\"write\"]",
            &quote(&t.path().join("d"), "/"),
            "exclude = [\"path\"]"
        ),
    );
    let p = parse_ok(&src);
    let key = fsid::inode_key_for(Path::new("/etc/passwd")).unwrap();
    let (mut taken, runs) = (0, 5000);
    swapping(&path, &other, || {
        for _ in 0..runs {
            let c = compile(&p, &FsResolver::new(vec![]).unwrap()).unwrap();
            taken += usize::from(c.obj_class.iter().any(|e| e.0 == key));
        }
    });
    assert_eq!(taken, 0, "taken in {taken} of {runs}");
}

/// The shipped policy: a file in a directory of a class that guards reads
/// stays in it, whatever else in the home leads there.
#[test]
fn shipped_keys_stay_in_their_class_behind_the_users_own_links() {
    for at in [".netrc", ".ssh/authorized_keys", ".zshrc"] {
        let home = tempfile::tempdir().unwrap();
        let key = home.path().join(".ssh/id_ed25519");
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        std::fs::write(&key, "").unwrap();
        link(&key, &home.path().join(at));
        let r = FsResolver::new(vec![home.path().into()]).unwrap();
        let c = compile(&parse_ok(SHIPPED), &r).unwrap();
        assert_eq!(class_at(&c, &key), Some(class_for(&c, "cred.ssh")), "{at}");
        assert!(kept(&c).iter().any(|k| k.1 == "cred.ssh"), "{at}");
    }
}

/// The shipped web classes: `.env` as a link inside the document root keeps
/// its guard on reads, whoever made the link or the file. The class of the
/// root's tree has none.
#[test]
fn shipped_web_config_behind_a_link_keeps_its_guard_on_reads() {
    let t = tempfile::tempdir().unwrap();
    std::fs::create_dir(t.path().join("shared")).unwrap();
    let env = t.path().join("shared/env");
    std::fs::write(&env, "").unwrap();
    link("shared/env", &t.path().join(".env"));
    let roots = format!("roots = [\"{}\"]", t.path().display());
    let src = SHIPPED.replace("roots = [\"/var/www/html\"]", &roots);
    let fs = || FsResolver::new(vec![]).unwrap();
    for r in [&fs() as &dyn Resolver, &LinksOfOthers(fs(), "/".into())] {
        let c = compile(&parse_ok(&src), r).unwrap();
        assert_eq!(class_at(&c, &env), Some(class_for(&c, "web.appcfg")));
        assert_eq!(kept(&c), []);
    }
}

/// A class does not hold what it excludes, so no other class leaves it a
/// file that it would then not guard either.
#[test]
fn a_link_to_a_file_the_other_class_excludes_keeps_its_class() {
    let t = tempfile::tempdir().unwrap();
    let at = t.path().join("link");
    link("/etc/passwd", &at);
    let write = "hooks = [\"write\"]";
    let src = format!(
        "version = 2\n{}{}",
        class2("a", write, "\"/etc/\"", "exclude = [\"passwd\"]"),
        class2("b", write, &quote(&at, ""), ""),
    );
    let c = compile(&parse_ok(&src), &FsResolver::new(vec![]).unwrap()).unwrap();
    let key = fsid::inode_key_for(Path::new("/etc/passwd")).unwrap();
    assert_eq!(obj_class_of(&c, key), Some(class_for(&c, "b")));
    assert_eq!(kept(&c), []);
}

/// A link with a very long target is not followed name by name to its end.
/// It then counts as someone else's: the file stays in the class of its
/// directory, or in the link's where no other class holds it.
#[test]
fn a_very_long_link_gives_way_or_keeps_its_file() {
    let t = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t.path().join("d/e")).unwrap();
    std::fs::write(t.path().join("d/file"), "").unwrap();
    let at = t.path().join("link");
    link(format!("{}d/file", "d/../".repeat(700)), &at);
    let key = fsid::inode_key_for(&at).unwrap();
    let exec = "hooks = [\"file_exec\"]";
    let write = "hooks = [\"write\"]";
    for (dir, want, gone) in [("d", "a", vec![("b", "a")]), ("d/e", "b", vec![])] {
        let src = format!(
            "version = 2\n{}{}",
            class2("a", exec, &quote(&t.path().join(dir), "/"), ""),
            class2("b", write, &quote(&at, ""), "")
        );
        let c = compile(&parse_ok(&src), &FsResolver::new(vec![]).unwrap()).unwrap();
        assert_eq!(
            class_at(&c, &t.path().join("d/file")),
            Some(class_for(&c, want))
        );
        assert_eq!(kept(&c), gone, "{dir}");
        assert_eq!(obj_class_of(&c, key).is_some(), want == "b");
    }
}

/// How deep a class's entry for root's directory reaches is root's to say,
/// not that of a link the same class names.
#[test]
fn a_link_does_not_deepen_roots_entry_of_the_same_class() {
    let t = tempfile::tempdir().unwrap();
    link("/usr/bin", &t.path().join("link"));
    let both = format!("\"/usr/bin/\", {}", quote(&t.path().join("link"), "/**"));
    let c = compile_ab("\"/usr/**\"", &both, vec![]);
    let b = class_for(&c, "b");
    let rows: Vec<_> = c.dir_class.iter().filter(|e| e.1.class_id == b).collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1.depth, 1);
}

/// Both classes want a file that is only the user's to change. The
/// directory's class keeps it if it guards reads, or if the link is no better
/// than a hard link that it would see being made; else the link's class gets
/// it, unless the link is someone else's from outside.
#[test]
fn who_gets_a_users_file_behind_a_link() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("dir");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("file"), "").unwrap();
    let (inside, outside) = (dir.join("link"), t.path().join("link"));
    link("file", &inside);
    link("dir/file", &outside);
    for (hook, at, own, want) in [
        ("file_open", &inside, true, "a"),
        ("file_open", &outside, true, "a"),
        ("inode_link", &inside, true, "b"),
        ("inode_link", &inside, false, "b"),
        ("inode_link", &outside, true, "a"),
        ("file_exec", &inside, false, "b"),
        ("file_exec", &outside, true, "b"),
        ("file_exec", &outside, false, "a"),
    ] {
        let src = format!(
            "version = 2\n{}{}",
            class2("a", &format!("hooks = [{hook:?}]"), &quote(&dir, "/"), ""),
            class2("b", "hooks = [\"write\"]", &quote(at, ""), "")
        );
        let r = FsResolver::new(vec![]).unwrap();
        let others = LinksOfOthers(FsResolver::new(vec![]).unwrap(), "/".into());
        let r: &dyn Resolver = if own { &r } else { &others };
        let c = compile(&parse_ok(&src), r).unwrap();
        let what = format!("{hook} {} own={own}", at.display());
        let got = class_at(&c, &dir.join("file"));
        assert_eq!(got, Some(class_for(&c, want)), "{what}");
        assert_eq!(kept(&c).len(), usize::from(want == "a"), "{what}");
    }
}

/// The kernel's walk ends at the root of a filesystem, so a directory above
/// the mount point does not hold what is on it.
#[test]
fn directories_above_a_mount_point_hold_nothing_on_it() {
    let dev = |p: &str| std::fs::metadata(p).unwrap().dev();
    if dev("/dev/shm") == dev("/dev") {
        eprintln!("skipped: /dev/shm is no mount of its own");
        return;
    }
    let t = tempfile::tempdir_in("/dev/shm").unwrap();
    let file = t.path().join("file");
    std::fs::write(&file, "").unwrap();
    let r = FsResolver::new(vec![]).unwrap();
    let found = r
        .paths(
            &[file.display().to_string()],
            &[],
            &Hold::first(OBJ_CLASS_ROWS),
        )
        .objects;
    let key = |p: &Path| fsid::inode_key_for(p).unwrap();
    assert_eq!(found[0].dirs, [key(t.path()), key(Path::new("/dev/shm"))]);
}

/// Of the paths by which one class reaches a file, the best counts, whichever
/// comes first.
#[test]
fn a_file_counts_by_the_best_path_its_class_has() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("t/z");
    std::fs::create_dir(home.path().join("t")).unwrap();
    std::fs::write(&file, "").unwrap();
    link("z", &home.path().join("t/a"));
    let src = format!(
        "version = 2\n{}{}",
        class2("dir", "hook = \"file_open\"", "\"~/t/\"", ""),
        class2("files", "hook = \"file_open\"", "\"~/t/*\"", ""),
    );
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let c = compile(&parse_ok(&src), &r).unwrap();
    assert_eq!(kept(&c), []);
    assert_eq!(class_at(&c, &file), Some(class_for(&c, "files")));
}

/// When not all of a home's files fit, those that a link leads to go first:
/// from what is held of one class, and from the rows of all.
#[test]
fn files_come_before_what_links_lead_to_when_not_all_fit() {
    let home = tempfile::tempdir().unwrap();
    pub_files(&home.path().join("o"), OBJ_CLASS_ROWS);
    std::fs::create_dir(home.path().join("t")).unwrap();
    for i in 0..OBJ_CLASS_ROWS {
        link(
            format!("../o/{i:05}.pub"),
            &home.path().join(format!("t/{i:05}")),
        );
    }
    std::fs::write(home.path().join("t/z"), "").unwrap();
    std::fs::write(home.path().join("t2"), "").unwrap();
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let found = r.paths(&["~/t/*".into()], &[], &Hold::first(OBJ_CLASS_ROWS));
    assert_eq!((found.objects.len(), found.more), (OBJ_CLASS_ROWS, 1));
    let z = fsid::inode_key_for(&home.path().join("t/z")).unwrap();
    assert!(found.objects.iter().any(|f| f.key == z), "not held");

    let src = format!(
        "version = 2\n{}{}",
        class2("a", "hook = \"file_open\"", "\"~/t2\"", ""),
        class2("b", "hook = \"file_open\"", "\"~/t/*\"", ""),
    );
    let c = compile(&parse_ok(&src), &r).unwrap();
    assert_eq!(c.obj_class.len(), OBJ_CLASS_ROWS);
    assert_eq!(obj_class_of(&c, z), Some(class_for(&c, "b")));
}

/// A directory in a home that is itself a link does not hold its files
/// against other classes, so the policy says to name the real one.
#[test]
fn a_linked_directory_in_a_home_is_reported() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join("dotfiles/ssh")).unwrap();
    std::fs::create_dir(home.path().join("real")).unwrap();
    link("dotfiles/ssh", &home.path().join(".ssh"));
    link(outside.path(), &home.path().join("away"));
    let compiled = |paths: &str| {
        let src = format!(
            "version = 2\n{}",
            class2("keys", "hook = \"file_open\"", paths, "")
        );
        let r = FsResolver::new(vec![home.path().into()]).unwrap();
        compile(&parse_ok(&src), &r).unwrap()
    };
    let linked = Warning::LinkedDirectory {
        class: "keys".into(),
        path: home.path().join(".ssh"),
        count: 1,
    };
    let c = compiled("\"~/.ssh/\"");
    assert_eq!((&c.warnings[..], c.dir_class.len()), (&[linked][..], 1));
    let text = c.warnings[0].to_string();
    assert!(text.contains(".ssh") && text.contains("symlink"), "{text}");
    for paths in ["\"~/real/\"", "\"~/.ssh/\", \"~/dotfiles/ssh/\""] {
        let c = compiled(paths);
        assert_eq!((c.warnings, c.dir_class.len()), (vec![], 1), "{paths}");
    }
    let left = Warning::SymlinkEscapesHome {
        class: "keys".into(),
        path: home.path().join("away"),
        count: 1,
    };
    let c = compiled("\"~/away/\", \"~/real/\"");
    assert_eq!((&c.warnings[..], c.dir_class.len()), (&[left][..], 1));
}

/// An excluded file is looked up like any other: it stays in the class of a
/// nearer directory. A link with an excluded name gives no row, so what it
/// leads to keeps the class it has by its name.
#[test]
fn an_excluded_file_comes_with_its_directories_and_no_link() {
    let home = tempfile::tempdir().unwrap();
    let at = |name: &str| home.path().join(name);
    std::fs::create_dir_all(at("t/near")).unwrap();
    std::fs::create_dir(at("o")).unwrap();
    for file in ["t/x.pub", "t/near/y.pub", "o/guarded"] {
        std::fs::write(at(file), "").unwrap();
    }
    link(at("o/guarded"), &at("t/z.pub"));
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let (mut files, more) = r.excluded_files(&[("~/t/".into(), 2)], &["*.pub".into()], 9);
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let key = |name: &str| fsid::inode_key_for(&at(name)).unwrap();
    let got: Vec<_> = files.iter().map(|f| (&f.path, f.key)).collect();
    let (x, y) = (at("t/x.pub"), at("t/near/y.pub"));
    assert_eq!(
        (got, more),
        (vec![(&y, key("t/near/y.pub")), (&x, key("t/x.pub"))], 0)
    );
    assert_eq!(files[0].dirs[..2], [key("t/near"), key("t")]);
    assert_eq!(files[1].dirs[0], key("t"));

    let src = format!(
        "version = 2\n{}{}{}",
        class2(
            "a",
            "hook = \"file_open\"",
            "\"~/t/**\"",
            "exclude = [\"*.pub\"]"
        ),
        class2("b", "hook = \"file_open\"", "\"~/t/near/\"", ""),
        "[[object_class]]\nid = \"n\"\nhooks = [\"write\"]\npaths = []\nnames = [\"guarded\"]\n",
    );
    let c = compile(&parse_ok(&src), &r).unwrap();
    assert_eq!(c.obj_class, [(key("t/x.pub"), CLASS_EXCLUDED)]);
}

/// Two homes, `a` and `a/b`: a link in `a` to something in `a/b` stays in
/// `a`, and `a` comes first.
fn nested_homes() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = a.join("b");
    std::fs::create_dir_all(&b).unwrap();
    (dir, a, b)
}

fn key_of(path: &Path) -> InodeKey {
    fsid::inode_key_for(path).unwrap()
}

/// The homes take turns for the rows of a map. A file that is reached from
/// two of them has its turn in each, so a second path to it from a home with
/// many files does not cost it its row.
#[test]
fn a_path_from_another_home_costs_a_file_nothing() {
    // The path in `a` is the last of as many as there are rows.
    let check = |a: &Path, b: &Path, body: &str, file: &Path, want: Option<u32>| {
        let r = FsResolver::new(vec![a.into(), b.into()]).unwrap();
        let c = compile(&parse_ok(&format!("version = 2\n{body}")), &r).unwrap();
        assert!(left_out(&c), "{body}: all rows fit");
        let class = obj_class_of(&c, key_of(file));
        assert_eq!(class, want.or(Some(1)), "{body}: {:?}", c.warnings);
    };
    let hook = "hook = \"file_open\"";

    // Separate homes and an absolute entry, a symlink.
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    pub_files(&a.join("t"), OBJ_CLASS_ROWS - 1);
    pub_files(&b.join("t"), 2);
    let file = b.join("t/00000.pub");
    link(&file, &a.join("t/z.pub"));
    let all = format!("\"{}/*/t/*\"", dir.path().display());
    check(&a, &b, &class2("c", hook, &all, ""), &file, None);

    // A hard link.
    std::fs::remove_file(a.join("t/z.pub")).unwrap();
    std::fs::hard_link(&file, a.join("t/z.pub")).unwrap();
    check(&a, &b, &class2("c", hook, "\"~/t/*\"", ""), &file, None);
    // The same for a file that a class excludes.
    let excluded = class2("c", hook, "\"~/t/\"", "exclude = [\"*.pub\"]");
    check(&a, &b, &excluded, &file, Some(CLASS_EXCLUDED));

    // Both paths are links.
    let (_dir, a, b) = nested_homes();
    pub_files(&a.join("t"), OBJ_CLASS_ROWS - 1);
    pub_files(&b.join("t"), 1);
    std::fs::write(b.join("file"), "").unwrap();
    link("../file", &b.join("t/link"));
    link("../b/file", &a.join("t/z"));
    let class = class2("c", hook, "\"~/t/*\"", "");
    check(&a, &b, &class, &b.join("file"), None);
}

/// The same for the shipped policy.
#[test]
fn a_path_from_another_home_costs_a_shipped_class_nothing() {
    let (_dir, a, b) = nested_homes();
    for i in 0..OBJ_CLASS_ROWS - 1 {
        std::fs::write(a.join(format!(".claude.json{i:05}")), "").unwrap();
    }
    let file = b.join(".claude.json");
    std::fs::write(&file, "").unwrap();
    std::fs::write(b.join(".npmrc"), "").unwrap();
    for hard in [false, true] {
        let at = a.join(".claude.jsonz");
        if hard {
            std::fs::remove_file(&at).unwrap();
            std::fs::hard_link(&file, &at).unwrap();
        } else {
            link(&file, &at);
        }
        let r = FsResolver::new(vec![a.clone(), b.clone()]).unwrap();
        let c = compile(&parse_ok(SHIPPED), &r).unwrap();
        assert!(left_out(&c));
        assert!(obj_class_of(&c, key_of(&file)).is_some(), "hard: {hard}");
    }
}

/// The same for directories and for names in them that do not exist.
#[test]
fn a_path_from_another_home_costs_a_directory_nothing() {
    let (_dir, a, b) = nested_homes();
    std::fs::create_dir(a.join("t")).unwrap();
    std::fs::create_dir_all(b.join("t/0")).unwrap();
    std::fs::create_dir(b.join("dir")).unwrap();
    link("../dir", &b.join("t/link"));
    link("../b/dir", &a.join("t/z"));
    let key = key_of(&b.join("dir"));
    let r = FsResolver::new(vec![a.clone(), b]).unwrap();
    // The path in `a` is the last of as many as there are `rows`.
    let compiled = |paths: &str, rows: usize| {
        for i in 0..rows - 1 {
            std::fs::create_dir_all(a.join(format!("t/{i:05}"))).unwrap();
        }
        let class = class2("c", "hook = \"file_open\"", paths, "");
        let c = compile(&parse_ok(&format!("version = 2\n{class}")), &r).unwrap();
        assert!(left_out(&c), "{paths}: all rows fit");
        c
    };
    let c = compiled("\"~/t/*/absent\"", NAMED_ROWS);
    let named = c.named.iter().any(|e| e.0.dir == key);
    let c = compiled("\"~/t/*/\"", DIR_CLASS_ROWS);
    let dir = c.dir_class.iter().any(|e| e.0 == key);
    assert_eq!((named, dir), (true, true));
}

/// Nor does it get either home more rows: each path takes a turn of the home
/// it is in.
#[test]
fn a_path_to_another_home_takes_a_turn_of_its_own() {
    const LINKS: usize = 1000;
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    pub_files(&a.join("t"), OBJ_CLASS_ROWS);
    pub_files(&b.join("t"), OBJ_CLASS_ROWS);
    // The last files of `b`, by the first names in `a`.
    for i in 0..LINKS {
        let to = b.join(format!("t/{:05}.pub", OBJ_CLASS_ROWS - 1 - i));
        std::fs::hard_link(to, a.join(format!("t/+{i:05}.pub"))).unwrap();
    }
    let r = FsResolver::new(vec![a.clone(), b.clone()]).unwrap();
    let class = class2("c", "hook = \"file_open\"", "\"~/t/*\"", "");
    let c = compile(&parse_ok(&format!("version = 2\n{class}")), &r).unwrap();
    let rows = |home: &Path| {
        let keys = (0..OBJ_CLASS_ROWS).map(|i| key_of(&home.join(format!("t/{i:05}.pub"))));
        keys.filter(|k| obj_class_of(&c, *k).is_some()).count()
    };
    let share = OBJ_CLASS_ROWS / 2;
    assert_eq!((rows(&a), rows(&b)), (share - LINKS, share + LINKS));
}

/// A user's link to a file of their own keeps its class when someone else
/// has a link to that file as well.
#[test]
fn a_second_link_to_a_file_does_not_undo_the_owners() {
    let (_dir, a, b) = nested_homes();
    for dir in [a.join("t"), b.join("t"), b.join("o")] {
        std::fs::create_dir(dir).unwrap();
    }
    std::fs::write(b.join("o/file"), "").unwrap();
    link("../o/file", &b.join("t/link"));
    let src = format!(
        "version = 2\n{}{}",
        class2("links", "hooks = [\"write\"]", "\"~/t/*\"", ""),
        class2("tree", "hooks = [\"write\"]", &quote(&b.join("o"), "/"), ""),
    );
    for second in [false, true] {
        if second {
            link("../b/o/file", &a.join("t/link"));
        }
        let r = FsResolver::new(vec![a.clone(), b.clone()]).unwrap();
        let r = LinksOfOthers(r, a.join("t"));
        let c = compile(&parse_ok(&src), &r).unwrap();
        let class = obj_class_of(&c, key_of(&b.join("o/file")));
        let want = Some(class_for(&c, "links"));
        assert_eq!(class, want, "second: {second}: {:?}", c.warnings);
    }
}

/// [`FsResolver::dirs`] and [`FsResolver::dirs_without`] hold as many for
/// each home as their map has rows, and count the rest.
#[test]
fn directories_are_held_up_to_the_rows_of_the_map() {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    for i in 0..DIR_CLASS_ROWS + 5 {
        std::fs::create_dir_all(dir.path().join(format!("t/{i:05}"))).unwrap();
    }
    std::fs::create_dir_all(other.path().join("t/one")).unwrap();
    let r = FsResolver::new(vec![dir.path().into(), other.path().into()]).unwrap();
    let all = r.dirs(&["~/t/*/".into()], &Hold::first(DIR_CLASS_ROWS));
    assert_eq!((all.objects.len(), all.more), (DIR_CLASS_ROWS + 1, 5));
    let (absent, more) = r.dirs_without("~/t/*/", "absent", &Hold::first(NAMED_ROWS));
    assert_eq!(absent.len(), NAMED_ROWS + 1);
    assert_eq!(more, DIR_CLASS_ROWS + 5 - NAMED_ROWS);
}

/// [`FsResolver`], with a file that appears or goes while it is asked.
struct Meanwhile(FsResolver, PathBuf, std::cell::Cell<u32>, u32);

impl Meanwhile {
    /// The change is just before the search with the number `self.3`.
    fn next(&self) {
        self.2.set(self.2.get() + 1);
        if self.2.get() == self.3 && std::fs::remove_file(&self.1).is_err() {
            std::fs::write(&self.1, "").unwrap();
        }
    }
}

impl Resolver for Meanwhile {
    fn paths(&self, globs: &[String], exclude: &[String], hold: &Hold) -> Matches {
        self.next();
        self.0.paths(globs, exclude, hold)
    }
    fn dirs(&self, globs: &[String], hold: &Hold) -> Matches {
        self.0.dirs(globs, hold)
    }
    fn dirs_without(&self, glob: &str, name: &str, hold: &Hold) -> (Vec<Found>, usize) {
        self.next();
        self.0.dirs_without(glob, name, hold)
    }
    fn home_of(&self, path: &Path) -> Option<&Path> {
        self.0.home_of(path)
    }
    fn root_only(&self, path: &Path) -> bool {
        self.0.root_only(path)
    }
    fn exe(&self, name: &str) -> Vec<InodeKey> {
        self.0.exe(name)
    }
}

/// A file created or removed while the policy compiles has a row by its key
/// or by its name.
#[test]
fn a_file_that_changes_during_the_compile_has_a_row() {
    for (exists, search) in [(false, 2), (false, 3), (true, 2), (true, 3)] {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(".token");
        if exists {
            std::fs::write(&file, "").unwrap();
        }
        let r = FsResolver::new(vec![home.path().into()]).unwrap();
        let r = Meanwhile(r, file.clone(), Default::default(), search);
        let class = class2("c", "hook = \"file_open\"", "\"~/.token\"", "");
        let c = compile(&parse_ok(&format!("version = 2\n{class}")), &r).unwrap();
        assert_ne!(file.exists(), exists);
        let by_key = !exists && obj_class_of(&c, key_of(&file)).is_some();
        assert!(by_key || !c.named.is_empty(), "{exists} {search}: {c:?}");
    }
}

/// The class the kernel gives `file`, whose path has no links: that of its
/// row, or else of the nearest directory whose depth reaches it.
fn guard_of<'a>(c: &'a CompiledPolicy, file: &Path) -> Option<&'a str> {
    if let Some(id) = obj_class_of(c, key_of(file)) {
        return c.class_name(id);
    }
    let above = file.ancestors().skip(1).map(key_of).zip(1..);
    let mut held = above.filter_map(|(key, level)| {
        let row = c.dir_class.iter().find(|e| e.0 == key)?;
        (row.1.depth >= level).then_some(row.1.class_id)
    });
    held.next().and_then(|id| c.class_name(id))
}

/// Nor when both links count for the same home, or for none: the owner's
/// decides, wherever the other one sorts. The same for a directory and for a
/// name that does not exist.
#[test]
fn a_second_link_in_the_same_home_does_not_undo_the_owners() {
    for homes in [false, true] {
        for second in [None, Some("a"), Some("z")] {
            let t = tempfile::tempdir().unwrap();
            let at = |name: &str| t.path().join(name);
            for dir in ["v/app/shared", "v/app/real", "a", "z"] {
                std::fs::create_dir_all(at(dir)).unwrap();
            }
            for file in ["v/app/shared/env", "v/app/real/f"] {
                std::fs::write(at(file), "").unwrap();
            }
            link("shared/env", &at("v/app/.env"));
            link("real", &at("v/app/keys"));
            if let Some(other) = second {
                link(at("v/app/shared/env"), &at(other).join(".env"));
                link(at("v/app/real"), &at(other).join("keys"));
            }
            let env = ["/*/.env", "/*/app/.env", "/*/keys/", "/*/app/keys/"];
            let env = env.map(|end| quote(t.path(), end)).join(", ");
            let absent = ["/*/keys/absent", "/*/app/keys/absent"];
            let absent = absent.map(|end| quote(t.path(), end)).join(", ");
            let tree = quote(t.path(), "/*/app/**");
            let src = format!(
                "version = 2\n{}{}{}",
                class2("tree", "hooks = [\"write\", \"namespace\"]", &tree, ""),
                class2("env", "hook = \"file_open\"", &env, ""),
                class2("names", "hook = \"file_open\"", &absent, ""),
            );
            let homes = homes.then(|| t.path().to_path_buf()).into_iter();
            let r = FsResolver::new(homes.collect()).unwrap();
            let c = compile(&parse_ok(&src), &r).unwrap();
            let what = format!("{second:?}: {:?}", c.warnings);
            for file in ["v/app/shared/env", "v/app/real/f"] {
                assert_eq!(guard_of(&c, &at(file)), Some("env"), "{file} {what}");
            }
            let row = c
                .named
                .iter()
                .find(|e| e.0.dir == key_of(&at("v/app/real")));
            let class = row.and_then(|e| c.class_name(e.1));
            assert_eq!(class, Some("names"), "{what}");
        }
    }
}

/// The same for the shipped policy.
#[test]
fn a_second_link_does_not_undo_the_owners_in_the_document_root() {
    let t = tempfile::tempdir().unwrap();
    let web = t.path().join("www/html");
    for dir in ["shared", "sites/x", "../config"] {
        std::fs::create_dir_all(web.join(dir)).unwrap();
    }
    let file = web.join("shared/settings.php");
    std::fs::write(&file, "").unwrap();
    link(
        "../../shared/settings.php",
        &web.join("sites/x/settings.php"),
    );
    let src = SHIPPED.replace("/var/www/html", web.to_str().unwrap());
    for second in [false, true] {
        if second {
            link(&file, &t.path().join("www/config/database1.yml"));
        }
        let r = FsResolver::new(vec![]).unwrap();
        let c = compile(&parse_ok(&src), &r).unwrap();
        assert_eq!(guard_of(&c, &file), Some("web.appcfg"), "{second}");
    }
}

/// An entry reaches as deep through a user's link to a directory of their own
/// as it does without one, but not through the link of someone else.
#[test]
fn an_entry_keeps_its_depth_through_the_owners_link() {
    let t = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t.path().join("a/x")).unwrap();
    let file = t.path().join("a/x/f");
    std::fs::write(&file, "").unwrap();
    link("a", &t.path().join("b"));
    let class = class2("c", "hook = \"file_open\"", "\"~/a/\", \"~/b/**\"", "");
    let p = parse_ok(&format!("version = 2\n{class}"));
    let r = || FsResolver::new(vec![t.path().into()]).unwrap();
    let c = compile(&p, &r()).unwrap();
    assert_eq!(guard_of(&c, &file), Some("c"), "{:?}", c.warnings);
    let c = compile(&p, &LinksOfOthers(r(), "/".into())).unwrap();
    assert_eq!(guard_of(&c, &file), None);

    // The shipped policy.
    let home = t.path().join("h");
    std::fs::create_dir_all(home.join(".anthropic/configs")).unwrap();
    std::fs::create_dir(home.join(".config")).unwrap();
    let file = home.join(".anthropic/configs/key");
    std::fs::write(&file, "").unwrap();
    link("../.anthropic", &home.join(".config/anthropic"));
    let r = FsResolver::new(vec![home]).unwrap();
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    assert_eq!(guard_of(&c, &file), Some("cred.agent-tokens"));
}

/// A linked directory gives way to a class that covers what is in it, not to
/// one that covers only the directory.
#[test]
fn a_linked_directory_gives_way_only_to_a_class_that_covers_its_files() {
    for (end, want) in [("/d/", "b"), ("/d/**", "a")] {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("d/real")).unwrap();
        let file = t.path().join("d/real/f");
        std::fs::write(&file, "").unwrap();
        link("real", &t.path().join("d/linked"));
        let src = format!(
            "version = 2\n{}{}",
            class2("a", "hook = \"file_open\"", &quote(t.path(), end), ""),
            class2(
                "b",
                "hook = \"file_open\"",
                &quote(t.path(), "/d/linked/"),
                ""
            ),
        );
        let c = compile(&parse_ok(&src), &FsResolver::new(vec![]).unwrap()).unwrap();
        assert_eq!(guard_of(&c, &file), Some(want), "{end}: {:?}", c.warnings);
        let gave_way = if want == "a" {
            vec![("b", "a")]
        } else {
            vec![]
        };
        assert_eq!(kept(&c), gave_way, "{end}");
    }

    // The shipped policy.
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".claude/real")).unwrap();
    let file = home.path().join(".claude/real/hook.sh");
    std::fs::write(&file, "").unwrap();
    link("real", &home.path().join(".claude/hooks"));
    let r = FsResolver::new(vec![home.path().into()]).unwrap();
    let c = compile(&parse_ok(SHIPPED), &r).unwrap();
    assert_eq!(guard_of(&c, &file), Some("persist.agent-config"));
    assert_eq!(kept(&c), []);
}

/// A link that takes a file out of the class of its directory is reported.
#[test]
fn a_link_that_takes_a_file_from_its_directorys_class_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let web = t.path().join("www/html");
    std::fs::create_dir_all(web.join("sites/x")).unwrap();
    std::fs::write(web.join("index.php"), "").unwrap();
    let src = SHIPPED.replace("/var/www/html", web.to_str().unwrap());
    let compiled = || compile(&parse_ok(&src), &FsResolver::new(vec![]).unwrap()).unwrap();
    let told = |c: &CompiledPolicy| {
        let texts = c.warnings.iter().map(ToString::to_string);
        texts
            .filter(|w| w.contains("sites/x/settings.php"))
            .collect::<Vec<_>>()
    };
    let c = compiled();
    assert_eq!(guard_of(&c, &web.join("index.php")), Some("web.docroot"));
    assert!(told(&c).is_empty(), "{:?}", told(&c));
    let at = web.join("sites/x/settings.php");
    link("../../index.php", &at);
    let c = compiled();
    assert_eq!(guard_of(&c, &web.join("index.php")), Some("web.appcfg"));
    let told = told(&c);
    assert_eq!(told.len(), 1, "{told:?}");
    for part in ["web.docroot", "web.appcfg"] {
        assert!(told[0].contains(part), "{told:?}");
    }
    // Not for a file at its own place.
    std::fs::remove_file(&at).unwrap();
    std::fs::write(&at, "").unwrap();
    let texts = compiled().warnings;
    assert!(
        texts
            .iter()
            .all(|w| !w.to_string().contains("settings.php"))
    );
}
