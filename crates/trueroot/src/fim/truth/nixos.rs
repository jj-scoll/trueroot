//! The running NixOS generation: `/run/current-system`.
//!
//! Nothing is remembered here; the expected state is derived from the
//! generation each time. Two things are derived:
//!
//! - An `/etc` entry the activation links: `/etc/<x>` is a symlink to
//!   `/etc/static/<x>` (or straight to the store for a `direct-symlink`
//!   entry), and `/etc/static` points at the generation's `etc` tree.
//!   Entries the activation copies (those with a `.mode` file) and real
//!   directories are not answered.
//! - The kernel and initrd on the ESP: the files `boot.json` names, under
//!   the name systemd-boot's installer gives them, compared by content.
//!
//! The link layout and the ESP naming are from reading the activation
//! scripts, not from a specification; a name that does not match answers
//! `Unknown`, never a match.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use trueroot_events::{FimState, FimStrength};

use crate::fim::hasher;
use crate::fim::judge::TruthAnswer;
use crate::fim::truth::{SourceState, TruthSource, truth_of, under};
use crate::token_bucket::TokenBucket;

const SYSTEM: &str = "/run/current-system";
const ETC_STATIC: &str = "/etc/static";
const BOOTSPEC: &str = "org.nixos.bootspec.v1";

pub struct Generation {
    root: PathBuf,
    system: PathBuf,
    state: SourceState,
    /// The generation's `etc` tree, when `/etc/static` exists.
    etc: Option<PathBuf>,
    /// What `/etc/static` should point at.
    static_target: Option<String>,
    /// ESP file name to the store file it is a copy of.
    esp: Vec<(String, String)>,
    /// SHA-256 of a store file, by store path. Store files do not change.
    hashes: Mutex<HashMap<String, Option<String>>>,
}

/// `/nix/store/<hash>-<name>/<file>` as systemd-boot's installer names its
/// copy on the ESP: `<hash>-<name>-<file>.efi`.
fn esp_name(store_path: &str) -> Option<String> {
    let rest = store_path.strip_prefix("/nix/store/")?;
    let (dir, file) = rest.split_once('/')?;
    (!dir.is_empty() && !file.is_empty() && !file.contains('/'))
        .then(|| format!("{dir}-{file}.efi"))
}

fn link_target(path: &Path) -> Option<String> {
    let t = fs::read_link(path).ok()?;
    Some(String::from_utf8_lossy(t.as_os_str().as_bytes()).into_owned())
}

impl Generation {
    /// Reads nothing until [`TruthSource::refresh`].
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            system: under(root, SYSTEM),
            state: SourceState::Absent,
            etc: None,
            static_target: None,
            esp: Vec::new(),
            hashes: Mutex::new(HashMap::new()),
        }
    }

    /// A path below `/nix/store` as the generation names it, under the
    /// fixture root.
    fn store(&self, path: &str) -> PathBuf {
        under(&self.root, path)
    }

    fn load(&mut self) -> io::Result<()> {
        let system =
            link_target(&self.system).map_or_else(|| self.system.clone(), |t| self.store(&t));
        let etc_link = system.join("etc");
        let target = link_target(&etc_link);
        let etc = target
            .as_deref()
            .map_or_else(|| etc_link.clone(), |t| self.store(t));
        fs::metadata(&etc)?;
        if fs::symlink_metadata(under(&self.root, ETC_STATIC)).is_ok() {
            self.etc = Some(etc);
            self.static_target = target;
        }
        // A generation without a bootspec still answers for /etc.
        if let Ok(text) = fs::read_to_string(system.join("boot.json"))
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
        {
            for key in ["kernel", "initrd"] {
                if let Some(store_path) = v[BOOTSPEC][key].as_str()
                    && let Some(name) = esp_name(store_path)
                {
                    self.esp.push((name, store_path.to_owned()));
                }
            }
        }
        Ok(())
    }

    /// The symlink target the activation gives `/etc/<rel>`; `None` when
    /// that is not something this source computes.
    fn etc_target(&self, rel: &Path) -> Option<String> {
        let etc = self.etc.as_ref()?;
        if rel.as_os_str().is_empty()
            || !rel.components().all(|c| matches!(c, Component::Normal(_)))
        {
            return None;
        }
        // Every directory above the entry must be a real directory of the
        // tree: below a linked one the path is in the store itself.
        let mut at = etc.clone();
        if let Some(parent) = rel.parent() {
            for c in parent.components() {
                at.push(c);
                if !fs::symlink_metadata(&at).ok()?.is_dir() {
                    return None;
                }
            }
        }
        let entry = etc.join(rel);
        let md = fs::symlink_metadata(&entry).ok()?;
        if md.is_dir() {
            return None;
        }
        // `<x>.mode`, `.uid` and `.gid` describe `<x>`; they are not
        // entries themselves.
        for ext in ["mode", "uid", "gid"] {
            if rel.extension().is_some_and(|e| e == ext)
                && fs::symlink_metadata(entry.with_extension("")).is_ok()
            {
                return None;
            }
        }
        let mut mode = entry.clone().into_os_string();
        mode.push(".mode");
        match fs::read_to_string(&mode) {
            Ok(m) if m.trim() == "direct-symlink" => link_target(&entry),
            Ok(_) => None,
            Err(_) => Some(format!("{ETC_STATIC}/{}", rel.to_string_lossy())),
        }
    }

    fn store_sha256(&self, store_path: &str) -> Option<String> {
        let mut cache = self.hashes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(known) = cache.get(store_path) {
            return known.clone();
        }
        let now = Instant::now();
        let mut unlimited = TokenBucket::new(u64::MAX / 4, u64::MAX / 4, now);
        let sha = fs::File::open(self.store(store_path))
            .and_then(|mut f| hasher::sha256_stream(&mut f, &mut unlimited, Instant::now))
            .ok();
        cache.insert(store_path.to_owned(), sha.clone());
        sha
    }

    fn esp_answer(&self, path: &Path, new: &FimState) -> Option<TruthAnswer> {
        if !path.parent()?.ends_with("EFI/nixos") {
            return None;
        }
        let name = path.file_name()?.to_str()?;
        let (_, store_path) = self.esp.iter().find(|(n, _)| n == name)?;
        let want = self.store_sha256(store_path)?;
        let truth = truth_of(self, None);
        Some(
            if new.r#type.as_deref() == Some("file") && new.sha256.as_deref() == Some(&want) {
                TruthAnswer::Match(truth)
            } else {
                TruthAnswer::Mismatch(truth)
            },
        )
    }
}

impl TruthSource for Generation {
    fn name(&self) -> &'static str {
        "nixos"
    }

    fn strength(&self) -> FimStrength {
        FimStrength::Computed
    }

    fn state(&self) -> SourceState {
        self.state.clone()
    }

    fn refresh(&mut self) {
        self.etc = None;
        self.static_target = None;
        self.esp.clear();
        self.hashes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if fs::symlink_metadata(&self.system).is_err() {
            self.state = SourceState::Absent;
            return;
        }
        self.state = match self.load() {
            Ok(()) => SourceState::Ok,
            Err(e) => SourceState::Unavailable(format!("reading the generation's etc tree: {e}")),
        };
    }

    fn lookup(&self, path: &Path, new: &FimState, _md5: Option<&str>) -> TruthAnswer {
        if self.state != SourceState::Ok {
            return TruthAnswer::Unknown;
        }
        let want = if path == Path::new(ETC_STATIC) {
            self.static_target.clone()
        } else if let Ok(rel) = path.strip_prefix("/etc") {
            self.etc_target(rel)
        } else {
            return self.esp_answer(path, new).unwrap_or(TruthAnswer::Unknown);
        };
        let Some(want) = want else {
            return TruthAnswer::Unknown;
        };
        let truth = truth_of(self, None);
        if new.r#type.as_deref() == Some("symlink") && new.target_path.as_deref() == Some(&want) {
            TruthAnswer::Match(truth)
        } else {
            TruthAnswer::Mismatch(truth)
        }
    }

    fn db_paths(&self) -> Vec<PathBuf> {
        vec![self.system.clone()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use trueroot_events::FimTruth;

    /// A root that looks like a NixOS host: a generation with an `etc`
    /// tree and a `boot.json`, and `/etc/static`.
    fn root() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let store = r.join("nix/store");
        let etc = store.join("aaa-etc/etc");
        fs::create_dir_all(etc.join("ssh")).unwrap();
        // Entries are links into the store (dangling here: never followed).
        symlink("/nix/store/bbb-os-release", etc.join("os-release")).unwrap();
        symlink("/nix/store/ccc-sshd_config", etc.join("ssh/sshd_config")).unwrap();
        symlink("/nix/store/ddd-pam.d", etc.join("pam.d")).unwrap();
        // A copied file: the store link plus its mode, uid and gid.
        symlink("/nix/store/eee-shadow-seed", etc.join("seed")).unwrap();
        fs::write(etc.join("seed.mode"), "0600\n").unwrap();
        fs::write(etc.join("seed.uid"), "0\n").unwrap();
        fs::write(etc.join("seed.gid"), "0\n").unwrap();
        // A link that points straight into the store.
        symlink("/nix/store/fff-direct", etc.join("direct")).unwrap();
        fs::write(etc.join("direct.mode"), "direct-symlink\n").unwrap();

        let system = store.join("ggg-nixos-system");
        fs::create_dir_all(&system).unwrap();
        symlink("/nix/store/aaa-etc/etc", system.join("etc")).unwrap();
        fs::create_dir_all(store.join("hhh-linux-6.18")).unwrap();
        fs::write(store.join("hhh-linux-6.18/bzImage"), "abc").unwrap();
        fs::write(
            system.join("boot.json"),
            r#"{"org.nixos.bootspec.v1":{"kernel":"/nix/store/hhh-linux-6.18/bzImage","initrd":"/nix/store/iii-initrd/initrd","label":"x"}}"#,
        )
        .unwrap();
        fs::create_dir_all(r.join("run")).unwrap();
        symlink("/nix/store/ggg-nixos-system", r.join("run/current-system")).unwrap();
        fs::create_dir_all(r.join("etc")).unwrap();
        symlink("/nix/store/aaa-etc/etc", r.join("etc/static")).unwrap();
        d
    }

    fn generation(root: &Path) -> Generation {
        let mut g = Generation::new(root);
        g.refresh();
        g
    }

    fn link(target: &str) -> FimState {
        FimState {
            r#type: Some("symlink".into()),
            target_path: Some(target.into()),
            ..FimState::default()
        }
    }

    fn truth() -> FimTruth {
        FimTruth {
            source: "nixos".into(),
            strength: FimStrength::Computed,
            package: None,
        }
    }

    fn ask(g: &Generation, path: &str, new: &FimState) -> TruthAnswer {
        g.lookup(Path::new(path), new, None)
    }

    #[test]
    fn nixos_etc_symlink_target_is_computed() {
        let d = root();
        let g = generation(d.path());
        assert_eq!(g.state(), SourceState::Ok);
        assert_eq!(g.strength(), FimStrength::Computed);
        let m = TruthAnswer::Match(truth());
        assert_eq!(
            ask(&g, "/etc/os-release", &link("/etc/static/os-release")),
            m
        );
        assert_eq!(
            ask(
                &g,
                "/etc/ssh/sshd_config",
                &link("/etc/static/ssh/sshd_config")
            ),
            m
        );
        // A whole directory the generation provides is one link.
        assert_eq!(ask(&g, "/etc/pam.d", &link("/etc/static/pam.d")), m);
        assert_eq!(ask(&g, "/etc/static", &link("/nix/store/aaa-etc/etc")), m);
        assert_eq!(ask(&g, "/etc/direct", &link("/nix/store/fff-direct")), m);

        // Pointing anywhere else, or replaced by a file, is not the
        // generation's state.
        let no = TruthAnswer::Mismatch(truth());
        assert_eq!(ask(&g, "/etc/os-release", &link("/tmp/evil")), no);
        assert_eq!(ask(&g, "/etc/static", &link("/tmp/evil-etc")), no);
        let file = FimState {
            r#type: Some("file".into()),
            sha256: Some("00".repeat(32)),
            ..FimState::default()
        };
        assert_eq!(ask(&g, "/etc/os-release", &file), no);
        assert!(!g.wants_md5(Path::new("/etc/os-release")));
    }

    #[test]
    fn nixos_entries_it_cannot_compute_are_unknown() {
        let d = root();
        let g = generation(d.path());
        let any = link("/etc/static/x");
        // Not in the generation.
        assert_eq!(ask(&g, "/etc/machine-id", &any), TruthAnswer::Unknown);
        // A real directory, and a copied file (content is not computed).
        assert_eq!(ask(&g, "/etc/ssh", &any), TruthAnswer::Unknown);
        assert_eq!(ask(&g, "/etc/seed", &any), TruthAnswer::Unknown);
        // Below a directory that is itself one link: the path is in the
        // store, not a link the activation made.
        assert_eq!(ask(&g, "/etc/pam.d/sshd", &any), TruthAnswer::Unknown);
        // The sidecar files are not entries.
        assert_eq!(ask(&g, "/etc/seed.mode", &any), TruthAnswer::Unknown);
        // Outside /etc and the ESP.
        assert_eq!(ask(&g, "/usr/bin/env", &any), TruthAnswer::Unknown);
        assert_eq!(ask(&g, "/etc", &any), TruthAnswer::Unknown);
    }

    #[test]
    fn nixos_esp_kernel_is_compared_by_content() {
        const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let d = root();
        let g = generation(d.path());
        let esp = "/boot/EFI/nixos/hhh-linux-6.18-bzImage.efi";
        let file = |sha: &str| FimState {
            r#type: Some("file".into()),
            sha256: Some(sha.into()),
            ..FimState::default()
        };
        assert_eq!(ask(&g, esp, &file(ABC)), TruthAnswer::Match(truth()));
        assert_eq!(
            ask(&g, esp, &file(&"00".repeat(32))),
            TruthAnswer::Mismatch(truth())
        );
        // The initrd's store file is missing here: nothing to compare with.
        assert_eq!(
            ask(&g, "/boot/EFI/nixos/iii-initrd-initrd.efi", &file(ABC)),
            TruthAnswer::Unknown
        );
        // Another file name on the ESP is not the generation's.
        assert_eq!(
            ask(&g, "/boot/EFI/nixos/zzz-linux-bzImage.efi", &file(ABC)),
            TruthAnswer::Unknown
        );
    }

    #[test]
    fn nixos_absent_off_nixos() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("etc")).unwrap();
        let g = generation(d.path());
        assert_eq!(g.state(), SourceState::Absent);
        assert_eq!(
            ask(&g, "/etc/os-release", &link("/etc/static/os-release")),
            TruthAnswer::Unknown
        );
        assert_eq!(g.db_paths(), [d.path().join("run/current-system")]);
    }

    /// With the generation there but no `/etc/static` (an overlay `/etc`),
    /// nothing about `/etc` is computed.
    #[test]
    fn nixos_without_etc_static_answers_nothing_for_etc() {
        let d = root();
        fs::remove_file(d.path().join("etc/static")).unwrap();
        let g = generation(d.path());
        assert_eq!(g.state(), SourceState::Ok);
        assert_eq!(
            ask(&g, "/etc/os-release", &link("/etc/static/os-release")),
            TruthAnswer::Unknown
        );
    }
}
