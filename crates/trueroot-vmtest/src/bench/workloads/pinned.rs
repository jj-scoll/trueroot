//! Inputs fetched from the network, each pinned by SHA-256. A mismatch is a
//! `prepare` failure: the workload is skipped and the command exits non-zero.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct Pinned {
    pub name: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
}

pub const PINNED: &[Pinned] = &[
    // Longterm kernel. Digest: kernel.org's PGP-signed
    // https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
    Pinned {
        name: "linux",
        url: "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.66.tar.xz",
        sha256: "ec20b4abccab56c0656ae93aa869d650b3436edb6a88cf557b66fb44911811a9",
    },
    // A crate that ships its `Cargo.lock`. Digest: the `cksum` of this
    // version in the crates.io index, https://index.crates.io/ri/pg/ripgrep
    Pinned {
        name: "cargo-crate",
        url: "https://static.crates.io/crates/ripgrep/ripgrep-16.0.0.crate",
        sha256: "bc0622e53bb9c097500ebbd2db7f00e4ec332cd1a2432cad3f127ee21655f41b",
    },
];

/// The entry called `name`; a name not in [`PINNED`] is a programming error.
pub fn get(name: &str) -> &'static Pinned {
    PINNED
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no pinned input called {name:?}"))
}

/// `sha256sum -c` of `file` against `sha256`.
fn verify(file: &Path, sha256: &str) -> Result<(), String> {
    let mut child = Command::new("sha256sum")
        .args(["-c", "--status", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("running sha256sum: {e}"))?;
    let line = format!("{sha256}  {}\n", file.display());
    let fed = child
        .stdin
        .take()
        .map_or(Ok(()), |mut stdin| stdin.write_all(line.as_bytes()));
    let status = child
        .wait()
        .map_err(|e| format!("waiting for sha256sum: {e}"))?;
    match fed {
        Ok(()) if status.success() => Ok(()),
        _ => Err(format!("{} does not have SHA-256 {sha256}", file.display())),
    }
}

/// Downloads `p` into `dir` (`curl -fsSL`) and checks its digest. A file
/// already there with the right digest is not downloaded again.
pub fn fetch(p: &Pinned, dir: &Path) -> Result<PathBuf, String> {
    let file = dir.join(p.url.rsplit('/').next().unwrap_or(p.name));
    if file.is_file() && verify(&file, p.sha256).is_ok() {
        return Ok(file);
    }
    let status = Command::new("curl")
        .args(["-fsSL", "--retry", "3", "-o"])
        .arg(&file)
        .arg(p.url)
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("running curl: {e}"))?;
    if !status.success() {
        return Err(format!("fetching {}: curl {status}", p.url));
    }
    verify(&file, p.sha256)?;
    Ok(file)
}
