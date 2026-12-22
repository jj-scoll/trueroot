//! Which host and which agent an event is from: `host.*` and `agent.*`,
//! stamped on every event as it is written ([`Identity::stamp`]).

use std::ffi::CStr;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};
use trueroot_events::{Agent, Event, Host, HostOs};

use crate::secure;

/// `agent.type`.
pub const AGENT_TYPE: &str = "trueroot";

/// trueroot's application id for [`app_specific`]. Never change it: every
/// host would get a new `host.id`. An operator gets the same id with
/// `systemd-id128 machine-id --app-specific=21e8766ce13844d2a64c2c3f665079c1`.
const APP_ID: u128 = 0x21e8766c_e138_44d2_a64c_2c3f665079c1;

/// Where [`Identity::load`] keeps the id of a host without a machine id.
const FALLBACK_FILE: &str = "host-id";

/// `agent.version`: the one place that decides what a version looks like.
pub fn agent_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[derive(Clone, Debug)]
pub struct Identity {
    host_id: String,
    agent: Agent,
}

impl Identity {
    /// Reads `/etc/machine-id` under `root`. A host without a valid one (a
    /// minimal image, a first boot) gets a random id, kept in `state_dir`
    /// so a restart does not change it; a machine id that appears later
    /// wins over it. Never fails: with `state_dir` unwritable too, the
    /// random id lasts until the daemon stops.
    pub fn load(root: &Path, state_dir: &Path) -> Self {
        let machine_id = fs::read_to_string(root.join("etc/machine-id"))
            .ok()
            .and_then(|s| parse_id(&s));
        let host_id = match machine_id {
            Some(id) => app_specific(id, APP_ID),
            None => fallback_id(&state_dir.join(FALLBACK_FILE)),
        };
        Self {
            host_id: hex(host_id),
            agent: Agent {
                r#type: AGENT_TYPE.to_owned(),
                version: agent_version().to_owned(),
            },
        }
    }

    pub fn host_id(&self) -> &str {
        &self.host_id
    }

    /// Sets `host` and `agent` on `e`, and the kernel and architecture on a
    /// coverage event. The host name is read each time, so a change shows
    /// from the next event on.
    pub fn stamp(&self, e: &mut Event) {
        let u = uname();
        let coverage = e.event.action == "coverage";
        e.host = Some(Host {
            name: self.host_name(u.node),
            id: self.host_id.clone(),
            architecture: coverage.then_some(u.machine),
            os: coverage.then_some(HostOs { kernel: u.release }),
        });
        e.agent = Some(self.agent.clone());
    }

    /// The kernel's name for the host, or the host id while none is set.
    fn host_name(&self, node: String) -> String {
        if node.is_empty() || node == "(none)" {
            self.host_id.clone()
        } else {
            node
        }
    }
}

struct Uname {
    node: String,
    release: String,
    machine: String,
}

fn uname() -> Uname {
    // SAFETY: all-zero is a valid `utsname`, and uname(2) fills the one it
    // is given with NUL-terminated strings.
    let u = unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        libc::uname(&mut u);
        u
    };
    // SAFETY: each field is an array the kernel NUL-terminates.
    let s = |f: &[libc::c_char]| {
        unsafe { CStr::from_ptr(f.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    Uname {
        node: s(&u.nodename),
        release: s(&u.release),
        machine: s(&u.machine),
    }
}

/// 32 hex digits, as in machine-id(5). `None` for anything else, such as
/// `uninitialized` or an empty file, and for the all-zero id.
fn parse_id(s: &str) -> Option<u128> {
    let s = s.trim_end();
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(s, 16).ok().filter(|&id| id != 0)
}

fn hex(id: u128) -> String {
    format!("{id:032x}")
}

/// The id kept in `path`, or a new random one written there.
fn fallback_id(path: &Path) -> u128 {
    if let Some(id) = fs::read_to_string(path).ok().and_then(|s| parse_id(&s)) {
        return id;
    }
    let id = random_id().unwrap_or_else(|e| {
        // No randomness at all: still an id, and the log says so.
        log::error!("reading /dev/urandom: {e}; host.id is derived from the start time");
        u128::from(std::process::id())
            | std::time::UNIX_EPOCH
                .elapsed()
                .map_or(0, |d| d.as_nanos() << 32)
    });
    let id = uuid_v4(id);
    match secure::write_atomic(path, format!("{}\n", hex(id)).as_bytes()) {
        Ok(()) => log::warn!(
            "/etc/machine-id is missing or not valid; host.id is a random id kept in {}",
            path.display()
        ),
        Err(e) => log::warn!(
            "/etc/machine-id is missing or not valid, and writing {}: {e}; host.id will change \
             at the next start",
            path.display()
        ),
    }
    id
}

fn random_id() -> io::Result<u128> {
    let mut b = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(u128::from_be_bytes(b))
}

/// `sd_id128_get_machine_app_specific`(3): the machine id is confidential,
/// so what leaves the host is an HMAC keyed with it, from which it cannot be
/// computed.
fn app_specific(machine_id: u128, app_id: u128) -> u128 {
    let mac = hmac_sha256(&machine_id.to_be_bytes(), &app_id.to_be_bytes());
    let mut first = [0u8; 16];
    first.copy_from_slice(&mac[..16]);
    uuid_v4(u128::from_be_bytes(first))
}

/// `id` with the version and variant bits of a random UUID.
fn uuid_v4(id: u128) -> u128 {
    id & !(0xf << 76) & !(0x3 << 62) | (0x4 << 76) | (0x2 << 62)
}

/// RFC 2104 with SHA-256, for a key of at most one block (64 bytes).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let pad = |with: u8| {
        let mut block = [with; 64];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueroot_events::{Coverage, EventId};

    const MACHINE: &str = "0123456789abcdef0123456789abcdef\n";

    /// A root directory whose `/etc/machine-id` holds `id`, and a state
    /// directory.
    fn host(id: Option<&str>) -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("etc")).unwrap();
        let state = d.path().join("state");
        fs::create_dir(&state).unwrap();
        if let Some(id) = id {
            fs::write(d.path().join("etc/machine-id"), id).unwrap();
        }
        (d, state)
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        assert_eq!(
            hex_of(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex_of(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The known answer is systemd 262's, for a made-up machine id:
    /// `systemd-id128 show --value --app-specific=<APP_ID> 0123...cdef`.
    #[test]
    fn host_id_is_systemds_app_specific_id_and_not_the_machine_id() {
        let (root, state) = host(Some(MACHINE));
        let id = Identity::load(root.path(), &state);
        assert_eq!(id.host_id(), "bd0b561bba4e428285675e56665e0578");
        assert_ne!(id.host_id(), MACHINE.trim());
        assert_eq!(Identity::load(root.path(), &state).host_id(), id.host_id());
        assert!(!state.join(FALLBACK_FILE).exists());
    }

    #[test]
    fn without_a_valid_machine_id_a_random_id_survives_restarts() {
        for bad in [
            None,
            Some(""),
            Some("uninitialized\n"),
            Some("00000000000000000000000000000000\n"),
            Some("0123456789abcdef"),
            Some("0123456789abcdef0123456789abcdeg"),
            Some("+123456789abcdef0123456789abcdef"),
        ] {
            let (root, state) = host(bad);
            let id = Identity::load(root.path(), &state).host_id().to_owned();
            assert!(parse_id(&id).is_some(), "{bad:?}: {id}");
            assert_eq!(
                Identity::load(root.path(), &state).host_id(),
                id,
                "{bad:?}: restart"
            );
            let (root2, state2) = host(bad);
            assert_ne!(
                Identity::load(root2.path(), &state2).host_id(),
                id,
                "{bad:?}: another host"
            );
            // A machine id that is set later wins.
            fs::write(root.path().join("etc/machine-id"), MACHINE).unwrap();
            assert_eq!(
                Identity::load(root.path(), &state).host_id(),
                "bd0b561bba4e428285675e56665e0578"
            );
        }
    }

    #[test]
    fn an_unwritable_state_dir_still_gives_an_id() {
        let (root, state) = host(None);
        let id = Identity::load(root.path(), &state.join("missing"));
        assert!(parse_id(id.host_id()).is_some());
    }

    #[test]
    fn a_host_without_a_name_is_named_by_its_id() {
        let (root, state) = host(Some(MACHINE));
        let id = Identity::load(root.path(), &state);
        assert_eq!(id.host_name("web-1".into()), "web-1");
        for none in ["", "(none)"] {
            assert_eq!(id.host_name(none.into()), id.host_id());
        }
    }

    #[test]
    fn stamp_adds_the_kernel_to_coverage_events_only() {
        let (root, state) = host(Some(MACHINE));
        let id = Identity::load(root.path(), &state);
        let at = "2026-11-24T12:00:00Z".parse().unwrap();
        let mut e = Event::coverage(at, EventId::new_at(at), Coverage::default());
        id.stamp(&mut e);
        let h = e.host.clone().unwrap();
        assert!(!h.name.is_empty());
        assert_eq!(h.id, id.host_id());
        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        assert_eq!(h.os.unwrap().kernel, release.trim());
        assert_eq!(h.architecture.as_deref(), Some(std::env::consts::ARCH));
        let a = e.agent.clone().unwrap();
        assert_eq!(
            (a.r#type.as_str(), a.version.as_str()),
            ("trueroot", agent_version())
        );

        e.event.action = "exec".into();
        id.stamp(&mut e);
        let h = e.host.unwrap();
        assert_eq!((h.architecture, h.os), (None, None));
    }
}
