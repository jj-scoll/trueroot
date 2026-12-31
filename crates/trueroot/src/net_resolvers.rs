//! W4: which resolvers the kernel learns DNS answers from, and the key of
//! the name hash.
//!
//! The list is `dns_resolvers` from the config when that is set, else the
//! `nameserver` lines of `/etc/resolv.conf`. A configured list is never
//! topped up from the file: with no usable entry, learning is off.
//!
//! While the file does not answer, the kernel keeps the list it has, at a start
//! that of the daemon before. After a boot, or once the maps were removed, there
//! is none, and until the first answer
//! - no name is learned from a reply: `dns_learning` is `off`, a coverage event
//!   says so, and events name no domain for an address,
//! - a tagged process's query to a resolver is a connect like any other, and
//!   one that no egress rule allows is recorded, but never denied.
//!
//! All else in the policy is in force.

use std::io::{self, Read};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aya::maps::{Array, HashMap, Map, MapData};
use trueroot_common::maps;
use trueroot_common::net::{DNS_RESOLVERS_MAX, DnsHashKey, NetCtl, v4_mapped};

use crate::av::files::Looker;
use crate::av::opener::look_cached;
use crate::config::Config;
use crate::helper::{self, NoAnswer};

pub const RESOLV_CONF: &str = "/etc/resolv.conf";

fn other(what: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{what}: {e}"))
}

/// One address, with the zone id of a scoped address (`fe80::1%eth0`)
/// dropped: the kernel programs see the address only.
fn parse_addr(s: &str) -> Option<IpAddr> {
    s.split('%').next()?.parse().ok()
}

/// The `nameserver` addresses of a `resolv.conf`. Every other line, and an
/// address that does not parse, is skipped.
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next())?
        })
        .filter_map(|addr| {
            let ip = parse_addr(addr);
            if ip.is_none() {
                log::warn!("resolv.conf: nameserver {addr:?} is not an address; skipped");
            }
            ip
        })
        .collect()
}

/// The system's list, in [`RESOLV_CONF`]. A helper process looks at it, so a
/// file that does not answer holds up nothing here.
pub struct ResolvConf {
    path: PathBuf,
    looker: Looker,
}

impl ResolvConf {
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            looker: Looker::default(),
        }
    }

    /// The resolver list: the config's when set, else the file's. `TimedOut`
    /// when that does not answer.
    pub fn resolvers(&mut self, cfg: &Config) -> io::Result<Vec<IpAddr>> {
        if !cfg.dns_resolvers.is_empty() {
            let list: Vec<IpAddr> = cfg
                .dns_resolvers
                .iter()
                .filter_map(|s| {
                    let ip = parse_addr(s);
                    if ip.is_none() {
                        log::warn!("dns_resolvers: {s:?} is not an address; skipped");
                    }
                    ip
                })
                .collect();
            if list.is_empty() {
                log::warn!("dns_resolvers has no usable address; DNS learning is off");
            }
            return Ok(list);
        }
        // Bytes: one that is not UTF-8, in a comment say, is no reason to lose
        // the servers.
        match self.read() {
            Ok(text) => Ok(parse_resolv_conf(&String::from_utf8_lossy(&text))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn read(&mut self) -> io::Result<Vec<u8>> {
        let Ok(proc) = helper::own_procfs() else {
            // No helper can run here at all.
            return std::fs::read(&self.path);
        };
        let found = if self.looker.waits() {
            // Another one would get no answer either.
            look_cached(&self.path, true).map_err(|e| match e.kind() {
                io::ErrorKind::WouldBlock => NoAnswer::Late.into(),
                _ => e,
            })
        } else {
            self.looker.look(&self.path, true)
        };
        // The next look is in half a minute.
        self.looker.end_idle(Duration::ZERO);
        let mut text = Vec::new();
        proc.reopen(found?.as_fd(), libc::O_NONBLOCK | libc::O_NOCTTY)?
            .read_to_end(&mut text)?;
        Ok(text)
    }
}

/// The 16-byte map key of a resolver address.
pub fn resolver_key(ip: &IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(a) => v4_mapped(a.octets()),
        IpAddr::V6(a) => a
            .to_ipv4_mapped()
            .map_or(a.octets(), |m| v4_mapped(m.octets())),
    }
}

/// The one slot of `DNS_HASH_KEY`.
pub trait KeySlot {
    fn read(&self) -> io::Result<DnsHashKey>;
    fn write(&mut self, key: DnsHashKey) -> io::Result<()>;
}

impl KeySlot for Array<MapData, DnsHashKey> {
    fn read(&self) -> io::Result<DnsHashKey> {
        self.get(&0, 0).map_err(|e| other(maps::DNS_HASH_KEY, e))
    }

    fn write(&mut self, key: DnsHashKey) -> io::Result<()> {
        self.set(0, &key, 0)
            .map_err(|e| other(maps::DNS_HASH_KEY, e))
    }
}

/// The host's hash key: the slot's value, or a fresh random one written
/// to the slot when it is still all zero. Never replaces a key.
pub fn ensure_hash_key(slot: &mut impl KeySlot) -> io::Result<DnsHashKey> {
    let have = slot.read()?;
    if have.k0 != 0 || have.k1 != 0 {
        return Ok(have);
    }
    let mut bytes = [0u8; 16];
    // SAFETY: the buffer is 16 writable bytes.
    let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    if n != bytes.len() as isize {
        return Err(io::Error::last_os_error());
    }
    let (a, b) = bytes.split_at(8);
    let key = DnsHashKey {
        // An all-zero draw would read as "not generated".
        k0: u64::from_ne_bytes(a.try_into().unwrap_or([1; 8])) | 1,
        k1: u64::from_ne_bytes(b.try_into().unwrap_or([1; 8])),
    };
    slot.write(key)?;
    Ok(key)
}

/// [`ensure_hash_key`] on the pinned `DNS_HASH_KEY`.
pub fn ensure_pinned_hash_key(maps_dir: &Path) -> io::Result<DnsHashKey> {
    let data = MapData::from_pin(maps_dir.join(maps::DNS_HASH_KEY))
        .map_err(|e| other(maps::DNS_HASH_KEY, e))?;
    let mut slot: Array<MapData, DnsHashKey> =
        Array::try_from(Map::Array(data)).map_err(|e| other(maps::DNS_HASH_KEY, e))?;
    ensure_hash_key(&mut slot)
}

/// Makes `map` hold exactly `resolvers` (at most [`DNS_RESOLVERS_MAX`]),
/// and sets `dns_live`: 1 only with the ingress program attached and a
/// non-empty list.
pub fn publish(
    resolvers: &[IpAddr],
    map: &mut HashMap<MapData, [u8; 16], u32>,
    ctl: &mut Array<MapData, NetCtl>,
    dnsin_attached: bool,
) -> io::Result<()> {
    let want: Vec<[u8; 16]> = resolvers
        .iter()
        .take(DNS_RESOLVERS_MAX as usize)
        .map(resolver_key)
        .collect();
    if resolvers.len() > want.len() {
        log::warn!(
            "{} resolvers; only the first {DNS_RESOLVERS_MAX} are used",
            resolvers.len()
        );
    }
    let have: Vec<[u8; 16]> = map.keys().filter_map(Result::ok).collect();
    for k in have.iter().filter(|k| !want.contains(k)) {
        let _ = map.remove(k);
    }
    for k in want.iter().filter(|k| !have.contains(k)) {
        map.insert(k, &1, 0)
            .map_err(|e| other(maps::DNS_RESOLVERS, e))?;
    }
    let live = u32::from(dnsin_attached && !want.is_empty());
    ctl.set(
        0,
        &NetCtl {
            dns_live: live,
            _pad: 0,
        },
        0,
    )
    .map_err(|e| other(maps::NET_CTL, e))
}

/// What `status.json` says of the resolvers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolvers {
    /// The addresses in use.
    pub list: Vec<String>,
    /// [`RESOLV_CONF`] while it does not answer.
    pub unanswered: Vec<String>,
}

/// The pinned `DNS_RESOLVERS` and `NET_CTL`, and what to fill them from.
pub struct ResolverPublisher {
    map: HashMap<MapData, [u8; 16], u32>,
    ctl: Array<MapData, NetCtl>,
    dnsin_attached: bool,
    conf: ResolvConf,
}

impl ResolverPublisher {
    pub fn open(maps_dir: &Path, dnsin_attached: bool) -> io::Result<Self> {
        let pin =
            |name: &'static str| MapData::from_pin(maps_dir.join(name)).map_err(|e| other(name, e));
        Ok(Self {
            map: HashMap::try_from(Map::HashMap(pin(maps::DNS_RESOLVERS)?))
                .map_err(|e| other(maps::DNS_RESOLVERS, e))?,
            ctl: Array::try_from(Map::Array(pin(maps::NET_CTL)?))
                .map_err(|e| other(maps::NET_CTL, e))?,
            dnsin_attached,
            conf: ResolvConf::new(Path::new(RESOLV_CONF)),
        })
    }

    /// Reads the list and publishes it. On an unreadable list, publishes none;
    /// on one that does not answer, the one that the kernel has.
    pub fn refresh(&mut self, cfg: &Config) -> Resolvers {
        let mut unanswered = Vec::new();
        let list = match self.conf.resolvers(cfg) {
            Ok(list) => list,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                log::warn!("reading {RESOLV_CONF}: {e}; the resolvers stay as they are");
                unanswered.push(RESOLV_CONF.to_owned());
                self.published()
            }
            Err(e) => {
                log::warn!("reading {RESOLV_CONF}: {e}; DNS learning is off");
                Vec::new()
            }
        };
        // Also what is there already: whether replies are learned from it
        // depends on the programs of this daemon, not of the one before.
        if let Err(e) = publish(&list, &mut self.map, &mut self.ctl, self.dnsin_attached) {
            log::warn!("publishing the resolver list: {e}");
            return Resolvers {
                list: Vec::new(),
                unanswered,
            };
        }
        let used = list.iter().take(DNS_RESOLVERS_MAX as usize);
        Resolvers {
            list: used.map(IpAddr::to_string).collect(),
            unanswered,
        }
    }

    fn published(&self) -> Vec<IpAddr> {
        let keys = self.map.keys().filter_map(Result::ok);
        keys.map(|k| IpAddr::from(k).to_canonical()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What it finds here is on a disk or in memory: no helper is asked.
    fn list(cfg: &Config, conf: &Path) -> Vec<IpAddr> {
        ResolvConf::new(conf).resolvers(cfg).unwrap()
    }

    #[test]
    fn resolvers_parse_handles_odd_files() {
        assert!(parse_resolv_conf("# only\n; comments\n").is_empty());
        let got = parse_resolv_conf(
            "search example.test\noptions edns0\nnameserver 127.0.0.53\n\
             nameserver fe80::1%eth0\nnameserver not-an-ip\nnameserver\n",
        );
        let want: Vec<IpAddr> = vec!["127.0.0.53".parse().unwrap(), "fe80::1".parse().unwrap()];
        assert_eq!(got, want);
        // A missing file is an empty list, not an error.
        assert!(list(&Config::default(), "/nonexistent/resolv.conf".as_ref()).is_empty());
    }

    #[test]
    fn config_list_overrides_the_file() {
        let dir = std::env::temp_dir().join(format!("trueroot-resolv-{}", std::process::id()));
        std::fs::write(&dir, "nameserver 10.0.0.1\n").unwrap();
        let mut cfg = Config::default();
        assert_eq!(
            list(&cfg, &dir),
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
        );
        std::fs::write(&dir, b"# caf\xe9\nnameserver 10.0.0.2\n").unwrap();
        assert_eq!(
            list(&cfg, &dir),
            vec!["10.0.0.2".parse::<IpAddr>().unwrap()],
            "a byte that is not UTF-8"
        );
        cfg.dns_resolvers = vec!["127.0.0.77".into(), "bogus".into()];
        assert_eq!(
            list(&cfg, &dir),
            vec!["127.0.0.77".parse::<IpAddr>().unwrap()]
        );
        // No usable entry: off, with no fall back to the file.
        cfg.dns_resolvers = vec!["not-an-ip".into()];
        assert!(list(&cfg, &dir).is_empty());
        std::fs::remove_file(&dir).unwrap();
    }

    struct Slot(DnsHashKey, u32);

    impl KeySlot for Slot {
        fn read(&self) -> io::Result<DnsHashKey> {
            Ok(self.0)
        }

        fn write(&mut self, key: DnsHashKey) -> io::Result<()> {
            self.0 = key;
            self.1 += 1;
            Ok(())
        }
    }

    #[test]
    fn hash_key_is_generated_once() {
        let mut slot = Slot(DnsHashKey { k0: 0, k1: 0 }, 0);
        let first = ensure_hash_key(&mut slot).unwrap();
        assert!(first.k0 != 0);
        let second = ensure_hash_key(&mut slot).unwrap();
        assert_eq!(first, second);
        assert_eq!(slot.1, 1, "the key was written more than once");
    }

    #[test]
    fn resolver_keys_are_v4_mapped() {
        let v4: IpAddr = "127.0.0.77".parse().unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.77".parse().unwrap();
        assert_eq!(resolver_key(&v4), v4_mapped([127, 0, 0, 77]));
        assert_eq!(resolver_key(&mapped), resolver_key(&v4));
    }
}
