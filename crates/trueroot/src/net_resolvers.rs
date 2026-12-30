//! W4: which resolvers the kernel learns DNS answers from, and the key of
//! the name hash.
//!
//! The list is `dns_resolvers` from the config when that is set, else the
//! `nameserver` lines of `/etc/resolv.conf`. A configured list is never
//! topped up from the file: with no usable entry, learning is off.

use std::io;
use std::net::IpAddr;
use std::path::Path;

use aya::maps::{Array, HashMap, Map, MapData};
use trueroot_common::maps;
use trueroot_common::net::{DNS_RESOLVERS_MAX, DnsHashKey, NetCtl, v4_mapped};

use crate::config::Config;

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

/// [`resolvers`] reading `resolv_conf` instead of [`RESOLV_CONF`].
pub fn resolvers_from(cfg: &Config, resolv_conf: &Path) -> io::Result<Vec<IpAddr>> {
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
    match std::fs::read(resolv_conf) {
        Ok(text) => Ok(parse_resolv_conf(&String::from_utf8_lossy(&text))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// The resolver list: the config's when set, else the system's.
pub fn resolvers(cfg: &Config) -> io::Result<Vec<IpAddr>> {
    resolvers_from(cfg, Path::new(RESOLV_CONF))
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

/// The pinned `DNS_RESOLVERS` and `NET_CTL`, and what to fill them from.
pub struct ResolverPublisher {
    map: HashMap<MapData, [u8; 16], u32>,
    ctl: Array<MapData, NetCtl>,
    dnsin_attached: bool,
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
        })
    }

    /// Reads the list and publishes it. Returns the addresses in use, for
    /// `status.json`; on an unreadable list, publishes none.
    pub fn refresh(&mut self, cfg: &Config) -> Vec<String> {
        let list = resolvers(cfg).unwrap_or_else(|e| {
            log::warn!("reading {RESOLV_CONF}: {e}; DNS learning is off");
            Vec::new()
        });
        if let Err(e) = publish(&list, &mut self.map, &mut self.ctl, self.dnsin_attached) {
            log::warn!("publishing the resolver list: {e}");
            return Vec::new();
        }
        list.iter()
            .take(DNS_RESOLVERS_MAX as usize)
            .map(IpAddr::to_string)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let none = resolvers_from(&Config::default(), Path::new("/nonexistent/resolv.conf"));
        assert!(none.unwrap().is_empty());
    }

    #[test]
    fn config_list_overrides_the_file() {
        let dir = std::env::temp_dir().join(format!("trueroot-resolv-{}", std::process::id()));
        std::fs::write(&dir, "nameserver 10.0.0.1\n").unwrap();
        let mut cfg = Config::default();
        assert_eq!(
            resolvers_from(&cfg, &dir).unwrap(),
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
        );
        std::fs::write(&dir, b"# caf\xe9\nnameserver 10.0.0.2\n").unwrap();
        assert_eq!(
            resolvers_from(&cfg, &dir).unwrap(),
            vec!["10.0.0.2".parse::<IpAddr>().unwrap()],
            "a byte that is not UTF-8"
        );
        cfg.dns_resolvers = vec!["127.0.0.77".into(), "bogus".into()];
        assert_eq!(
            resolvers_from(&cfg, &dir).unwrap(),
            vec!["127.0.0.77".parse::<IpAddr>().unwrap()]
        );
        // No usable entry: off, with no fall back to the file.
        cfg.dns_resolvers = vec!["not-an-ip".into()];
        assert!(resolvers_from(&cfg, &dir).unwrap().is_empty());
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
