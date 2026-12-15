//! `trueroot-vmtest net-client`: the process the W4 scenarios watch.
//!
//! One process, one thread, actions in argument order:
//! - `--connect <addr:port> [--times N]`: N TCP connects;
//! - `--udp <addr:port> [--times N] [--connected] [--pktinfo]`: N
//!   datagrams, each by `sendto`, or with `--connected` one `connect` and
//!   N `send`s; `--pktinfo` (with `--connected`) makes each send a
//!   `sendmsg` with no destination and an all-zero `IP_PKTINFO` or
//!   `IPV6_PKTINFO` control message;
//! - `--resolve <name> --resolver <addr[:port]> [--count N]
//!   [--then-connect <port>] [--source-port P]`: one `A` query per name;
//!   with `--count N` the names are `n0.<name>` to `n<N-1>.<name>`; with
//!   `--then-connect` a TCP connect to the first address of each reply,
//!   right after `recv` returns.
//!
//! The first line printed is `pid <pid>`; then one line per action.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::time::Duration;

/// Length-prefixed labels, no root byte: the form the kernel hashes.
pub fn wire_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out
}

/// A recursive `A` query for `name`.
pub fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend_from_slice(&wire_name(name));
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// The offset after the name at `off`, or `None` when it leaves the packet.
fn skip_name(p: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let b = *p.get(off)?;
        if b & 0xc0 == 0xc0 {
            return Some(off + 2);
        }
        if b == 0 {
            return Some(off + 1);
        }
        off += 1 + usize::from(b);
    }
}

/// The `A` and `AAAA` addresses in the answer section of `reply`.
pub fn dns_answers(reply: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let u16_at = |o: usize| {
        reply
            .get(o..o + 2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    };
    let (Some(qd), Some(an)) = (u16_at(4), u16_at(6)) else {
        return out;
    };
    let mut off = 12;
    for _ in 0..qd {
        let Some(o) = skip_name(reply, off) else {
            return out;
        };
        off = o + 4;
    }
    for _ in 0..an {
        let Some(o) = skip_name(reply, off) else {
            return out;
        };
        let (Some(ty), Some(len)) = (u16_at(o), u16_at(o + 8)) else {
            return out;
        };
        let Some(data) = reply.get(o + 10..o + 10 + len) else {
            return out;
        };
        match (ty, len) {
            (1, 4) => out.push(IpAddr::V4(Ipv4Addr::new(
                data[0], data[1], data[2], data[3],
            ))),
            (28, 16) => {
                let mut a = [0u8; 16];
                a.copy_from_slice(data);
                out.push(IpAddr::V6(Ipv6Addr::from(a)));
            }
            _ => {}
        }
        off = o + 10 + len;
    }
    out
}

enum Action {
    Connect {
        addr: SocketAddr,
        times: u64,
    },
    Udp {
        addr: SocketAddr,
        times: u64,
        connected: bool,
        pktinfo: bool,
    },
    Resolve {
        name: String,
        resolver: Option<SocketAddr>,
        count: Option<u64>,
        then_connect: Option<u16>,
        source_port: u16,
    },
}

fn parse(args: &[String]) -> Result<Vec<Action>, String> {
    let mut actions: Vec<Action> = Vec::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--connected" || flag == "--pktinfo" {
            let Some(Action::Udp {
                connected, pktinfo, ..
            }) = actions.last_mut()
            else {
                return Err(format!("{flag} must follow --udp"));
            };
            if flag == "--connected" {
                *connected = true;
            } else {
                *pktinfo = true;
            }
            continue;
        }
        let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let bad = |e: &dyn std::fmt::Display| format!("{flag} {v}: {e}");
        match (flag.as_str(), actions.last_mut()) {
            ("--connect", _) => actions.push(Action::Connect {
                addr: v.parse().map_err(|e| bad(&e))?,
                times: 1,
            }),
            ("--udp", _) => actions.push(Action::Udp {
                addr: v.parse().map_err(|e| bad(&e))?,
                times: 1,
                connected: false,
                pktinfo: false,
            }),
            ("--resolve", _) => actions.push(Action::Resolve {
                name: v.clone(),
                resolver: None,
                count: None,
                then_connect: None,
                source_port: 0,
            }),
            ("--times", Some(Action::Connect { times, .. } | Action::Udp { times, .. })) => {
                *times = v.parse().map_err(|e| bad(&e))?;
            }
            ("--resolver", Some(Action::Resolve { resolver, .. })) => {
                let addr = v
                    .parse::<SocketAddr>()
                    .or_else(|_| v.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                    .map_err(|e| bad(&e))?;
                *resolver = Some(addr);
            }
            ("--count", Some(Action::Resolve { count, .. })) => {
                *count = Some(v.parse().map_err(|e| bad(&e))?);
            }
            ("--then-connect", Some(Action::Resolve { then_connect, .. })) => {
                *then_connect = Some(v.parse().map_err(|e| bad(&e))?);
            }
            ("--source-port", Some(Action::Resolve { source_port, .. })) => {
                *source_port = v.parse().map_err(|e| bad(&e))?;
            }
            _ => return Err(format!("{flag} is unknown or misplaced")),
        }
    }
    if actions.is_empty() {
        return Err("no action".into());
    }
    if actions.iter().any(|a| {
        matches!(
            a,
            Action::Udp {
                pktinfo: true,
                connected: false,
                ..
            }
        )
    }) {
        return Err("--pktinfo needs --connected".into());
    }
    Ok(actions)
}

/// `ok=<n> err=<n> errno=<last or 0>` over `times` runs of `f`.
fn repeat(times: u64, mut f: impl FnMut() -> io::Result<()>) -> String {
    let (mut ok, mut err, mut errno) = (0u64, 0u64, 0);
    for _ in 0..times {
        match f() {
            Ok(()) => ok += 1,
            Err(e) => {
                err += 1;
                errno = e.raw_os_error().unwrap_or(-1);
            }
        }
    }
    format!("ok={ok} err={err} errno={errno}")
}

fn unspecified(peer: &SocketAddr, port: u16) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port),
        SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port),
    }
}

/// One datagram to the connected peer by `sendmsg` with no destination
/// and an all-zero `IP_PKTINFO` (or `IPV6_PKTINFO`) control message. The
/// zero fields set no source address or interface.
fn send_pktinfo(sock: &UdpSocket, v6: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (level, ty, len) = if v6 {
        (
            libc::IPPROTO_IPV6,
            libc::IPV6_PKTINFO,
            size_of::<libc::in6_pktinfo>(),
        )
    } else {
        (
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            size_of::<libc::in_pktinfo>(),
        )
    };
    // `u64`s keep the control buffer aligned for `cmsghdr`.
    let mut control = [0u64; 8];
    let mut data = *b"x";
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: every pointer in `msg` is to a live local of the size
    // given, and the control buffer holds `CMSG_SPACE(len)` bytes.
    let r = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(len as u32) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = level;
        (*c).cmsg_type = ty;
        (*c).cmsg_len = libc::CMSG_LEN(len as u32) as _;
        libc::sendmsg(sock.as_raw_fd(), &msg, 0)
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn resolve_one(
    name: &str,
    resolver: SocketAddr,
    source_port: u16,
    then_connect: Option<u16>,
) -> io::Result<String> {
    let sock = UdpSocket::bind(unspecified(&resolver, source_port))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    sock.send_to(&dns_query(0x7472, name), resolver)?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf)?;
    // The connect comes first: nothing may run between `recv` and it.
    let addrs = dns_answers(&buf[..n]);
    let connected = match (then_connect, addrs.first()) {
        (Some(port), Some(ip)) => Some(TcpStream::connect(SocketAddr::new(*ip, port))),
        _ => None,
    };
    let mut line = format!("resolve {name}");
    for a in &addrs {
        line.push_str(&format!(" {a}"));
    }
    match connected {
        Some(Ok(_)) => line.push_str(" connect ok"),
        Some(Err(e)) => line.push_str(&format!(
            " connect errno={}",
            e.raw_os_error().unwrap_or(-1)
        )),
        None => {}
    }
    Ok(line)
}

pub fn cli(args: &[String]) -> ExitCode {
    let actions = match parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("trueroot-vmtest net-client: {e}");
            return ExitCode::from(2);
        }
    };
    println!("pid {}", std::process::id());
    for a in actions {
        match a {
            Action::Connect { addr, times } => {
                let r = repeat(times, || TcpStream::connect(addr).map(drop));
                println!("connect {addr} {r}");
            }
            Action::Udp {
                addr,
                times,
                connected,
                pktinfo,
            } => {
                let r = UdpSocket::bind(unspecified(&addr, 0)).and_then(|sock| {
                    if connected {
                        sock.connect(addr)?;
                        if pktinfo {
                            return Ok(repeat(times, || send_pktinfo(&sock, addr.is_ipv6())));
                        }
                        Ok(repeat(times, || sock.send(b"x").map(drop)))
                    } else {
                        Ok(repeat(times, || sock.send_to(b"x", addr).map(drop)))
                    }
                });
                match r {
                    Ok(r) => println!("udp {addr} {r}"),
                    Err(e) => println!("udp {addr} errno={}", e.raw_os_error().unwrap_or(-1)),
                }
            }
            Action::Resolve {
                name,
                resolver,
                count,
                then_connect,
                source_port,
            } => {
                let Some(resolver) = resolver else {
                    eprintln!("trueroot-vmtest net-client: --resolve needs --resolver");
                    return ExitCode::from(2);
                };
                let names: Vec<String> = match count {
                    Some(n) => (0..n).map(|i| format!("n{i}.{name}")).collect(),
                    None => vec![name],
                };
                for n in names {
                    match resolve_one(&n, resolver, source_port, then_connect) {
                        Ok(line) => println!("{line}"),
                        Err(e) => {
                            println!("resolve {n} errno={}", e.raw_os_error().unwrap_or(-1));
                        }
                    }
                }
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_and_answers_round_trip() {
        let q = dns_query(7, "a.example.test");
        assert_eq!(&q[12..15], b"\x01a\x07");
        let mut r = q.clone();
        r[7] = 2;
        // A pointer to the question name, then A and AAAA records.
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 127, 0, 0, 20]);
        r.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16]);
        r.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(
            dns_answers(&r),
            vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 20)),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert!(dns_answers(&r[..r.len() - 3]).len() == 1);
    }
}
