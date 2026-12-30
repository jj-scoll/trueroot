//! W4: egress rules lowered for the kernel ([`compile_egress`]) and their
//! pure evaluation ([`evaluate_egress`]), the twin of the kernel's
//! `egress::evaluate`.

use std::net::IpAddr;

use trueroot_common::net::{
    DnsHashKey, DnsKey, DnsVal, EgressCidr, EgressRule, EgressSet, SET_CIDRS_MAX, SET_NAMES_MAX,
    SET_PORTS_ANY, SET_PORTS_MAX, dns_name_hash, dotted_to_wire, grade, in_scope, reason,
    v4_mapped, verdict,
};
use trueroot_common::{SessionRef, mode};
use trueroot_events::Mode;

use crate::check::{check, parse_cidr};
use crate::model::{DestSet, Policy, PolicyError};

/// The resolvers' port.
const DNS_PORT: u16 = 53;

/// The egress tables of a policy, as the kernel holds them. Rules are
/// sorted by id and `rules[i].rule_idx == i`; sets are sorted by id and bit
/// `j` of a rule's `set_mask` is `sets[j]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompiledEgress {
    pub rules: Vec<EgressRule>,
    pub sets: Vec<EgressSet>,
    pub rule_ids: Vec<String>,
    pub set_ids: Vec<String>,
}

/// Lower `p`'s `[[dest_set]]` and `[[egress]]` tables with the host's name
/// hash key. Runs [`crate::check`] first, as `compile` does.
pub fn compile_egress(p: &Policy, key: &DnsHashKey) -> Result<CompiledEgress, PolicyError> {
    check(p).map_err(PolicyError::Check)?;
    let has_names = p.dest_set.iter().any(|s| !s.names.is_empty());
    if key.k0 == 0 && key.k1 == 0 && has_names {
        return Err(PolicyError::EgressHashKeyUnset);
    }

    let mut sets: Vec<&DestSet> = p.dest_set.iter().collect();
    sets.sort_by(|a, b| a.id.cmp(&b.id));
    let mut rules: Vec<_> = p.egress.iter().collect();
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    let set_ids: Vec<String> = sets.iter().map(|s| s.id.clone()).collect();

    let mut out = CompiledEgress {
        set_ids,
        rule_ids: rules.iter().map(|r| r.id.clone()).collect(),
        sets: sets.iter().map(|s| lower_set(s, key)).collect(),
        ..CompiledEgress::default()
    };
    for (i, r) in rules.iter().enumerate() {
        let set_mask = r
            .allow
            .iter()
            .filter_map(|id| out.set_ids.iter().position(|s| s == id))
            .fold(0u32, |m, j| m | 1 << j);
        out.rules.push(EgressRule {
            tag_mask: r.tags.iter().fold(0, |m, t| m | t.bit()),
            mode: match r.mode {
                Mode::Audit => mode::AUDIT,
                Mode::Enforce => mode::ENFORCE,
            },
            rule_idx: u32::try_from(i).expect("at most EGRESS_RULES_MAX rules"),
            set_mask,
        });
    }
    Ok(out)
}

/// One checked set as the kernel holds it.
fn lower_set(s: &DestSet, key: &DnsHashKey) -> EgressSet {
    let mut set = EgressSet {
        names: [0; SET_NAMES_MAX],
        n_names: 0,
        n_cidrs: 0,
        n_ports: 0,
        _pad: 0,
        ports: [0; SET_PORTS_MAX],
        cidrs: [EgressCidr {
            addr: [0; 16],
            mask: [0; 16],
        }; SET_CIDRS_MAX],
    };
    for (i, name) in s.names.iter().enumerate() {
        let (wire, len) = dotted_to_wire(name).expect("check accepted the name");
        set.names[i] = dns_name_hash(key, &wire[..len]);
    }
    for (i, text) in s.cidrs.iter().enumerate() {
        let (addr, prefix) = parse_cidr(text).expect("check accepted the cidr");
        let (addr, bits) = match addr {
            IpAddr::V4(a) => (v4_mapped(a.octets()), 96 + u32::from(prefix)),
            IpAddr::V6(a) => (a.octets(), u32::from(prefix)),
        };
        let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0).to_be_bytes();
        let addr = (u128::from_be_bytes(addr) & u128::from_be_bytes(mask)).to_be_bytes();
        set.cidrs[i] = EgressCidr { addr, mask };
    }
    if s.any_port {
        set.n_ports = SET_PORTS_ANY;
    } else {
        set.ports[..s.ports.len()].copy_from_slice(&s.ports);
        set.n_ports = s.ports.len() as u32;
    }
    set.n_names = s.names.len() as u32;
    set.n_cidrs = s.cidrs.len() as u32;
    set
}

/// One connect or send, as [`evaluate_egress`] sees it.
#[derive(Clone, Copy, Debug)]
pub struct EgressQuery<'a> {
    pub tags: u32,
    pub tgid: u32,
    /// The lineage's package session and agent session.
    pub sessions: [SessionRef; 2],
    /// The network namespace of the socket (`netns_scope`); 0 is the host's.
    pub scope: u32,
    /// v4-mapped for IPv4.
    pub daddr: [u8; 16],
    pub dport: u16,
    pub now_ns: u64,
    pub dns_live: bool,
    /// The configured resolvers, v4-mapped for IPv4.
    pub resolvers: &'a [[u8; 16]],
}

/// What [`evaluate_egress`] decided, in the fields of `RawNetConn`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EgressDecision {
    pub verdict: u8,
    pub reason: u8,
    pub grade: u8,
    pub rule_idx: u32,
    pub name_hash: u64,
}

/// The kernel's egress decision for `q`, with `learned` standing in for the
/// `DNS_LEARNED` map.
pub fn evaluate_egress(
    e: &CompiledEgress,
    q: &EgressQuery,
    learned: &dyn Fn(&DnsKey) -> Option<DnsVal>,
) -> EgressDecision {
    let mut d = EgressDecision::default();

    // 1. The applying rules: the union of their sets; the rule reported is
    // the first enforce-mode one, else the first.
    let mut sets = 0u32;
    let mut found = false;
    let mut enforce = false;
    for r in e.rules.iter().filter(|r| r.tag_mask & q.tags != 0) {
        sets |= r.set_mask;
        if !found || (!enforce && r.mode == mode::ENFORCE) {
            d.rule_idx = r.rule_idx;
            enforce = r.mode == mode::ENFORCE;
        }
        found = true;
    }
    if !found {
        return d;
    }

    // 2. The configured resolvers.
    if q.dport == DNS_PORT && q.resolvers.contains(&q.daddr) {
        d.verdict = verdict::ALLOWED;
        return d;
    }

    // 3. The allowed sets in index order, each set's CIDRs before its names.
    let mut port_seen = false;
    let mut expired_seen = false;
    for (idx, set) in e.sets.iter().enumerate() {
        if sets & (1 << idx) == 0 {
            continue;
        }
        let port_ok = set.n_ports == SET_PORTS_ANY
            || (0..SET_PORTS_MAX).any(|p| (p as u32) < set.n_ports && set.ports[p] == q.dport);

        for c in &set.cidrs[..(set.n_cidrs as usize).min(SET_CIDRS_MAX)] {
            if (0..16).any(|i| q.daddr[i] & c.mask[i] != c.addr[i]) {
                continue;
            }
            if port_ok {
                d.verdict = verdict::ALLOWED;
                return d;
            }
            port_seen = true;
        }

        for &name_hash in &set.names[..(set.n_names as usize).min(SET_NAMES_MAX)] {
            let row_in = |scope| {
                learned(&DnsKey {
                    name_hash: in_scope(name_hash, scope),
                    addr: q.daddr,
                })
            };
            // The namespace's own row, else the host's.
            let mut row = row_in(q.scope);
            if q.scope != 0 && row.is_none_or(|r| r.expires_ns < q.now_ns) {
                row = row_in(0).or(row);
            }
            let Some(row) = row else { continue };
            if row.expires_ns < q.now_ns {
                expired_seen = true;
                continue;
            }
            if !port_ok {
                port_seen = true;
                continue;
            }
            // A zero session is no session.
            let s = &row.q_session;
            let has_session = s.root_tgid != 0 || s.root_start_ns != 0;
            let own = row.q_tgid == q.tgid
                || (has_session && q.sessions.iter().any(|x| same_session(s, x)));
            d.verdict = verdict::ALLOWED;
            d.grade = if own {
                grade::OWN_SOCKET
            } else {
                grade::HOST_WIDE
            };
            d.name_hash = name_hash;
            return d;
        }
    }

    // 4. Not allowed. A literal address is `NEVER_LEARNED` here: only the
    // daemon's name table can say `literal_ip` (fifth-round ruling, W4
    // item 1).
    d.verdict = verdict::WOULD_DENY;
    d.reason = if !q.dns_live {
        reason::DNS_UNAVAILABLE
    } else if port_seen {
        reason::PORT
    } else if expired_seen {
        reason::EXPIRED
    } else {
        reason::NEVER_LEARNED
    };
    d
}

fn same_session(a: &SessionRef, b: &SessionRef) -> bool {
    a.root_tgid == b.root_tgid && a.root_start_ns == b.root_start_ns
}
