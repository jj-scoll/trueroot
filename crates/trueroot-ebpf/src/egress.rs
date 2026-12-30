//! W4 (network): the egress decision of `connect4/6` and `sendmsg4/6`.

use trueroot_common::net::{
    DnsKey, DnsVal, EFF_NO_DNS, EGRESS_RULES_MAX, EGRESS_SETS_MAX, EgressRule, EgressSet,
    SET_CIDRS_MAX, SET_NAMES_MAX, SET_PORTS_ANY, SET_PORTS_MAX, grade, in_scope, net_stat, reason,
    verdict,
};
use trueroot_common::{SessionRef, TaskLineage, config_idx, mode};

use crate::maps::{
    DNS_LEARNED, DNS_RESOLVERS, EGRESS_RULES_A, EGRESS_RULES_B, EGRESS_SETS_A, EGRESS_SETS_B,
    NET_CTL, POLICY_SEL, config, enforcing,
};
use crate::net::count;

const DNS_PORT: u16 = 53;
const EFF_AUDIT: u32 = 0;
const EFF_DENIED: u32 = 1;
const EFF_STALE: u32 = 2;

/// What [`evaluate`] decided, in the fields of `RawNetConn`.
#[derive(Clone, Copy)]
pub struct Verdict {
    pub verdict: u8,
    pub reason: u8,
    pub grade: u8,
    pub rule_idx: u32,
    pub mode: u32,
    pub effective: u32,
    pub policy_gen: u32,
    pub name_hash: u64,
    /// The call must fail. Only ever true for an enforce-mode rule while
    /// `enforcing()` holds and DNS learning is live.
    pub deny: bool,
}

#[inline(always)]
fn same_session(a: &SessionRef, b: &SessionRef) -> bool {
    a.root_tgid == b.root_tgid && a.root_start_ns == b.root_start_ns
}

/// The `DNS_LEARNED` row of `key`, or one of all `z` (which is 0, see
/// [`evaluate`]). Not an `Option`: with one, the verifier followed "found" and
/// "not found" apart from each other to the next name.
#[inline(always)]
fn learned(key: &DnsKey, z: u32) -> DnsVal {
    match DNS_LEARNED.get_ptr(key) {
        // SAFETY: a live map value; copied out at once.
        Some(p) => unsafe { *p },
        None => DnsVal {
            expires_ns: u64::from(z),
            q_tgid: z,
            q_tags: z,
            q_session: SessionRef {
                root_tgid: z,
                _pad: z,
                root_start_ns: u64::from(z),
            },
        },
    }
}

/// The two halves of a 16-byte address as words, for masking.
#[inline(always)]
fn words(a: &[u8; 16]) -> (u64, u64) {
    // SAFETY: 16 readable bytes; the reads are unaligned.
    unsafe {
        let p = a.as_ptr().cast::<u64>();
        (p.read_unaligned(), p.add(1).read_unaligned())
    }
}

/// The egress decision for a call by a process holding `tags` to
/// `daddr` (v4-mapped for IPv4) port `dport`, from a socket in network
/// namespace `scope` (`netns_scope`).
///
/// The decision order, as built:
///
/// 1. **Rules.** `sel = POLICY_SEL[0]` is read once and only that set's
///    `EGRESS_RULES_*` and `EGRESS_SETS_*` are used. Every rule slot with
///    `tag_mask & tags != 0` applies; the destination sets allowed are
///    the union of their `set_mask`s. No such slot: `NO_RULE`, and
///    nothing below runs. The rule reported (`rule_idx`, `mode`) is the
///    first applying enforce-mode slot, else the first applying slot.
/// 2. **Resolvers.** A destination in `DNS_RESOLVERS` on port 53 is
///    `ALLOWED`: a tagged process may always ask the configured
///    resolvers.
/// 3. **Sets**, in index order, each set's CIDRs before its names. A set
///    matches a port when one of its `ports` equals `dport`, or when its
///    `n_ports` is [`SET_PORTS_ANY`]. A set with `n_ports == 0` matches
///    no port.
///    - A CIDR that contains `daddr`: `ALLOWED` when the port matches,
///      else the reason `PORT` is remembered.
///    - A name with a `DNS_LEARNED` row for `daddr`: when the row has not
///      expired, `ALLOWED` if the port matches (with the row's grade and
///      the name's hash), else `PORT` is remembered; when it has expired,
///      `EXPIRED` is remembered. The row is the one of the socket's own
///      network namespace. When that has none in force, the host's counts:
///      a container's names may be looked up for it from there. The host
///      never takes a row of another namespace.
///
///    The first `ALLOWED` ends the walk. The grade is `OWN_SOCKET` when
///    the query came from this process (`q_tgid`), or from its package
///    or agent session and that session is not zero; else `HOST_WIDE`.
/// 4. **Otherwise `WOULD_DENY`**, counted in `EGRESS_WOULD_DENY`, with the
///    strongest reason remembered: `PORT`, else `EXPIRED`, else
///    `NEVER_LEARNED`.
///
/// `NET_CTL.dns_live == 0` (the ingress program is not attached, or no
/// resolver is configured) changes step 4 only. Steps 2 and 3 run as
/// written: name lookups still run, so a row learned earlier and not yet
/// expired still allows. A call that reaches step 4 gets reason
/// `DNS_UNAVAILABLE` whatever was remembered (a CIDR match on the wrong
/// port reports `DNS_UNAVAILABLE`, not `PORT`), `effective = EFF_NO_DNS`,
/// a count in `EGRESS_NO_DNS`, and is never denied.
///
/// `effective` for a `WOULD_DENY` with DNS live: 0 (audit) for an
/// audit-mode rule; for an enforce-mode rule 1 with `deny` set when
/// `enforcing()`, 2 when `ENFORCE_ENABLED` is set and the heartbeat is
/// stale, else 0.
#[inline(always)]
pub fn evaluate(
    tags: u32,
    tgid: u32,
    l: &TaskLineage,
    scope: u32,
    daddr: &[u8; 16],
    dport: u16,
    now: u64,
) -> Verdict {
    let sel = POLICY_SEL.get(0).copied().unwrap_or(0) & 1;
    let mut v = Verdict {
        verdict: verdict::NO_RULE,
        reason: reason::NONE,
        grade: grade::NONE,
        rule_idx: 0,
        mode: mode::AUDIT,
        effective: EFF_AUDIT,
        policy_gen: config(config_idx::POLICY_GEN_A + sel) as u32,
        name_hash: 0,
        deny: false,
    };

    // 1. The applying rules.
    let mut sets = 0u32;
    let mut found = false;
    let mut i = 0u32;
    while i < EGRESS_RULES_MAX as u32 {
        let rule: Option<&EgressRule> = if sel == 0 {
            EGRESS_RULES_A.get(i)
        } else {
            EGRESS_RULES_B.get(i)
        };
        i += 1;
        let Some(r) = rule else { continue };
        if r.tag_mask & tags == 0 {
            continue;
        }
        sets |= r.set_mask;
        if !found || (v.mode != mode::ENFORCE && r.mode == mode::ENFORCE) {
            v.rule_idx = r.rule_idx;
            v.mode = r.mode;
        }
        found = true;
    }
    if !found {
        return v;
    }

    // 2. The configured resolvers.
    if dport == DNS_PORT && DNS_RESOLVERS.get_ptr(daddr).is_some() {
        v.verdict = verdict::ALLOWED;
        return v;
    }

    // 3. The allowed sets.
    //
    // `port_seen` and `expired_seen` are 0 or 1, but never a constant to
    // the verifier: "false" is `z` and "true" is `1 ^ z`, where `z` is 0
    // (boot time is far below 2^63 ns) and the verifier cannot know it.
    // As constants they were precise at the final branch, every
    // combination of them was a distinct state at every step of the walk,
    // and the walk exceeded the 1,000,000-instruction limit on 6.18 and
    // 7.2 (docs/spikes/verifier-counts.md has the same lesson for exec).
    let z = (now >> 63) as u32;
    let (d0, d1) = words(daddr);
    let salt = in_scope(0, scope);
    let mut port_seen = z;
    let mut expired_seen = z;
    let mut s = 0u32;
    while s < EGRESS_SETS_MAX as u32 {
        let idx = s;
        s += 1;
        if sets & (1 << idx) == 0 {
            continue;
        }
        let set: Option<&EgressSet> = if sel == 0 {
            EGRESS_SETS_A.get(idx)
        } else {
            EGRESS_SETS_B.get(idx)
        };
        let Some(set) = set else { continue };

        let mut port_ok = if set.n_ports == SET_PORTS_ANY {
            1 ^ z
        } else {
            z
        };
        let mut p = 0usize;
        while p < SET_PORTS_MAX {
            if (p as u32) < set.n_ports && set.ports[p] == dport {
                port_ok = 1 ^ z;
            }
            p += 1;
        }

        let mut c = 0usize;
        while c < SET_CIDRS_MAX {
            if c as u32 >= set.n_cidrs {
                break;
            }
            let (a0, a1) = words(&set.cidrs[c].addr);
            let (m0, m1) = words(&set.cidrs[c].mask);
            c += 1;
            if d0 & m0 != a0 || d1 & m1 != a1 {
                continue;
            }
            if port_ok != 0 {
                v.verdict = verdict::ALLOWED;
                return v;
            }
            port_seen = 1 ^ z;
        }

        let mut n = 0usize;
        while n < SET_NAMES_MAX {
            if n as u32 >= set.n_names {
                break;
            }
            let name_hash = set.names[n];
            n += 1;
            let mut key = DnsKey {
                name_hash: name_hash ^ salt,
                addr: *daddr,
            };
            let mut row = learned(&key, z);
            key.name_hash = name_hash;
            let host = learned(&key, z);
            let seen = row.expires_ns | host.expires_ns;
            if row.expires_ns < now {
                row = host;
            }
            if row.expires_ns < now {
                if seen != 0 {
                    expired_seen = 1 ^ z;
                }
                continue;
            }
            if port_ok == 0 {
                port_seen = 1 ^ z;
                continue;
            }
            let session = &row.q_session;
            let has_session = session.root_tgid != 0 || session.root_start_ns != 0;
            let own = row.q_tgid == tgid
                || (has_session
                    && (same_session(session, &l.pkg_session)
                        || same_session(session, &l.agent_session)));
            v.verdict = verdict::ALLOWED;
            v.grade = if own {
                grade::OWN_SOCKET
            } else {
                grade::HOST_WIDE
            };
            v.name_hash = name_hash;
            return v;
        }
    }

    // 4. Not allowed.
    v.verdict = verdict::WOULD_DENY;
    count(net_stat::EGRESS_WOULD_DENY);
    let dns_live = NET_CTL.get(0).is_some_and(|c| c.dns_live != 0);
    if !dns_live {
        v.reason = reason::DNS_UNAVAILABLE;
        v.effective = EFF_NO_DNS;
        count(net_stat::EGRESS_NO_DNS);
        return v;
    }
    v.reason = if port_seen != 0 {
        reason::PORT
    } else if expired_seen != 0 {
        reason::EXPIRED
    } else {
        reason::NEVER_LEARNED
    };
    if v.mode == mode::ENFORCE {
        if enforcing() {
            v.effective = EFF_DENIED;
            v.deny = true;
        } else if config(config_idx::ENFORCE_ENABLED) == 1 {
            v.effective = EFF_STALE;
        }
    }
    v
}
