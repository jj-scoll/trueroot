//! W4: the kernel's network counters and the three derived states of
//! `status.json` `net`.

use std::io;
use std::path::Path;

use aya::Ebpf;
use aya::maps::{Array, Map, MapData, PerCpuArray};
use trueroot_common::maps;
use trueroot_common::net::{EGRESS_RULES_MAX, EgressRule, NetCtl, net_stat};

use crate::loader::net_hooks;
use crate::status::NetKernel;

fn other(what: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{what}: {e}"))
}

/// `NET_STATS`, summed over CPUs.
pub struct NetCounters(PerCpuArray<MapData, u64>);

impl NetCounters {
    pub fn take(ebpf: &mut Ebpf) -> io::Result<Self> {
        let map = ebpf
            .take_map(maps::NET_STATS)
            .ok_or_else(|| other(maps::NET_STATS, "not in the object"))?;
        Ok(Self(
            PerCpuArray::try_from(map).map_err(|e| other(maps::NET_STATS, e))?,
        ))
    }

    fn sum(&self, idx: u32) -> u64 {
        self.0
            .get(&idx, 0)
            .map(|v| v.iter().copied().fold(0u64, u64::wrapping_add))
            .unwrap_or(0)
    }

    pub fn read(&self) -> NetKernel {
        NetKernel {
            ring_full: self.sum(net_stat::RING_FULL),
            flow_full: self.sum(net_stat::FLOW_FULL),
            dns_full: self.sum(net_stat::DNS_FULL),
            dns_budget: self.sum(net_stat::DNS_BUDGET),
            dns_truncated: self.sum(net_stat::DNS_TRUNCATED),
            dns_malformed: self.sum(net_stat::DNS_MALFORMED),
            dns_busy: self.sum(net_stat::DNS_BUSY),
            dns_untrusted_source: self.sum(net_stat::DNS_UNTRUSTED_SOURCE),
            dns_no_query: self.sum(net_stat::DNS_NO_QUERY),
            dns_sock_full: self.sum(net_stat::DNS_SOCK_FULL),
            dns_learned: self.sum(net_stat::DNS_LEARNED),
            egress_would_deny: self.sum(net_stat::EGRESS_WOULD_DENY),
            egress_no_dns: self.sum(net_stat::EGRESS_NO_DNS),
            conn_seen: self.sum(net_stat::CONN_SEEN),
            send_seen: self.sum(net_stat::SEND_SEEN),
            dns_seen: self.sum(net_stat::DNS_SEEN),
            udp_connect_unspec: self.sum(net_stat::UDP_CONNECT_UNSPEC),
            udp_send_unspec: self.sum(net_stat::UDP_SEND_UNSPEC),
            would_deny_lost: self.sum(net_stat::WOULD_DENY_LOST),
        }
    }
}

/// Reads what the egress programs act on, through the maps' pins: its own
/// file descriptors, so nothing is taken out of the `Ebpf` (the policy
/// backend owns `POLICY_SEL`, and from Task 13 the `EGRESS_*` maps).
pub struct EgressView {
    sel: Array<MapData, u32>,
    rules: [Array<MapData, EgressRule>; 2],
    ctl: Array<MapData, NetCtl>,
}

impl EgressView {
    pub fn open(maps_dir: &Path) -> io::Result<Self> {
        let pin = |name: &'static str| {
            MapData::from_pin(maps_dir.join(name))
                .map(Map::Array)
                .map_err(|e| other(name, e))
        };
        Ok(Self {
            sel: Array::try_from(pin(maps::POLICY_SEL)?).map_err(|e| other(maps::POLICY_SEL, e))?,
            rules: [
                Array::try_from(pin(maps::EGRESS_RULES_A)?)
                    .map_err(|e| other(maps::EGRESS_RULES_A, e))?,
                Array::try_from(pin(maps::EGRESS_RULES_B)?)
                    .map_err(|e| other(maps::EGRESS_RULES_B, e))?,
            ],
            ctl: Array::try_from(pin(maps::NET_CTL)?).map_err(|e| other(maps::NET_CTL, e))?,
        })
    }

    /// Whether the active rule set has a rule (any `tag_mask != 0`).
    pub fn rules_loaded(&self) -> bool {
        let sel = self.sel.get(&0, 0).unwrap_or(0) & 1;
        let rules = &self.rules[sel as usize];
        (0..EGRESS_RULES_MAX as u32).any(|i| rules.get(&i, 0).is_ok_and(|r| r.tag_mask != 0))
    }

    /// `NET_CTL[0].dns_live`.
    pub fn dns_live(&self) -> bool {
        self.ctl.get(&0, 0).is_ok_and(|c| c.dns_live != 0)
    }
}

/// `None` when the net group is switched off; `"unavailable"` without
/// cgroup2 or with none of its hooks attached; `"active"` with all of them.
pub fn net_state(attached: &[String], net_enabled: bool, cgroup2: bool) -> Option<&'static str> {
    if !net_enabled {
        return None;
    }
    let hooks = net_hooks();
    let n = hooks
        .iter()
        .filter(|h| attached.iter().any(|a| a == *h))
        .count();
    Some(if !cgroup2 || n == 0 {
        "unavailable"
    } else if n == hooks.len() {
        "active"
    } else {
        "partial"
    })
}

pub fn egress_state(rules_loaded: bool, dns_live: bool) -> &'static str {
    match (rules_loaded, dns_live) {
        (false, _) => "off",
        (true, true) => "audit",
        (true, false) => "audit-only-no-dns",
    }
}

/// Which sockets the names behind allowed connects were learned on.
pub fn resolver_grade(own: u64, host: u64) -> Option<&'static str> {
    match (own, host) {
        (0, 0) => None,
        (_, 0) => Some("own-socket"),
        (0, _) => Some("host-wide"),
        _ => Some("mixed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hooks(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn net_state_has_four_readings() {
        let all = net_hooks();
        let mut with_core = hooks(&all);
        with_core.push("sched_process_exec".into());
        assert_eq!(net_state(&with_core, false, true), None);
        assert_eq!(net_state(&with_core, true, true), Some("active"));
        assert_eq!(net_state(&hooks(&all[1..]), true, true), Some("partial"));
        assert_eq!(
            net_state(&hooks(&["sched_process_exec"]), true, true),
            Some("unavailable")
        );
        assert_eq!(net_state(&[], true, false), Some("unavailable"));
    }

    #[test]
    fn egress_state_has_three_readings() {
        assert_eq!(egress_state(false, true), "off");
        assert_eq!(egress_state(false, false), "off");
        assert_eq!(egress_state(true, true), "audit");
        assert_eq!(egress_state(true, false), "audit-only-no-dns");
    }

    #[test]
    fn resolver_grade_has_four_readings() {
        assert_eq!(resolver_grade(0, 0), None);
        assert_eq!(resolver_grade(3, 0), Some("own-socket"));
        assert_eq!(resolver_grade(0, 2), Some("host-wide"));
        assert_eq!(resolver_grade(1, 1), Some("mixed"));
    }
}
