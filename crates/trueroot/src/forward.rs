//! The alerts-and-coverage feed for a log shipper (W6, spec §5): a second
//! [`crate::sink::EcsSink`] that writes only what [`wanted`] keeps, and rate
//! limits only what [`rate_limited`] selects.

use trueroot_events::{Effective, Event};

use crate::entity::policy_match_is_allow;

/// A positive list: an alert that is not a policy match the policy lets
/// through (an allow, an excepted opener), or a coverage event. Exec, exit
/// and every other `kind = "event"` stay off the feed, so a filtered event
/// is never a drop.
pub fn wanted(e: &Event) -> bool {
    (e.event.kind == "alert" && !is_let_through(e)) || e.event.action == "coverage"
}

fn is_let_through(e: &Event) -> bool {
    e.event.action == "policy_match"
        && e.lineage.as_ref().is_some_and(|l| {
            l.effective == Some(Effective::Excepted)
                || l.reason.as_deref().is_some_and(policy_match_is_allow)
        })
}

/// Alerts are rate limited on the feed; coverage is never.
pub fn rate_limited(e: &Event) -> bool {
    e.event.kind == "alert"
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueroot_events::{
        AvAction, Coverage, Effective, EntityId, EventId, File, Lineage, Process, Rule,
    };

    fn at() -> jiff::Timestamp {
        "2026-12-01T00:00:00Z".parse().unwrap()
    }

    fn process() -> Process {
        Process {
            entity_id: EntityId::new("0123456789abcdef", 1, 1),
            pid: 1,
            executable: "/bin/a".into(),
            args: vec![],
            parent: None,
            exit_code: None,
        }
    }

    fn rule() -> Rule {
        Rule {
            id: "r".into(),
            name: "r".into(),
            ruleset: None,
            license: None,
            author: None,
        }
    }

    fn policy(reason: &str, effective: Effective) -> Event {
        let mut l = Lineage::new(vec![]);
        l.reason = Some(reason.into());
        let file = File {
            path: "/x".into(),
            ..File::default()
        };
        Event::policy_match(
            at(),
            EventId::new_at(at()),
            process(),
            None,
            file,
            rule(),
            effective,
            l,
        )
    }

    fn exec() -> Event {
        Event::process_exec(
            at(),
            EventId::new_at(at()),
            process(),
            None,
            Lineage::new(vec![]),
        )
    }

    #[test]
    fn wanted_is_a_positive_list() {
        let deny = policy("deny by rule r on class c; mode enforce", Effective::Denied);
        let allow = policy("allow by rule r on class c; mode audit", Effective::Audit);
        let excepted = policy(
            "excepted by rule r on class c; mode enforce",
            Effective::Excepted,
        );
        let sigma = Event::sigma_match(at(), EventId::new_at(at()), &exec(), rule(), "high");
        let coverage = Event::coverage(at(), EventId::new_at(at()), Coverage::default());
        let mut future_alert = deny.clone();
        future_alert.event.action = "egress_match".into();
        let exit = Event::process_exit(
            at(),
            EventId::new_at(at()),
            process(),
            None,
            Lineage::new(vec![]),
        );
        let mut connect = exec();
        connect.event.action = "connect".into();

        for e in [&deny, &sigma, &coverage, &future_alert] {
            assert!(wanted(e), "{} should be forwarded", e.event.action);
        }
        for e in [&exec(), &exit, &allow, &excepted, &connect] {
            assert!(!wanted(e), "{} should not be forwarded", e.event.action);
        }
    }

    /// A skip is reported on the feed by the coverage event it degrades,
    /// not as a malware alert of its own (#37).
    #[test]
    fn av_skip_is_not_forwarded_but_av_match_is() {
        let av = |action| {
            Event::av(
                at(),
                EventId::new_at(at()),
                action,
                Some(process()),
                None,
                File {
                    path: "/x".into(),
                    ..File::default()
                },
                (action == AvAction::Match).then(rule),
                Effective::Audit,
                Lineage::new(vec![]),
            )
        };
        assert!(wanted(&av(AvAction::Match)));
        assert!(!wanted(&av(AvAction::Skip)));
    }

    #[test]
    fn only_alerts_are_rate_limited() {
        let deny = policy("deny by rule r on class c; mode enforce", Effective::Denied);
        let coverage = Event::coverage(at(), EventId::new_at(at()), Coverage::default());
        assert!(rate_limited(&deny));
        assert!(!rate_limited(&coverage));
    }
}
