//! Whether a loaded rule could be evaluated in the kernel at `bprm_check`
//! (spec, "Appendix A kill-tests" item 1), for `trueroot sigma check`.
//!
//! The definition is fixed before any measurement. A rule counts when it is
//! loaded, reads only [`HOOK_FIELDS`], uses only [`HOOK_MODIFIERS`], has no
//! inner wildcard, at most [`MAX_VALUES`] values in total, each at most
//! [`MAX_VALUE_LEN`] bytes. Its condition is and/or/not, `1 of` or `all of`
//! for every rule the engine loads: aggregation and correlation are
//! unsupported.

use serde::Serialize;

use super::engine::RuleInfo;
use super::load::RuleSet;

pub const HOOK_FIELDS: [&str; 4] = ["Image", "ParentImage", "User", "CommandLine"];
pub const HOOK_MODIFIERS: [&str; 4] = ["contains", "startswith", "endswith", "all"];
pub const MAX_VALUES: usize = 32;
pub const MAX_VALUE_LEN: usize = 64;

/// Counts over one rules directory.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Expressible {
    /// Expressible with the 32-value cap.
    pub headline: usize,
    /// As `headline`, and not reading `CommandLine`.
    pub without_commandline: usize,
    pub cap8: usize,
    pub cap16: usize,
    pub uncapped: usize,
    /// Every `*.yml`/`*.yaml` file seen, of any class.
    pub denominator: usize,
    /// Loaded rules with an upper-case letter in a value (matching is
    /// case-sensitive, SigmaHQ assumes insensitive).
    pub has_upper: usize,
}

/// Whether `info` is expressible with at most `cap` values in total (`None`:
/// no cap). `commandline` false also refuses a rule that reads
/// `CommandLine`.
pub fn expressible(info: &RuleInfo, cap: Option<usize>, commandline: bool) -> bool {
    let fields_ok = info.fields.iter().all(|u| {
        HOOK_FIELDS.contains(&u.field.as_str())
            && (commandline || u.field != "CommandLine")
            && u.modifiers
                .iter()
                .all(|m| HOOK_MODIFIERS.contains(&m.as_str()))
            && !u.inner_wildcard
            && u.max_value_len <= MAX_VALUE_LEN
    });
    let total: usize = info.fields.iter().map(|u| u.values).sum();
    fields_ok && cap.is_none_or(|c| total <= c)
}

/// The counts for a loaded directory. Only loaded rules can count.
pub fn summarize(set: &RuleSet) -> Expressible {
    let mut out = Expressible {
        denominator: set
            .report
            .per_file
            .iter()
            .filter(|(p, _)| p.extension().is_some_and(|e| e == "yml" || e == "yaml"))
            .count(),
        ..Expressible::default()
    };
    for l in &set.rules {
        let i = l.rule.info();
        let n = |cap, cmd| usize::from(expressible(i, cap, cmd));
        out.headline += n(Some(MAX_VALUES), true);
        out.without_commandline += n(Some(MAX_VALUES), false);
        out.cap8 += n(Some(8), true);
        out.cap16 += n(Some(16), true);
        out.uncapped += n(None, true);
        out.has_upper += usize::from(i.fields.iter().any(|u| u.has_upper));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::engine::{CompiledRule, FieldUse, Lookup};
    use crate::detect::load::{Class, Loaded, Report};
    use std::path::PathBuf;

    fn use_(field: &str, modifiers: &[&str], values: usize, max_value_len: usize) -> FieldUse {
        FieldUse {
            field: field.into(),
            modifiers: modifiers.iter().map(|m| (*m).to_owned()).collect(),
            values,
            max_value_len,
            inner_wildcard: false,
            has_upper: false,
        }
    }

    fn info(fields: Vec<FieldUse>) -> RuleInfo {
        RuleInfo {
            title: "t".into(),
            fields,
            ..RuleInfo::default()
        }
    }

    fn base() -> RuleInfo {
        info(vec![
            use_("Image", &["endswith"], 1, 10),
            use_("CommandLine", &["contains", "all"], 2, 5),
        ])
    }

    #[test]
    fn base_rule_is_expressible() {
        assert!(expressible(&base(), Some(MAX_VALUES), true));
        assert!(expressible(&base(), None, true));
        // It reads CommandLine.
        assert!(!expressible(&base(), Some(MAX_VALUES), false));
    }

    #[test]
    fn each_condition_flips_it() {
        let mut re = base();
        re.fields[0].modifiers = vec!["re".into()];
        assert!(!expressible(&re, Some(MAX_VALUES), true));

        let mut many = base();
        many.fields[0].values = 31; // 31 + 2 = 33
        assert!(!expressible(&many, Some(MAX_VALUES), true));
        assert!(expressible(&many, None, true));
        many.fields[0].values = 30; // 32
        assert!(expressible(&many, Some(MAX_VALUES), true));
        assert!(!expressible(&many, Some(16), true));

        let mut long = base();
        long.fields[0].max_value_len = 65;
        assert!(!expressible(&long, Some(MAX_VALUES), true));
        long.fields[0].max_value_len = 64;
        assert!(expressible(&long, Some(MAX_VALUES), true));

        let mut wild = base();
        wild.fields[0].inner_wildcard = true;
        assert!(!expressible(&wild, Some(MAX_VALUES), true));

        let mut parent_cmd = base();
        parent_cmd.fields.push(use_("ParentCommandLine", &[], 1, 1));
        assert!(!expressible(&parent_cmd, Some(MAX_VALUES), true));
    }

    struct Fixed(RuleInfo);

    impl CompiledRule for Fixed {
        fn info(&self) -> &RuleInfo {
            &self.0
        }
        fn matches(&self, _: &dyn Lookup) -> bool {
            false
        }
    }

    fn loaded(i: RuleInfo, name: &str) -> (Loaded, (PathBuf, Class)) {
        let path = PathBuf::from(format!("/r/{name}.yml"));
        (
            Loaded {
                rule: Box::new(Fixed(i)),
                ruleset: "local".into(),
                license: None,
                path: path.clone(),
            },
            (path, Class::Loaded),
        )
    }

    #[test]
    fn summarize_counts() {
        let mut upper = info(vec![use_("Image", &[], 10, 4)]);
        upper.fields[0].has_upper = true;
        let mut re = base();
        re.fields[0].modifiers = vec!["re".into()];
        let rules = [(base(), "a"), (upper, "b"), (re, "c")];
        let mut set = RuleSet {
            rules: Vec::new(),
            report: Report::default(),
        };
        for (i, n) in rules {
            let (l, entry) = loaded(i, n);
            set.rules.push(l);
            set.report.per_file.push(entry);
        }
        set.report
            .per_file
            .push(("/r/d.yml".into(), Class::Failed("x".into())));
        set.report
            .per_file
            .push(("/r/sub".into(), Class::Failed("dir".into())));
        assert_eq!(
            summarize(&set),
            Expressible {
                headline: 2,
                without_commandline: 1,
                cap8: 1,
                cap16: 2,
                uncapped: 2,
                denominator: 4,
                has_upper: 1,
            }
        );
    }
}
