//! The reference evaluator. The kernel walker (Task 13) must match it.

use trueroot_common::{
    ANY_DIR_CHILD_DEV, ANY_DIR_DEV, CLASS_EXCLUDED, InodeKey, MAX_RULES_PER_CLASS, NameKey,
    SUFFIX_DEV, SUFFIX_MAX_LEN, dir_word, suffix,
};
use trueroot_events::Mode;

use crate::compile::CompiledPolicy;

/// `RuleEntry.action` / `RuleEntry.mode` values, defined once in
/// `trueroot_common::{action, mode}` (shared with the kernel walker).
pub use trueroot_common::action::{ALLOW as ACTION_ALLOW, DENY as ACTION_DENY};
pub use trueroot_common::mode::{AUDIT as MODE_AUDIT, ENFORCE as MODE_ENFORCE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// No rule matched. The access proceeds and no event is emitted.
    NoMatch,
    Allow {
        rule: u32,
    },
    Deny {
        rule: u32,
        mode: Mode,
    },
    /// A deny covers the access and excepts the opener. The access proceeds
    /// and is on record as excepted.
    Excepted {
        rule: u32,
        mode: Mode,
    },
}

/// Decide an open of an object in `class_id` by a process with lineage
/// `tags` whose `mm->exe_file` is `opener`.
///
/// Evaluation order:
/// 1. Look up the class's `RuleSet`. Class 0 (the object is in no class) and
///    a class with no rules give `NoMatch`.
/// 2. Walk entries `0..min(n, MAX_RULES_PER_CLASS)`, which are in ascending
///    `rule_idx` (rule id order). An entry **matches** when
///    `tag_mask & tags != 0` (the process carries any of the rule's tags)
///    **and** it is not excepted: an entry with `opener_set != 0` does not
///    match when `(opener_set, opener)` is in `openers`. Exceptions are per
///    rule. The kernel honours none for a process that mapped code from a
///    file that not only root can write; for that, pass an `opener` no set
///    holds.
/// 3. If any matching entry is a deny, the result is `Deny`: the first
///    matching enforce-mode deny if there is one, else the first matching
///    deny. Deny always beats allow, whatever the order.
/// 4. Else, if any matching entry is an allow, the result is `Allow` with the
///    first one.
/// 5. Else, if a deny was excepted, `Excepted` with it (of several, chosen as
///    in 3).
/// 6. Else `NoMatch`. An untagged process (`tags == 0`) never matches,
///    because `check` forbids rules with empty tags.
///
/// An entry with an unknown `action` is ignored, and any `mode` other than
/// `MODE_ENFORCE` counts as audit, so a corrupt entry fails open.
pub fn evaluate(c: &CompiledPolicy, class_id: u32, tags: u32, opener: InodeKey) -> Decision {
    evaluate_name(c, class_id, tags, opener, None)
}

/// [`evaluate`] for the name `name` (`None`: none could be read): an entry
/// whose slot is gated in `RuleSet.suffix` (`suffix_only`) is skipped
/// unless the name ends with one of the class's suffixes. As the kernel,
/// for each suffix length `L` the class lists, the name's last `L` bytes
/// are looked up among the class's `NAMED` suffix rows.
pub fn evaluate_name(
    c: &CompiledPolicy,
    class_id: u32,
    tags: u32,
    opener: InodeKey,
    name: Option<&str>,
) -> Decision {
    let Some((_, set)) = c.rules.iter().find(|(id, _)| *id == class_id) else {
        return Decision::NoMatch;
    };
    let gated = set.suffix >> suffix::GATE_SHIFT;
    let hit = gated != 0 && name.is_some_and(|n| suffix_hit(c, set.suffix, n));
    let n = (set.n as usize).min(MAX_RULES_PER_CLASS);
    let mut deny: Option<(u32, Mode)> = None;
    let mut allow: Option<u32> = None;
    let mut except: Option<(u32, Mode)> = None;
    for (i, e) in set.rules[..n].iter().enumerate() {
        if gated & (1 << i) != 0 && !hit {
            continue;
        }
        if e.tag_mask & tags == 0 {
            continue;
        }
        let excepted = e.opener_set != 0
            && c.openers
                .iter()
                .any(|o| o.set == e.opener_set && o.exe == opener);
        match e.action {
            ACTION_DENY => {
                let mode = if e.mode == MODE_ENFORCE {
                    Mode::Enforce
                } else {
                    Mode::Audit
                };
                let pick = if excepted { &mut except } else { &mut deny };
                match pick {
                    None | Some((_, Mode::Audit)) if mode == Mode::Enforce => {
                        *pick = Some((e.rule_idx, mode));
                    }
                    None => *pick = Some((e.rule_idx, mode)),
                    _ => {}
                }
            }
            ACTION_ALLOW if !excepted => {
                allow.get_or_insert(e.rule_idx);
            }
            _ => {}
        }
    }
    match (deny, allow, except) {
        (Some((rule, mode)), _, _) => Decision::Deny { rule, mode },
        (None, Some(rule), _) => Decision::Allow { rule },
        (None, None, Some((rule, mode))) => Decision::Excepted { rule, mode },
        (None, None, None) => Decision::NoMatch,
    }
}

/// Whether `name` ends with one of the suffixes of the set in `word`
/// (`RuleSet.suffix`), looked up by length as the kernel does.
fn suffix_hit(c: &CompiledPolicy, word: u32, name: &str) -> bool {
    let set_id = word >> suffix::SET_SHIFT;
    let b = name.as_bytes();
    (1..=SUFFIX_MAX_LEN).any(|l| {
        if word & suffix::LEN_MASK & (1 << (l - 1)) == 0 || b.len() < l {
            return false;
        }
        let mut key = NameKey {
            dir: InodeKey {
                dev: SUFFIX_DEV,
                ino: u64::from(set_id),
            },
            name: [0; 32],
        };
        key.name[..l].copy_from_slice(&b[b.len() - l..]);
        c.named.iter().any(|&(k, _)| k == key)
    })
}

/// The class whose `names` hold `path` (absolute; for a `/file` entry, from the
/// root of the file's own filesystem), for a file no class holds
/// by its inode, its directory's or an absent file's name: the kernel looks
/// `names` up last, and only for a write or a change of names. In order, the
/// name with its directory's name, the name alone, and the directory with
/// its parent's name; the first row found decides, an excluded one as "no
/// class".
pub fn class_in_any_dir(c: &CompiledPolicy, path: &str) -> Option<u32> {
    let mut up = path.rsplit('/');
    // The kernel calls the root of a filesystem `/`, and it is its own parent.
    let mut part = || match up.next() {
        None | Some("") => b"/".as_slice(),
        Some(p) => p.as_bytes(),
    };
    let (name, parent, grandparent) = (part(), part(), part());
    let row = |dev, ino, name: &[u8]| {
        let mut key = NameKey {
            dir: InodeKey { dev, ino },
            name: [0; 32],
        };
        // As the kernel's string read: at most 31 bytes and a NUL.
        let n = name.len().min(31);
        key.name[..n].copy_from_slice(&name[..n]);
        c.any_dir.iter().find(|(k, _)| *k == key).map(|&(_, id)| id)
    };
    row(ANY_DIR_DEV, dir_word(parent).unwrap_or(0), name)
        .or_else(|| row(ANY_DIR_DEV, 0, name))
        .or_else(|| {
            row(
                ANY_DIR_CHILD_DEV,
                dir_word(grandparent).unwrap_or(0),
                parent,
            )
        })
        .filter(|&id| id != CLASS_EXCLUDED)
}

/// Issue #83 (B2), as the kernel's untagged branch: the rule a `file_open`
/// of `object` by an untagged process running `opener` is audited under,
/// unless the rule excepts `opener`.
pub fn evaluate_untagged(c: &CompiledPolicy, object: InodeKey, opener: InodeKey) -> Option<u32> {
    let (_, e) = c.untagged_obj.iter().find(|(k, _)| *k == object)?;
    let excepted = e.opener_set != 0
        && c.openers
            .iter()
            .any(|o| o.set == e.opener_set && o.exe == opener);
    (!excepted).then_some(e.rule_idx)
}
