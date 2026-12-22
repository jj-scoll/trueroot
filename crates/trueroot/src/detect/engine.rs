//! The Sigma engine behind a local trait, so the detection thread, rule
//! loading and `sigma check` can be built and tested before the evaluator
//! crate is a dependency.

/// What a rule reads from an event: every value of a field (zero or more),
/// typed as JSON. trueroot's view always gives zero or one string.
pub use sigma_eval::Lookup;
/// A rule's `logsource`, and one use of a field in its detection: the
/// crate's types, which `sigma check` reads.
pub use sigma_eval::{FieldUse, Logsource};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleInfo {
    pub id: Option<String>,
    pub title: String,
    pub level: Option<String>,
    pub status: Option<String>,
    pub license: Option<String>,
    /// As written, such as `attack.t1059.004`; entries that are not text are
    /// left out.
    pub tags: Vec<String>,
    pub logsource: Logsource,
    pub fields: Vec<FieldUse>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The file does not parse as a Sigma rule.
    Invalid(String),
    /// It parses, but uses something the engine does not evaluate.
    Unsupported(String),
}

pub trait CompiledRule: Send {
    fn info(&self) -> &RuleInfo;
    fn matches(&self, view: &dyn Lookup) -> bool;
}

pub trait Engine {
    fn parse(&self, yaml: &str) -> Result<Box<dyn CompiledRule>, ParseError>;
}

/// The engine of a build without the Sigma evaluator: every rule is
/// unsupported, so nothing is evaluated and nothing is counted as failed.
pub struct Unavailable;

impl Engine for Unavailable {
    fn parse(&self, _yaml: &str) -> Result<Box<dyn CompiledRule>, ParseError> {
        Err(ParseError::Unsupported(
            "no Sigma engine in this build".into(),
        ))
    }
}

/// The engine the daemon uses.
pub fn default() -> Box<dyn Engine + Send> {
    Box::new(SigmaEval)
}

/// `sigma-eval`: Sigma with Wazuh 5.0 semantics (case-sensitive matching).
pub struct SigmaEval;

impl Engine for SigmaEval {
    fn parse(&self, yaml: &str) -> Result<Box<dyn CompiledRule>, ParseError> {
        let rule = sigma_eval::Rule::from_yaml(yaml).map_err(|e| match e {
            sigma_eval::Error::Invalid(m) => ParseError::Invalid(m),
            sigma_eval::Error::Unsupported(m) => ParseError::Unsupported(m),
        })?;
        let owned = |s: Option<&str>| s.map(str::to_owned);
        let info = RuleInfo {
            id: owned(rule.id()),
            title: rule.title.clone(),
            level: owned(rule.level()),
            status: owned(rule.status()),
            license: owned(rule.license()),
            tags: rule.raw["tags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|t| owned(t.as_str()))
                .collect(),
            logsource: rule.logsource(),
            fields: rule.field_uses(),
        };
        Ok(Box::new(SigmaRule { rule, info }))
    }
}

struct SigmaRule {
    rule: sigma_eval::Rule,
    info: RuleInfo,
}

impl CompiledRule for SigmaRule {
    fn info(&self) -> &RuleInfo {
        &self.info
    }

    fn matches(&self, view: &dyn Lookup) -> bool {
        sigma_eval::matches_lookup(&self.rule, view)
    }
}

/// Test engine over a tiny YAML subset: top-level `id:`, `title:`,
/// `level:`, `license:`, `fields: A, B`, and `logsource:` with indented
/// `category:`, `product:`, `service:`. `title: bad` is `Invalid`,
/// `title: agg` is `Unsupported("aggregation")`. A rule matches only when it
/// has `match: <path>` and the view's `Image` is that path; with
/// `panic: once` its first evaluation panics.
#[cfg(test)]
pub(crate) struct FakeEngine;

#[cfg(test)]
struct FakeRule {
    info: RuleInfo,
    image: Option<String>,
    panic_once: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl CompiledRule for FakeRule {
    fn info(&self) -> &RuleInfo {
        &self.info
    }
    fn matches(&self, view: &dyn Lookup) -> bool {
        if self
            .panic_once
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            panic!("FakeRule: panic: once");
        }
        let Some(want) = &self.image else {
            return false;
        };
        view.values("Image")
            .iter()
            .any(|v| v.as_str() == Some(want.as_str()))
    }
}

#[cfg(test)]
impl Engine for FakeEngine {
    fn parse(&self, yaml: &str) -> Result<Box<dyn CompiledRule>, ParseError> {
        let mut info = RuleInfo::default();
        let (mut image, mut panic_once) = (None, false);
        let mut in_logsource = false;
        for line in yaml.lines() {
            let Some((k, v)) = line.trim().split_once(':') else {
                continue;
            };
            let indented = line.starts_with(' ');
            if !indented {
                in_logsource = k == "logsource";
            }
            let v = v.trim().to_owned();
            let ls = &mut info.logsource;
            match (indented && in_logsource, k) {
                (true, "category") => ls.category = Some(v),
                (true, "product") => ls.product = Some(v),
                (true, "service") => ls.service = Some(v),
                (false, "id") => info.id = Some(v),
                (false, "title") => info.title = v,
                (false, "level") => info.level = Some(v),
                (false, "license") => info.license = Some(v),
                (false, "tags") => info.tags = v.split(',').map(|t| t.trim().to_owned()).collect(),
                (false, "match") => image = Some(v),
                (false, "panic") => panic_once = v == "once",
                (false, "fields") => {
                    info.fields = v
                        .split(',')
                        .map(str::trim)
                        .filter(|f| !f.is_empty())
                        .map(|f| FieldUse {
                            field: f.to_owned(),
                            ..FieldUse::default()
                        })
                        .collect();
                }
                _ => {}
            }
        }
        match info.title.as_str() {
            "bad" => Err(ParseError::Invalid("bad rule".into())),
            "agg" => Err(ParseError::Unsupported("aggregation".into())),
            _ => Ok(Box::new(FakeRule {
                info,
                image,
                panic_once: panic_once.into(),
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::view::FieldView;

    const MARKER: &str = "title: Marker
id: 7f0c
level: high
license: MIT
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: /marker
  condition: selection
";

    #[test]
    fn marker_rule_matches_view() {
        let r = SigmaEval.parse(MARKER).unwrap();
        let view = FieldView::of(&[("Image", "/usr/local/bin/marker")]);
        assert!(r.matches(&view));
        assert!(!r.matches(&FieldView::of(&[("Image", "/bin/sh")])));
        assert!(!r.matches(&FieldView::default()));
    }

    #[test]
    fn aggregation_is_unsupported() {
        let yaml = MARKER.replace("condition: selection", "condition: selection | count() > 5");
        assert!(matches!(
            SigmaEval.parse(&yaml).err(),
            Some(ParseError::Unsupported(_))
        ));
    }

    #[test]
    fn bad_yaml_is_invalid() {
        assert!(matches!(
            SigmaEval.parse("title: [\n").err(),
            Some(ParseError::Invalid(_))
        ));
    }

    #[test]
    fn info_reports_fields_and_modifiers() {
        let r = SigmaEval.parse(MARKER).unwrap();
        let i = r.info();
        assert_eq!(i.id.as_deref(), Some("7f0c"));
        assert_eq!(i.title, "Marker");
        assert_eq!(i.level.as_deref(), Some("high"));
        assert_eq!(i.license.as_deref(), Some("MIT"));
        assert_eq!(i.logsource.category.as_deref(), Some("process_creation"));
        assert_eq!(i.logsource.product.as_deref(), Some("linux"));
        assert_eq!(i.fields.len(), 1);
        assert_eq!(i.fields[0].field, "Image");
        assert_eq!(i.fields[0].modifiers, ["endswith"]);
        assert_eq!(i.fields[0].values, 1);
    }

    #[test]
    fn info_reports_tags_and_tolerates_bad_ones() {
        let tags = |yaml: &str| {
            let text = format!("{yaml}{MARKER}");
            SigmaEval.parse(&text).unwrap().info().tags.clone()
        };
        assert_eq!(
            tags("tags:\n  - attack.execution\n  - 7\n  - attack.t1059.004\n"),
            ["attack.execution", "attack.t1059.004"]
        );
        assert!(tags("").is_empty());
        assert!(tags("tags: attack.t1059\n").is_empty());
        assert!(tags("tags: []\n").is_empty());
    }

    #[test]
    fn default_is_sigma_eval() {
        assert!(default().parse(MARKER).is_ok());
    }

    #[test]
    fn unavailable_is_unsupported() {
        assert_eq!(
            Unavailable.parse("title: x\n").err(),
            Some(ParseError::Unsupported(
                "no Sigma engine in this build".into()
            ))
        );
    }
}
