//! The web-runtime pack (`assets/sigma/web/`), embedded for tests.
//! `nix/package.nix` installs the same files to `share/trueroot/sigma/web`.

/// (file name, text) for the rules and `ruleset.toml`.
pub(crate) const WEB_PACK: [(&str, &str); 2] = [
    (
        "ruleset.toml",
        include_str!("../../assets/sigma/web/ruleset.toml"),
    ),
    (
        "marker_batch.yml",
        include_str!("../../assets/sigma/web/marker_batch.yml"),
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::engine::{CompiledRule, Engine, SigmaEval};
    use crate::detect::view::{FieldView, SUPPORTED};

    fn marker_rule() -> Box<dyn CompiledRule> {
        SigmaEval
            .parse(WEB_PACK[1].1)
            .unwrap_or_else(|e| panic!("marker_batch.yml: parse: {e:?}"))
    }

    fn hit(
        r: &dyn CompiledRule,
        image: &'static str,
        cmd: &'static str,
        tags: &[&'static str],
    ) -> bool {
        let mut f = vec![("Image", image), ("CommandLine", cmd)];
        f.extend(tags.iter().map(|t| ("Tags", *t)));
        r.matches(&FieldView::of(&f))
    }

    #[test]
    fn marker_rule_loads_and_reads_only_supported_fields() {
        let r = marker_rule();
        let info = r.info();
        assert_eq!(info.id.as_deref(), Some("trueroot.web.marker_batch"));
        assert_eq!(info.license.as_deref(), Some("MIT"));
        assert_eq!(info.logsource.category.as_deref(), Some("process_creation"));
        for u in &info.fields {
            assert!(SUPPORTED.contains(&u.field.as_str()), "reads {}", u.field);
        }
        assert!(WEB_PACK[0].1.contains("license = \"MIT\""));
    }

    #[test]
    fn marker_batch_needs_a_shell_a_marker_and_web_spawn() {
        let r = marker_rule();
        let web = &["WEB_RUNTIME", "WEB_SPAWN"][..];
        // As PHP's system() runs it: `sh -c '<batch>'`.
        for cmd in [
            "sh -c echo ===; id; echo ===; uname -a",
            "sh -c echo '==='; id",
            "sh -c echo \"###\"; whoami",
            "sh -c echo ---; ls /",
        ] {
            assert!(hit(&*r, "/bin/sh", cmd, web), "{cmd}");
        }
        assert!(hit(&*r, "/usr/bin/bash", "bash -c echo ===; id", web));
        assert!(hit(
            &*r,
            "/bin/dash",
            "dash -c echo ===; id",
            &["WEB_SPAWN"]
        ));

        // Near misses: the same batch outside a web spawn (a build script),
        // in a runtime that is not a spawn, by a non-shell, or no marker.
        let batch = "sh -c echo ===; id; echo ===";
        assert!(!hit(&*r, "/bin/sh", batch, &[]));
        assert!(!hit(&*r, "/bin/sh", batch, &["WEB_RUNTIME"]));
        assert!(!hit(&*r, "/bin/sh", batch, &["PKG_INSTALL"]));
        assert!(!hit(&*r, "/usr/bin/python3", "python3 -c echo ===", web));
        assert!(!hit(&*r, "/bin/sh", "sh -c id; uname -a", web));
        assert!(!hit(&*r, "/bin/sh", "sh -c echo ==", web));
    }
}
