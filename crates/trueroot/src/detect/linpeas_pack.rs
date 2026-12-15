//! The linPEAS recon pack (`assets/sigma/linpeas/`), embedded for tests.
//! `nix/package.nix` installs the same files to `share/trueroot/sigma/linpeas`.

/// (file name, text) for the 8 rules and `ruleset.toml`.
pub(crate) const LINPEAS_PACK: [(&str, &str); 9] = [
    (
        "ruleset.toml",
        include_str!("../../assets/sigma/linpeas/ruleset.toml"),
    ),
    (
        "suid_find.yml",
        include_str!("../../assets/sigma/linpeas/suid_find.yml"),
    ),
    (
        "getcap_recursive.yml",
        include_str!("../../assets/sigma/linpeas/getcap_recursive.yml"),
    ),
    (
        "shadow_read_tool.yml",
        include_str!("../../assets/sigma/linpeas/shadow_read_tool.yml"),
    ),
    (
        "imds_request.yml",
        include_str!("../../assets/sigma/linpeas/imds_request.yml"),
    ),
    (
        "known_tool.yml",
        include_str!("../../assets/sigma/linpeas/known_tool.yml"),
    ),
    (
        "sudo_list.yml",
        include_str!("../../assets/sigma/linpeas/sudo_list.yml"),
    ),
    (
        "private_key_search.yml",
        include_str!("../../assets/sigma/linpeas/private_key_search.yml"),
    ),
    (
        "docker_socket_curl.yml",
        include_str!("../../assets/sigma/linpeas/docker_socket_curl.yml"),
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::engine::{Engine, SigmaEval};
    use crate::detect::view::FieldView;

    /// (Image, CommandLine).
    type View = (&'static str, &'static str);

    /// (file, id, positives, near misses).
    const ROWS: &[(&str, &str, &[View], &[View])] = &[
        (
            "suid_find.yml",
            "trueroot.recon.suid_find",
            &[("/usr/bin/find", "find / -perm -4000 -maxdepth 1")],
            &[("/usr/bin/find", "find / -name foo")],
        ),
        (
            "getcap_recursive.yml",
            "trueroot.recon.getcap_recursive",
            &[("/usr/sbin/getcap", "getcap -r /usr/bin")],
            &[("/usr/sbin/getcap", "getcap /usr/bin/ping")],
        ),
        (
            "shadow_read_tool.yml",
            "trueroot.cred.shadow_read_tool",
            &[("/usr/bin/cat", "cat /etc/shadow")],
            &[("/usr/bin/cat", "cat /etc/passwd")],
        ),
        (
            "imds_request.yml",
            "trueroot.cred.imds_request",
            &[(
                "/usr/bin/curl",
                "curl http://169.254.169.254/latest/meta-data/",
            )],
            &[("/usr/bin/curl", "curl https://example.com/")],
        ),
        (
            "known_tool.yml",
            "trueroot.recon.known_tool",
            &[
                ("/usr/bin/bash", "bash ./linpeas.sh"),
                ("/tmp/pspy64", "pspy64"),
            ],
            &[("/usr/bin/bash", "bash ./build.sh")],
        ),
        (
            "sudo_list.yml",
            "trueroot.recon.sudo_list",
            &[("/usr/bin/sudo", "sudo -l")],
            &[("/usr/bin/sudo", "sudo ls")],
        ),
        (
            "private_key_search.yml",
            "trueroot.cred.private_key_search",
            &[
                ("/usr/bin/grep", "grep -r PRIVATE KEY /home"),
                // As the shell passes `find / -name '*.pem'`: no quotes in argv.
                ("/usr/bin/find", "find / -name *.pem"),
            ],
            &[
                ("/usr/bin/grep", "grep -r PUBLIC KEY /home"),
                // `\*` is literal: an unescaped `*` would match this too.
                ("/usr/bin/find", "find / -name key.pem"),
            ],
        ),
        (
            "docker_socket_curl.yml",
            "trueroot.priv.docker_socket_curl",
            &[(
                "/usr/bin/curl",
                "curl --unix-socket /var/run/docker.sock http://localhost/containers/json",
            )],
            &[(
                "/usr/bin/curl",
                "curl --unix-socket /run/other.sock http://x/",
            )],
        ),
    ];

    fn text(file: &str) -> &'static str {
        LINPEAS_PACK
            .iter()
            .find(|(f, _)| *f == file)
            .unwrap_or_else(|| panic!("{file} not in LINPEAS_PACK"))
            .1
    }

    #[test]
    fn each_rule_matches_its_positive_and_not_its_near_miss() {
        assert_eq!(ROWS.len(), LINPEAS_PACK.len() - 1);
        for (file, id, pos, neg) in ROWS {
            let r = SigmaEval
                .parse(text(file))
                .unwrap_or_else(|e| panic!("{file}: parse: {e:?}"));
            assert_eq!(r.info().id.as_deref(), Some(*id), "{file}");
            assert_eq!(r.info().license.as_deref(), Some("MIT"), "{file}");
            for (image, cmd) in *pos {
                let v = FieldView::of(&[("Image", image), ("CommandLine", cmd)]);
                assert!(
                    r.matches(&v),
                    "{file}: matches is false for {image} {cmd:?}"
                );
            }
            for (image, cmd) in *neg {
                let v = FieldView::of(&[("Image", image), ("CommandLine", cmd)]);
                assert!(
                    !r.matches(&v),
                    "{file}: matches is true for {image} {cmd:?}"
                );
            }
        }
    }
}
