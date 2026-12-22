//! Masks secrets in text before it enters a bundle.
//!
//! Matching is by pattern: a secret-looking name next to a value, the login
//! part of a URL, an authorization header, a few programs' password flags,
//! and well-known token formats. A secret that looks like none of these is
//! not found, which is why the command tells the operator to look through
//! the bundle. It masks too much rather than too little.
//!
//! [`redact`] is the one place text is judged; replace its body when the
//! workspace has a shared redactor.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Captures, Regex};

/// What a secret is replaced with.
pub const MASK: &str = "[redacted]";

/// A name whose value is a secret: one of these words anywhere in it, or
/// `auth` or `pass` as its last word.
const NAME: &str = r"(?:[\w.-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|credential|cookie|api[_-]?key|(?:access|account|private|client|auth|encryption|session|shared|signing|license)[_-]?key|luks[\w.]*key)[\w.-]*|(?:[\w.-]*[_-])?(?:auth|pass))";

/// A value: quoted (also with escaped quotes, and also when the closing
/// quote was cut off), or up to the next space.
const VALUE: &str =
    r#"(?:"(?:[^"\\]|\\.)*(?:"|\z)|'[^']*(?:'|\z)|\\"(?:[^"\\]|\\[^"])*(?:\\"|\z)|\S+)"#;

/// Programs whose short flags take a password or `user:password`.
const PROGRAMS: &[(&str, &[&str])] = &[
    (r"mysql\w*|mariadb[\w-]*|sshpass|7z\w*", &["-p"]),
    ("curl", &["-u", "-U", "--user", "--proxy-user"]),
    ("redis-cli", &["-a"]),
    (r"ldap\w+", &["-w"]),
    ("zip|unzip", &["-P"]),
];

struct Program {
    /// The program's file name, alone.
    name: Regex,
    /// The program and the rest of its line.
    line: Regex,
    /// One of its flags and the value.
    flag: Regex,
    flags: &'static [&'static str],
}

struct Patterns {
    /// Each with what a match becomes.
    general: Vec<(Regex, &'static str)>,
    programs: Vec<Program>,
    name: Regex,
    flag_alone: Regex,
    assignment: Regex,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    // `\w` as ASCII: with all of Unicode in it these exceed the regex
    // crate's size limit.
    let re = |s: &str| {
        let s = s
            .replace(r"[\w", "[0-9A-Za-z_")
            .replace(r"\w", "[0-9A-Za-z_]");
        Regex::new(&s).expect("a constant pattern")
    };
    let general = [
        // A private key, also one cut short.
        (
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----|\z)".to_owned(),
            MASK,
        ),
        // The login part of a URL.
        (
            r"([A-Za-z][A-Za-z0-9+.-]*://)[^/\s]*@".to_owned(),
            "$1[redacted]@",
        ),
        // An authorization header, with or without a scheme.
        (
            format!(r#"(?i)(authorization\\?["']?\s*[:=]\s*\\?["']?(?:[a-z]\w*\s+)?){VALUE}"#),
            "$1[redacted]",
        ),
        (format!(r"(?i)\b(bearer\s+){VALUE}"), "$1[redacted]"),
        (r"(?i)\b(basic\s+)[a-z0-9+/]{12,}={0,2}".to_owned(), "$1[redacted]"),
        // `--password x`, `password=x`, `"password": "x"`.
        (format!(r"(?i)(--?{NAME}\s+){VALUE}"), "$1[redacted]"),
        (format!(r#"(?i)({NAME}\\?["']?\s*[:=]\s*){VALUE}"#), "$1[redacted]"),
        (r"(?i)([?&](?:x-amz-)?sig(?:nature)?=)[^\s&]+".to_owned(), "$1[redacted]"),
        // Token formats that name themselves.
        (
            [
                r"(?:AKIA|ASIA)[A-Z0-9]{12,}",
                r"gh[a-z]_\w{10,}",
                r"github_pat_\w{10,}",
                r"glpat-[\w-]{10,}",
                r"xox[a-z]-[\w-]{8,}",
                r"\bsk-[\w-]{16,}",
                r"\b[rps]k_(?:live|test)_\w{8,}",
                r"AIza[\w-]{20,}",
                r"npm_\w{20,}",
                r"hf_\w{20,}",
                r"pypi-[\w-]{20,}",
                r"dop_v1_\w{16,}",
                r"hvs\.[\w-]{10,}",
                r"SG\.[\w-]{10,}\.[\w-]{10,}",
                r"ya29\.[\w-]{10,}",
                r"eyJ[\w-]{6,}\.[\w-]{6,}(?:\.[\w-]*)?",
                r"AGE-SECRET-KEY-\w+",
            ]
            .join("|"),
            MASK,
        ),
    ];
    Patterns {
        general: general
            .into_iter()
            .map(|(p, with)| (re(&p), with))
            .collect(),
        programs: PROGRAMS
            .iter()
            .map(|&(name, flags)| Program {
                name: re(&format!("^(?:{name})$")),
                line: re(&format!(r"\b(?:{name})\b[^\n]*")),
                flag: re(&format!(r"(\s(?:{})[\s=]*){VALUE}", flags.join("|"))),
                flags,
            })
            .collect(),
        name: re(&format!("(?i)^{NAME}$")),
        flag_alone: re(&format!("(?i)^--?{NAME}$")),
        assignment: re(&format!("(?is)^(-{{0,2}}{NAME}[:=]).+$")),
    }
});

/// `s` with every secret it recognises replaced by [`MASK`].
pub fn redact(s: &str) -> String {
    let mut s = Cow::Borrowed(s);
    let mut replace = |re: &Regex, f: &dyn Fn(&Captures) -> String| {
        if let Cow::Owned(new) = re.replace_all(&s, f) {
            s = Cow::Owned(new);
        }
    };
    for p in &PATTERNS.programs {
        replace(&p.line, &|c| {
            let masked = p.flag.replace_all(&c[0], format!("${{1}}{MASK}"));
            masked.into_owned()
        });
    }
    for (re, with) in &PATTERNS.general {
        replace(re, &|c| {
            let mut out = String::new();
            c.expand(with, &mut out);
            out
        });
    }
    s.into_owned()
}

/// [`redact`] for an argument vector, where a flag and its value are
/// separate strings.
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut flags: &[&str] = &[];
    let mut mask_next = false;
    args.iter()
        .map(|a| {
            if std::mem::take(&mut mask_next) {
                return MASK.to_owned();
            }
            // Not only the first: `sudo mysql ...`.
            let base = a.rsplit('/').next().unwrap_or(a);
            if let Some(p) = PATTERNS.programs.iter().find(|p| p.name.is_match(base)) {
                flags = p.flags;
            }
            if PATTERNS.flag_alone.is_match(a) || flags.contains(&a.as_str()) {
                mask_next = true;
                return a.clone();
            }
            if let Some(c) = PATTERNS.assignment.captures(a) {
                return format!("{}{MASK}", &c[1]);
            }
            let attached = |f: &&&str| {
                a.starts_with(**f) && (!f.starts_with("--") || a[f.len()..].starts_with('='))
            };
            if let Some(f) = flags.iter().find(attached) {
                return format!("{f}{}{MASK}", if f.starts_with("--") { "=" } else { "" });
            }
            redact(a)
        })
        .collect()
}

/// Whether a key names a secret, so its value is masked whatever it is.
pub fn is_secret_name(name: &str) -> bool {
    PATTERNS.name.is_match(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not a token of any service.
    const PLANT: &str = "Zq9-planted.Value_77";

    /// Joined at run time, so no secret scanner takes this file for a leak.
    fn token(prefix: &[&str], fill: usize) -> String {
        format!("{}{}", prefix.concat(), "x7".repeat(fill))
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_value_next_to_a_secret_name_is_masked() {
        for s in [
            format!("password={PLANT}"),
            format!("DB_PASSWORD={PLANT} next"),
            format!("PGPASSWORD='{PLANT} two words' psql"),
            format!("password=\"{PLANT} two words\""),
            format!("password=\"{PLANT} never closed"),
            format!("{{\"api_key\": \"{PLANT}\", \"n\": 1}}"),
            format!("{{\\\"token\\\":\\\"{PLANT} two\\\"}}"),
            format!("X-Api-Key: {PLANT}"),
            format!("aws_secret_access_key = {PLANT}"),
            format!("mysql --password {PLANT} -h db"),
            format!("tool --client-secret '{PLANT} two words'"),
            format!("systemd.set_credential=name:{PLANT}"),
            format!("rd.luks.key={PLANT}"),
            format!("AccountKey={PLANT};EndpointSuffix=x"),
            format!("--auth={PLANT}"),
            format!("https://h/x?a=1&X-Amz-Signature={PLANT}"),
        ] {
            let r = redact(&s);
            assert!(!r.contains("planted"), "{s} -> {r}");
            assert!(!r.contains("two"), "{s} -> {r}");
            assert!(r.contains(MASK), "{s} -> {r}");
        }
    }

    #[test]
    fn logins_and_authorization_headers_are_masked() {
        for s in [
            format!("https://user:{PLANT}@example.com/x"),
            format!("postgres://{PLANT}@db:5432/app"),
            format!("Authorization: Bearer {PLANT}"),
            format!("Authorization: Custom {PLANT}"),
            format!("authorization={PLANT}"),
            format!("sent bearer {PLANT}"),
            "Basic cGxhbnRlZDpwbGFudGVk".to_owned(),
        ] {
            let r = redact(&s);
            assert!(!r.contains("planted"), "{s} -> {r}");
            assert!(!r.contains("cGxhbnRl"), "{s} -> {r}");
        }
        assert_eq!(
            redact("https://u:p@example.com/x"),
            format!("https://{MASK}@example.com/x")
        );
    }

    #[test]
    fn password_flags_of_known_programs_are_masked_inside_a_shell_string() {
        for s in [
            format!("mysql -h db -p{PLANT} app"),
            format!("mysqldump -P 3306 -p {PLANT}"),
            format!("/usr/bin/sshpass -p '{PLANT} two' ssh h"),
            format!("curl -s -u me:{PLANT} -U px:{PLANT} https://h"),
            format!("curl --user me:{PLANT} https://h"),
            format!("redis-cli -a {PLANT} ping"),
        ] {
            let r = redact(&s);
            assert!(!r.contains("planted"), "{s} -> {r}");
            assert!(!r.contains("two"), "{s} -> {r}");
        }
    }

    #[test]
    fn known_token_formats_are_masked_anywhere() {
        for t in [
            token(&["gh", "p_"], 18),
            token(&["github", "_pat_"], 20),
            token(&["glp", "at-"], 10),
            token(&["xo", "xb-"], 10),
            token(&["s", "k-"], 16),
            token(&["s", "k_live_"], 12),
            token(&["AI", "za"], 17),
            token(&["np", "m_"], 18),
            token(&["hv", "s."], 12),
            format!("{}{}", ["AK", "IA"].concat(), "X7".repeat(8)),
            [
                token(&["ey", "J"], 6),
                token(&["ey", "J"], 6),
                token(&[], 8),
            ]
            .join("."),
        ] {
            for s in [t.clone(), format!("/srv/{t}/x"), format!("a_{t}")] {
                // `sk-` needs a word start, or `task-` would match.
                if s.starts_with("a_") && t.starts_with("sk") {
                    continue;
                }
                let r = redact(&s);
                assert!(!r.contains("x7x7") && !r.contains("X7X7"), "{s} -> {r}");
            }
        }
    }

    #[test]
    fn a_private_key_is_masked_even_when_cut_short() {
        let begin = ["-----BEGIN OPENSSH PRIV", "ATE KEY-----"].concat();
        let end = ["-----END OPENSSH PRIV", "ATE KEY-----"].concat();
        let r = redact(&format!("a {begin}\nplanted\nplanted\n{end} b"));
        assert_eq!(r, format!("a {MASK} b"));
        assert_eq!(redact(&format!("{begin}\nplanted")), MASK);
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        for s in [
            "/usr/bin/sshd -D -p 2222",
            "docker run -p 80:80 -u root nginx",
            "BOOT_IMAGE=/vmlinuz root=UUID=1b2c ro quiet lsm=landlock,yama,bpf",
            "trueroot: tier T2 (BPF-LSM active)",
            "01a20d6d-65b8-7000-8000-000000000001",
            "task-runner-with-a-long-name --verbose",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "https://example.com/a?b=c",
            "me@example.com",
        ] {
            assert_eq!(redact(s), s);
        }
    }

    #[test]
    fn redacting_twice_changes_nothing() {
        for s in [
            format!("password={PLANT} x"),
            format!("curl -u me:{PLANT} https://u:p@h/"),
            format!("Authorization: Bearer {PLANT}"),
        ] {
            let once = redact(&s);
            assert_eq!(redact(&once), once);
        }
    }

    #[test]
    fn an_argument_vector_masks_the_value_after_its_flag() {
        for v in [
            args(&["tool", "--password", PLANT]),
            args(&["tool", "--password", "planted with spaces", "x"]),
            args(&["tool", "--api-key", PLANT, "--verbose"]),
            args(&["tool", "--token=planted with spaces"]),
            args(&["env", "GH_TOKEN=planted with spaces", "tool"]),
            args(&["mysql", "-pplanted and more"]),
            args(&["/usr/bin/mysql", "-p", PLANT]),
            args(&["sudo", "sshpass", "-p", "planted and more", "ssh", "h"]),
            args(&["curl", "-u", "me:planted and more", "https://h"]),
            args(&["curl", "--user=me:planted and more"]),
            args(&["curl", "-H", "Authorization: Bearer planted"]),
            args(&["sh", "-c", "mysql -pplanted"]),
        ] {
            let r = redact_args(&v);
            assert_eq!(r.len(), v.len());
            let joined = r.join(" ");
            assert!(!joined.contains("planted"), "{v:?} -> {r:?}");
            assert!(joined.contains(MASK), "{v:?} -> {r:?}");
        }
    }

    #[test]
    fn an_argument_vector_keeps_what_is_not_secret() {
        for v in [
            args(&["sshd", "-D", "-p", "2222"]),
            args(&["docker", "run", "-p", "80:80", "nginx"]),
            args(&["mysql", "-h", "db", "-P", "3306", "app"]),
            args(&[]),
        ] {
            assert_eq!(redact_args(&v), v);
        }
    }

    #[test]
    fn secret_names() {
        for n in ["password", "db_password", "apiKey", "GH_TOKEN", "auth"] {
            assert!(is_secret_name(n), "{n}");
        }
        for n in ["pid", "author", "path", "object_class", "monkey", "key"] {
            assert!(!is_secret_name(n), "{n}");
        }
    }
}
