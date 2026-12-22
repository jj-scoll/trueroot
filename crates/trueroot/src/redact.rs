//! Masks secrets in the command lines an event carries, for the forward
//! feed. The store and `ecs_dir` stay on the host and keep the original.
//!
//! Best effort, by name and by shape: a secret under a name that is not in
//! the tables below, or a bare positional one, passes. One pass over the
//! text; every look-ahead is either consumed or bounded, so the time is
//! linear in its length.

use trueroot_events::Event;

pub const MASK: &str = "[REDACTED]";

// The patterns. Everything that decides what is a secret is in these tables.

/// A name (`--db-password`, `GITHUB_TOKEN`, `"clientSecret"`, `X-Api-Key`)
/// holds a secret when it ends in one of these, ignoring case, `-`, `_`
/// and `.`.
const NAME_ENDINGS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "authkey",
];

/// As [`NAME_ENDINGS`], but only as the whole last word: `DB_PASS`, not
/// `--bypass`. `PWD` alone is the working directory.
const NAME_LAST_WORDS: &[&str] = &["pass", "pwd"];

/// Headers whose value is `<scheme> <secret>`.
const AUTH_HEADER: &str = "authorization";

/// The schemes; without one, the first word of the value is the secret.
const AUTH_SCHEMES: &[&str] = &["bearer", "basic", "token", "digest", "negotiate", "apikey"];

/// A token known by how it starts.
struct Prefix {
    start: &'static str,
    /// Fewer characters than this after `start` is not a token.
    min: usize,
    /// `-`, `_` and `.` are part of the token, as well as letters and digits.
    punctuation: bool,
}

const fn prefix(start: &'static str, min: usize, punctuation: bool) -> Prefix {
    Prefix {
        start,
        min,
        punctuation,
    }
}

const PREFIXES: &[Prefix] = &[
    prefix("ghp_", 30, false),
    prefix("gho_", 30, false),
    prefix("ghu_", 30, false),
    prefix("ghs_", 30, true),
    prefix("ghr_", 30, false),
    prefix("github_pat_", 30, true),
    prefix("glpat-", 16, true),
    prefix("xoxa-", 16, true),
    prefix("xoxb-", 16, true),
    prefix("xoxe-", 16, true),
    prefix("xoxp-", 16, true),
    prefix("xoxr-", 16, true),
    prefix("xoxs-", 16, true),
    prefix("xapp-", 16, true),
    prefix("sk-", 20, true),
    prefix("sk_live_", 16, false),
    prefix("sk_test_", 16, false),
    prefix("rk_live_", 16, false),
    prefix("AIza", 30, true),
    prefix("ya29.", 20, true),
    prefix("npm_", 30, false),
    prefix("pypi-", 30, true),
    prefix("hf_", 30, false),
    prefix("hvs.", 20, true),
    prefix("dop_v1_", 30, false),
    prefix("shpat_", 30, false),
    prefix("SG.", 30, true),
    // A JSON Web Token: `{"` in base64.
    prefix("eyJ", 30, true),
];

/// How a program's short option takes its secret.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Short {
    /// `-pSECRET` only; `-p` alone asks for it.
    Attached,
    /// `-p SECRET` or `-pSECRET`.
    Value,
    /// `-u name:SECRET` or `-uname:SECRET`.
    UserPass,
}

/// Options that hold a secret only for one program.
const PROGRAMS: &[(&str, &[(&str, Short)])] = &[
    ("mysql", &[("-p", Short::Attached)]),
    ("mysqldump", &[("-p", Short::Attached)]),
    ("mysqladmin", &[("-p", Short::Attached)]),
    ("mariadb", &[("-p", Short::Attached)]),
    ("mariadb-dump", &[("-p", Short::Attached)]),
    ("sshpass", &[("-p", Short::Value)]),
    ("redis-cli", &[("-a", Short::Value)]),
    (
        "curl",
        &[
            ("-u", Short::UserPass),
            ("-U", Short::UserPass),
            ("--user", Short::UserPass),
            ("--proxy-user", Short::UserPass),
        ],
    ),
];

/// Masks the secrets in every command line `e` carries; returns how many.
pub fn event(e: &mut Event) -> u64 {
    let mut n = 0;
    if let Some(p) = &mut e.process {
        n += args(&mut p.args);
    }
    if let Some(b) = e.lineage.as_mut().and_then(|l| l.burst.as_mut()) {
        n += line(&mut b.first_command_line);
        n += line(&mut b.last_command_line);
        n += b.sample.iter_mut().map(line).sum::<u64>();
    }
    n
}

/// Masks an argument vector. An option and its value may be two arguments.
pub fn args(args: &mut [String]) -> u64 {
    let mut s = Scan::new(true);
    for a in args {
        s.run(a);
    }
    s.count
}

/// Masks one command line whose arguments were joined with spaces.
pub fn line(text: &mut String) -> u64 {
    let mut s = Scan::new(false);
    s.run(text);
    s.count
}

/// What the next word is, after an option or a header name.
#[derive(Clone, Copy)]
enum Want {
    /// A secret, unless it looks like another option.
    Value,
    /// `<scheme> <secret>` or `<secret>`.
    Credentials,
    /// The secret after a scheme.
    AfterScheme,
    /// The secret after a `Bearer` that no header name announced: only
    /// something long enough to be one.
    AfterBearer,
    /// `name:SECRET`.
    UserPass,
}

struct Scan {
    /// Each text is one whole argument, not a joined line.
    whole: bool,
    /// Kept from one argument to the next.
    want: Option<Want>,
    program: Option<&'static [(&'static str, Short)]>,
    count: u64,
}

/// The text being rewritten: `text[..done]` is already in `out`.
struct Out<'a> {
    text: &'a str,
    out: String,
    done: usize,
}

impl Out<'_> {
    /// Replaces `from..to`; an empty value stays empty. Both ends are at an
    /// ASCII character or an end of the text.
    fn mask(&mut self, from: usize, to: usize) -> u64 {
        if from >= to {
            return 0;
        }
        self.out.push_str(&self.text[self.done..from]);
        self.out.push_str(MASK);
        self.done = to;
        1
    }
}

fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn is_quote(b: u8) -> bool {
    matches!(b, b'"' | b'\'' | b'`')
}

fn is_space(b: u8) -> bool {
    b.is_ascii_whitespace()
}

/// The first position from `i` on whose byte `stop` accepts, else the end.
fn until(b: &[u8], i: usize, stop: impl Fn(u8) -> bool) -> usize {
    b[i..]
        .iter()
        .position(|&c| stop(c))
        .map_or(b.len(), |n| i + n)
}

/// `(from, to)` of a value at `i`: inside its quotes (which may be escaped)
/// when it is quoted, else up to a space, a quote or what `stop` accepts.
fn value_at(b: &[u8], i: usize, stop: impl Fn(u8) -> bool) -> (usize, usize) {
    let escaped = b.get(i) == Some(&b'\\') && b.get(i + 1).copied().is_some_and(is_quote);
    let q = i + usize::from(escaped);
    match b.get(q).copied().filter(|&c| is_quote(c)) {
        Some(quote) => {
            let end = until(b, q + 1, |c| c == quote || (escaped && c == b'\\'));
            (q + 1, end)
        }
        None => (i, until(b, i, |c| is_space(c) || is_quote(c) || stop(c))),
    }
}

fn is_secret_name(name: &str) -> bool {
    let bare = name.trim_start_matches('-');
    // `--no-password` takes no value.
    if bare.starts_with("no-") || bare == "PWD" {
        return false;
    }
    // Names are short; only the end of a long run can matter. The run is
    // ASCII, so any cut is a character boundary.
    let tail = bare[bare.len().saturating_sub(64)..].to_ascii_lowercase();
    let last = tail.rsplit(['-', '_', '.']).next().unwrap_or_default();
    let joined: String = tail.chars().filter(char::is_ascii_alphanumeric).collect();
    NAME_LAST_WORDS.contains(&last) || NAME_ENDINGS.iter().any(|e| joined.ends_with(e))
}

/// The end of the well-known token that starts at `i`, when one does. It
/// lies inside the name run that ends at `end`.
fn token_at(b: &[u8], i: usize, end: usize) -> Option<usize> {
    let p = PREFIXES
        .iter()
        .find(|p| b[i..end].starts_with(p.start.as_bytes()))?;
    let from = i + p.start.len();
    let in_token = |c: u8| c.is_ascii_alphanumeric() || p.punctuation;
    let enough = b.get(from..from + p.min).filter(|_| from + p.min <= end)?;
    // Words joined with dashes (`sk-some-long-file-name`) have no digit.
    let digit = b[from..end.min(from + 64)].iter().any(u8::is_ascii_digit);
    (digit && enough.iter().all(|&c| in_token(c))).then(|| until(&b[..end], from, |c| !in_token(c)))
}

impl Scan {
    fn new(whole: bool) -> Self {
        Self {
            whole,
            want: None,
            program: None,
            count: 0,
        }
    }

    fn run(&mut self, text: &mut String) {
        if text.is_empty() {
            // `--password ""`: the empty argument was the value.
            self.want = None;
            return;
        }
        let mut o = Out {
            text,
            out: String::new(),
            done: 0,
        };
        let b = text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if self.want.is_some() && !is_space(b[i]) {
                if let Some(want) = self.want.take() {
                    i = self.wanted(&mut o, i, want);
                }
                // It was the value, or it is read again as anything else.
                if self.want.is_some() || i >= b.len() {
                    continue;
                }
            }
            if is_name(b[i]) {
                i = self.name(&mut o, i);
            } else {
                if matches!(b[i], b';' | b'|' | b'\n') || b[i..].starts_with(b"&&") {
                    self.program = None;
                }
                i += 1;
            }
        }
        if o.done > 0 {
            let rest = o.text[o.done..].to_owned();
            let mut out = o.out;
            out.push_str(&rest);
            *text = out;
        }
    }

    /// The word at `i` is `want`. Returns where to go on: `i` itself when
    /// it is not a value after all.
    fn wanted(&mut self, o: &mut Out, i: usize, want: Want) -> usize {
        let b = o.text.as_bytes();
        let whole = self.whole && i == 0;
        let (from, to) = match want {
            Want::Value | Want::UserPass if whole => (0, b.len()),
            _ => value_at(b, i, |_| false),
        };
        match want {
            Want::Value => {
                if from == i && b[i] == b'-' && to - from > 1 {
                    return i;
                }
                self.count += o.mask(from, to);
            }
            Want::UserPass => {
                let colon = until(&b[..to], from, |c| c == b':');
                self.count += o.mask((colon + 1).min(to), to);
            }
            Want::Credentials => {
                // Step into a quoted value: its words are looked at singly.
                let end = until(b, from, |c| is_space(c) || is_quote(c));
                let word = &o.text[from..end.min(to)];
                if AUTH_SCHEMES.iter().any(|s| word.eq_ignore_ascii_case(s)) {
                    self.want = Some(Want::AfterScheme);
                    return end.min(to);
                }
                self.count += o.mask(from, end.min(to));
                return end.min(to);
            }
            Want::AfterScheme => self.count += o.mask(from, to),
            Want::AfterBearer => {
                if to - from < 16 {
                    return i;
                }
                self.count += o.mask(from, to);
            }
        }
        to
    }

    /// Looks at the run of name characters that starts at `s`; returns where
    /// to go on.
    fn name(&mut self, o: &mut Out, s: usize) -> usize {
        let b = o.text.as_bytes();
        let e = until(b, s, |c| !is_name(c));
        let name = &o.text[s..e];
        let before = s.checked_sub(1).map(|p| b[p]);
        let word_start =
            before.is_none_or(|c| is_space(c) || is_quote(c) || matches!(c, b';' | b'|' | b'('));

        if b[e..].starts_with(b"://") {
            return self.url(o, e + 3);
        }
        if let Some(next) = self.program_option(o, s, e, word_start) {
            return next;
        }
        // `name=`, `name:` or `"name":`.
        let quoted = e + usize::from(b.get(e) == Some(&b'\\'));
        let closing = b.get(quoted).copied().is_some_and(is_quote) && before.is_some_and(is_quote);
        let at = if closing { quoted + 1 } else { e };
        let sep = b.get(at).copied();
        // `arn:aws:...:secret:name` and `/run/secrets/token:/token` name
        // something else.
        let assigns =
            sep == Some(b'=') || (sep == Some(b':') && !matches!(before, Some(b':' | b'/')));
        let after = at + 1;

        if assigns && ends_with_ignore_case(name, AUTH_HEADER) {
            self.want = Some(Want::Credentials);
            return after;
        }
        if is_secret_name(name) {
            if assigns {
                let (from, to) = if sep == Some(b'=') && self.whole && s == 0 && b[0] == b'-' {
                    (after, b.len())
                } else if sep == Some(b':') {
                    let v = until(b, after, |c| !is_space(c));
                    // `"Password: "`: the quote ends the text.
                    if !closing && before.is_some_and(is_quote) && b.get(v).copied() == before {
                        return v + 1;
                    }
                    value_at(b, v, |c| matches!(c, b',' | b';' | b'}'))
                } else if word_start {
                    value_at(b, after, |_| false)
                } else {
                    value_at(b, after, |c| matches!(c, b'&' | b',' | b';' | b'}' | b')'))
                };
                self.count += o.mask(from, to);
                return to.max(after);
            }
            if name.starts_with('-') && word_start && b.get(e).is_none_or(|&c| is_space(c)) {
                self.want = Some(Want::Value);
                return e;
            }
        }
        if word_start
            && name.eq_ignore_ascii_case("bearer")
            && b.get(e).is_some_and(|&c| is_space(c))
        {
            self.want = Some(Want::AfterBearer);
            return e;
        }
        // A token starts the run or follows punctuation in it.
        let mut i = s;
        while i < e {
            let starts = i == s || !b[i - 1].is_ascii_alphanumeric();
            if starts && let Some(to) = token_at(b, i, e) {
                self.count += o.mask(i, to);
                i = to;
            } else {
                i += 1;
            }
        }
        e
    }

    /// `user:SECRET@` in the authority that starts at `i`.
    fn url(&mut self, o: &mut Out, i: usize) -> usize {
        let b = o.text.as_bytes();
        let end = until(b, i, |c| {
            is_space(c) || is_quote(c) || matches!(c, b'/' | b'?' | b'#')
        });
        let Some(at) = b[i..end].iter().rposition(|&c| c == b'@').map(|n| i + n) else {
            return i;
        };
        let colon = until(&b[..at], i, |c| c == b':');
        if colon + 1 >= at {
            // No password: the name itself may be a well-known token.
            return i;
        }
        self.count += o.mask(colon + 1, at);
        at
    }

    /// The program a command line runs, and that program's own options.
    fn program_option(
        &mut self,
        o: &mut Out,
        s: usize,
        e: usize,
        word_start: bool,
    ) -> Option<usize> {
        let b = o.text.as_bytes();
        let name = &o.text[s..e];
        let ends_word = b.get(e).is_none_or(|&c| is_space(c) || is_quote(c));
        if ends_word
            && (word_start || b[s - 1] == b'/')
            && let Some((_, options)) = PROGRAMS.iter().find(|(p, _)| *p == name)
        {
            self.program = Some(options);
            return Some(e);
        }
        if !word_start || !name.starts_with('-') {
            return None;
        }
        for &(option, how) in self.program? {
            let long = option.starts_with("--");
            let attached = name.starts_with(option) && (name.len() > option.len() || !ends_word);
            if name == option && ends_word && how != Short::Attached {
                self.want = Some(match how {
                    Short::UserPass => Want::UserPass,
                    _ => Want::Value,
                });
                return Some(e);
            }
            // `-uname:SECRET`, `--user=name:SECRET`; `--username` is another
            // option.
            if attached && (!long || b.get(s + option.len()) == Some(&b'=')) {
                let v = s + option.len() + usize::from(long);
                let (from, to) = if self.whole && s == 0 {
                    (v, b.len())
                } else {
                    value_at(b, v, |_| false)
                };
                let from = match how {
                    Short::UserPass => (until(&b[..to], from, |c| c == b':') + 1).min(to),
                    _ => from,
                };
                self.count += o.mask(from, to);
                return Some(to);
            }
        }
        None
    }
}

fn ends_with_ignore_case(s: &str, end: &str) -> bool {
    s.len()
        .checked_sub(end.len())
        .is_some_and(|n| s.as_bytes()[n..].eq_ignore_ascii_case(end.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// The vector after masking, and the count.
    fn vector(a: &[&str]) -> (Vec<String>, u64) {
        let mut v: Vec<String> = a.iter().map(|s| (*s).to_owned()).collect();
        let n = args(&mut v);
        (v, n)
    }

    #[track_caller]
    fn masked(a: &[&str], want: &[&str]) {
        let (got, n) = vector(a);
        assert_eq!(got, want);
        let masks: usize = want.iter().map(|w| w.matches(MASK).count()).sum();
        assert_eq!(n, masks as u64, "{a:?}");
    }

    #[track_caller]
    fn untouched(a: &[&str]) {
        masked(a, a);
    }

    // Built at run time, so no secret scanner takes this file for a leak.
    fn token(start: &str) -> String {
        format!("{start}{}", "a1B2c3D4".repeat(5))
    }

    #[test]
    fn options_and_assignments() {
        masked(
            &["x", "--password=hunter2"],
            &["x", "--password=[REDACTED]"],
        );
        masked(
            &["x", "--password=two words"],
            &["x", "--password=[REDACTED]"],
        );
        masked(
            &["x", "--db-password=a&b,c"],
            &["x", "--db-password=[REDACTED]"],
        );
        masked(&["x", "-token=abc", "y"], &["x", "-token=[REDACTED]", "y"]);
        masked(
            &["env", "PGPASSWORD=abc", "psql"],
            &["env", "PGPASSWORD=[REDACTED]", "psql"],
        );
        masked(
            &["AWS_SECRET_ACCESS_KEY=ab/c+d"],
            &["AWS_SECRET_ACCESS_KEY=[REDACTED]"],
        );
        masked(
            &["docker", "run", "-e", "MYSQL_PWD=x"],
            &["docker", "run", "-e", "MYSQL_PWD=[REDACTED]"],
        );
        masked(
            &["java", "-Dspring.datasource.password=x"],
            &["java", "-Dspring.datasource.password=[REDACTED]"],
        );
        masked(
            &["helm", "--set", "a=1,db.pass=x,b=2"],
            &["helm", "--set", "a=1,db.pass=[REDACTED],b=2"],
        );
        masked(
            &["openssl", "-passin", "pass:abc"],
            &["openssl", "-passin", "pass:[REDACTED]"],
        );
    }

    #[test]
    fn a_secret_in_the_next_argument() {
        masked(
            &["x", "--password", "hunter2", "file"],
            &["x", "--password", "[REDACTED]", "file"],
        );
        masked(
            &["x", "--api-key", "two words"],
            &["x", "--api-key", "[REDACTED]"],
        );
        masked(
            &["curl", "-H", "Authorization:", "Bearer", "abc"],
            &["curl", "-H", "Authorization:", "Bearer", "[REDACTED]"],
        );
        masked(
            &["curl", "-H", "Authorization: Bearer", "abc"],
            &["curl", "-H", "Authorization: Bearer", "[REDACTED]"],
        );
    }

    #[test]
    fn empty_values_mask_nothing_and_do_not_reach_the_next_argument() {
        untouched(&["x", "--password=", "next"]);
        untouched(&["x", "--password", "", "next"]);
        untouched(&["x", "--password"]);
        untouched(&["PASSWORD=", "cmd"]);
        untouched(&["sh", "-c", "PASSWORD='' cmd --token \"\" next"]);
        untouched(&["curl", "https://user:@host/"]);
        untouched(&[]);
        untouched(&[""]);
    }

    #[test]
    fn headers() {
        masked(
            &["curl", "-H", "Authorization: Bearer abc", "https://host/"],
            &[
                "curl",
                "-H",
                "Authorization: Bearer [REDACTED]",
                "https://host/",
            ],
        );
        masked(
            &["-HAuthorization: Basic YTpi"],
            &["-HAuthorization: Basic [REDACTED]"],
        );
        masked(
            &["proxy-authorization: abc"],
            &["proxy-authorization: [REDACTED]"],
        );
        masked(&["X-Api-Key: abc"], &["X-Api-Key: [REDACTED]"]);
        masked(&["X-Auth-Token:abc"], &["X-Auth-Token:[REDACTED]"]);
        masked(&["bearer 0123456789abcdef"], &["bearer [REDACTED]"]);
        untouched(&["the bearer of news"]);
    }

    #[test]
    fn urls() {
        masked(
            &["git", "clone", "https://me:pw@host/r.git"],
            &["git", "clone", "https://me:[REDACTED]@host/r.git"],
        );
        masked(
            &["postgres://u:p@ss@db:5432/x"],
            &["postgres://u:[REDACTED]@db:5432/x"],
        );
        masked(&["redis://:pw@host"], &["redis://:[REDACTED]@host"]);
        masked(
            &["https://h/?a=1&token=x&b=2"],
            &["https://h/?a=1&token=[REDACTED]&b=2"],
        );
        let t = token("ghp_");
        masked(
            &[&format!("https://{t}@host/r")],
            &["https://[REDACTED]@host/r"],
        );
        untouched(&[
            "ssh://git@host:22/r",
            "https://host:8443/a@b:c",
            "git@host:me/r.git",
        ]);
    }

    #[test]
    fn known_tokens_anywhere() {
        for p in PREFIXES {
            let t = token(p.start);
            masked(&["x", &t], &["x", MASK]);
            masked(&[&format!("a,{t};b")], &["a,[REDACTED];b"]);
            // Too short, or in the middle of a word.
            untouched(&["x", &format!("{}a1", p.start)]);
            untouched(&["x", &format!("z{t}")]);
        }
    }

    #[test]
    fn options_of_one_program() {
        masked(
            &["mysql", "-uroot", "-psecret", "db"],
            &["mysql", "-uroot", "-p[REDACTED]", "db"],
        );
        untouched(&["mysql", "-p", "db"]);
        masked(
            &["/usr/bin/sshpass", "-p", "x", "ssh"],
            &["/usr/bin/sshpass", "-p", "[REDACTED]", "ssh"],
        );
        masked(
            &["sshpass", "-px$y", "ssh"],
            &["sshpass", "-p[REDACTED]", "ssh"],
        );
        masked(
            &["curl", "-u", "me:pw", "u"],
            &["curl", "-u", "me:[REDACTED]", "u"],
        );
        masked(&["curl", "-ume:p w"], &["curl", "-ume:[REDACTED]"]);
        masked(&["curl", "--user=me:pw"], &["curl", "--user=me:[REDACTED]"]);
        untouched(&["curl", "-u", "me", "--user-agent", "a:b"]);
        masked(
            &["redis-cli", "-a", "x", "ping"],
            &["redis-cli", "-a", "[REDACTED]", "ping"],
        );
        // The same letters mean something else to other programs.
        untouched(&["mkdir", "-p", "a/b"]);
        untouched(&["ssh", "-p", "22", "host"]);
        untouched(&["sort", "-u", "a:b"]);
        untouched(&["sh", "-c", "mysql -e 'select 1'; mkdir -pv a"]);
    }

    #[test]
    fn a_shell_line_in_one_argument() {
        masked(
            &[
                "sh",
                "-c",
                "PGPASSWORD=abc psql -h db && curl -u 'me:pw' https://h/ --token \"a b\" x",
            ],
            &[
                "sh",
                "-c",
                "PGPASSWORD=[REDACTED] psql -h db && curl -u 'me:[REDACTED]' https://h/ --token \"[REDACTED]\" x",
            ],
        );
        masked(
            &[
                "sh",
                "-c",
                "curl -H 'Authorization: Bearer abc' -d '{\"client_secret\": \"x y\", \"id\": 1}' u",
            ],
            &[
                "sh",
                "-c",
                "curl -H 'Authorization: Bearer [REDACTED]' -d '{\"client_secret\": \"[REDACTED]\", \"id\": 1}' u",
            ],
        );
        masked(
            &["sh", "-c", r#"curl -d "{\"password\":\"x\",\"a\":\"b\"}""#],
            &[
                "sh",
                "-c",
                r#"curl -d "{\"password\":\"[REDACTED]\",\"a\":\"b\"}""#,
            ],
        );
        untouched(&["sh", "-c", "read -rsp \"Password: \" p; echo \"done\""]);
    }

    #[test]
    fn a_joined_line() {
        let mut l = "curl -H Authorization: Bearer abc https://h/ --password hunter2 -v".to_owned();
        assert_eq!(line(&mut l), 2);
        assert_eq!(
            l,
            "curl -H Authorization: Bearer [REDACTED] https://h/ --password [REDACTED] -v"
        );
    }

    #[test]
    fn multi_byte_text() {
        masked(
            &["é", "--password=pä\u{df}wörd→", "日本"],
            &["é", "--password=[REDACTED]", "日本"],
        );
        masked(
            &["x", "--password", "🔑🔑"],
            &["x", "--password", "[REDACTED]"],
        );
        masked(
            &["sh", "-c", "日本 TOKEN=値 語"],
            &["sh", "-c", "日本 TOKEN=[REDACTED] 語"],
        );
        masked(&["https://ü:ö@hóst/"], &["https://ü:[REDACTED]@hóst/"]);
        masked(&["mysql", "-pé"], &["mysql", "-p[REDACTED]"]);
        untouched(&["日本語", "--naïve=é", "e\u{301}"]);
    }

    #[test]
    fn near_misses() {
        untouched(&["x", "--password-file", "/etc/x"]);
        untouched(&["x", "--password-file=/etc/x"]);
        untouched(&["x", "--password-stdin", "next"]);
        untouched(&["x", "--no-password", "db"]);
        untouched(&["x", "--password", "--verbose"]);
        untouched(&["x", "--max-tokens", "100", "--tokenizer=a"]);
        untouched(&["x", "--bypass", "a", "--compass=b"]);
        untouched(&[
            "AWS_ACCESS_KEY_ID=abc",
            "PWD=/home/a",
            "OLDPWD=/b",
            "SSH_KEY=c",
        ]);
        untouched(&["kubectl", "get", "secret", "db", "token", "x"]);
        untouched(&["docker", "run", "-v", "/run/secrets/token:/token"]);
        untouched(&["aws", "--secret-id", "arn:aws:secretsmanager:r:1:secret:db"]);
        untouched(&["pip", "install", "sk-learn-some-long-package-name"]);
        untouched(&["npm_config_registry_some_long_variable_name1=x"]);
        untouched(&["passwd", "root"]);
    }

    /// No shape makes the scan more than linear: a megabyte of each, where
    /// a quadratic scan would take minutes.
    #[test]
    fn long_arguments_are_fast() {
        let t = token("ghp_");
        for unit in [
            "a",
            "-",
            "=",
            ":",
            " ",
            "'",
            "\\\"",
            "é",
            "a=",
            "a:",
            "://",
            "a://",
            "a://b:",
            "@",
            "sk-",
            "ghp_",
            "eyJ",
            "--password",
            "--password ",
            "--password=",
            "token:",
            "\"token\": ",
            "password=x&",
            "Authorization: ",
            "Authorization: Bearer ",
            "bearer ",
            "curl -u ",
            "mysql -p",
            "a.b-c_",
            &t,
            &format!("{t}-"),
            &format!("{t} "),
        ] {
            for whole in [true, false] {
                let mut a = [unit.repeat((1 << 20) / unit.len())];
                let start = Instant::now();
                if whole {
                    args(&mut a);
                } else {
                    line(&mut a[0]);
                }
                let took = start.elapsed();
                assert!(took < Duration::from_secs(5), "{unit:?}: {took:?}");
            }
        }
    }

    /// Command lines are whatever a process was started with, and a panic
    /// here would stop the writer thread: 200,000 arrangements of the pieces
    /// the scanner looks for.
    #[test]
    fn no_arrangement_of_the_pieces_panics() {
        let t = token("ghp_");
        let pieces = [
            "a",
            "-",
            "--",
            "=",
            ":",
            " ",
            "\t",
            "\n",
            ";",
            "&",
            "&&",
            "|",
            ",",
            "}",
            "/",
            "@",
            "?",
            "'",
            "\"",
            "`",
            "\\",
            "\\\"",
            "é",
            "\u{fffd}",
            "日本",
            "",
            "://",
            "http://u:p@h",
            "password",
            "--password",
            "TOKEN",
            "pwd",
            "Authorization",
            "Authorization: ",
            "Bearer ",
            "curl",
            "mysql",
            "-u",
            "-p",
            "--user",
            "sshpass",
            "sk-",
            &t,
            "0123456789abcdef",
        ];
        let mut seed = 1u64;
        let mut next = |n: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        for _ in 0..200_000 {
            let mut v: Vec<String> = (0..=next(3))
                .map(|_| (0..next(8)).map(|_| pieces[next(pieces.len())]).collect())
                .collect();
            let before = v.clone();
            let n = args(&mut v);
            assert_eq!(n == 0, v == before, "{before:?}");
            let mut joined = before.join(" ");
            line(&mut joined);
        }
    }

    #[test]
    fn an_event_is_masked_in_every_command_line() {
        use trueroot_events::Event;
        let mut e: Event = serde_json::from_str(include_str!(
            "../../trueroot-events/tests/golden/web_burst.json"
        ))
        .unwrap();
        let clean = e.clone();
        assert_eq!(event(&mut e), 0);
        assert_eq!(e, clean);
        let secret = "x --password hunter2";
        e.process.as_mut().unwrap().args = secret.split(' ').map(str::to_owned).collect();
        let b = e.lineage.as_mut().unwrap().burst.as_mut().unwrap();
        b.first_command_line = secret.into();
        b.last_command_line = secret.into();
        b.sample = vec![secret.into(), "ls".into(), secret.into()];
        assert_eq!(event(&mut e), 5);
        let text = serde_json::to_string(&e).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
    }
}
