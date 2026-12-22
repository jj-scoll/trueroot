//! Masks secrets in text before it enters a bundle.
//!
//! The daemon's masker ([`crate::redact`]) does command lines: options,
//! assignments, authorization headers, well-known tokens. This module adds
//! what a bundle has besides: private keys and values that span lines,
//! config text (`password = "x"`, lists), cookies, webhook addresses, the
//! login part of a URL, and a wider set of names and programs.
//!
//! All of it is by pattern. A secret that looks like none of these is not
//! found, which is why the command tells the operator to look through the
//! bundle. Where the end of a value is in doubt, more is masked, not less.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::redact as shared;
/// What a secret is replaced with.
pub use crate::redact::MASK;

/// A name whose value is a secret: one of these words anywhere in it, `auth`
/// or `pass` as its last word, or a variable such as `DBPASS` or
/// `DJANGO_KEY`.
const NAME: &str = r"(?:[\w.-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|credential|cookie|api[_-]?key|(?:access|account|private|client|auth|encryption|session|shared|signing|license)[_-]?key|luks[\w.]*key)[\w.-]*|(?:[\w.-]*[_-])?(?:auth|pass)|(?-i:[A-Z0-9_]*(?:PASS|_KEY)))";

/// The end of a name after which an unquoted value may be several words.
const PHRASE_NAME: &str = r"(?i)(?:passw(?:or)?d|passphrase|pwd|pass|secret|token|key|auth)$";

/// A value: quoted (also with escaped quotes, and also when the closing
/// quote was cut off), or up to the next space.
const VALUE: &str =
    r#"(?:"(?:[^"\\]|\\.)*(?:"|\z)|'[^']*(?:'|\z)|\\"(?:[^"\\]|\\[^"])*(?:\\"|\z)|\S+)"#;

/// Programs with an option that takes a secret, where the shared masker does
/// not know the program or that form of it: the program, the letters that
/// may be joined before the option's (`-sb x`), and the option's.
const PROGRAMS: &[(&str, &str, &str)] = &[
    // `-pSECRET` is the shared masker's; `-p SECRET` is a common mistake.
    (r"mysql\w*|mariadb[\w-]*", "", r"p\b"),
    (r"7z\w*", "", "p"),
    ("curl", "[0-9sSfLkvigGINjnqOJ#]*", "b"),
    (r"ldap\w+", "[xZvnMcC]*", "w"),
    ("zip|unzip", "[A-Za-z0-9]*", "P"),
    ("sqlcmd", "", "P"),
    (r"mosquitto_\w+", "", "P"),
    ("smbclient|rpcclient", "", "U"),
    ("openssl", "", r"k\b"),
];

/// Base64 this long at the end of a journal line is taken for a line of a
/// key: they have 64 characters, or 70.
const KEY_LINE: usize = 40;
/// The most lines one unfinished key or value may take with it.
const MAX_OPEN: usize = 100;

struct Program {
    /// The program's file name, alone.
    name: Regex,
    /// The program and the rest of its line.
    line: Regex,
    /// Its option and the value.
    option: Regex,
    /// The option as one argument, and what is joined to it.
    argument: Regex,
}

struct Patterns {
    /// A match is masked but for its groups 1 and 2, its start and end.
    general: Vec<Regex>,
    programs: Vec<Program>,
    name: Regex,
    phrase_name: Regex,
    flag_alone: Regex,
    assignment: Regex,
    named_value: Regex,
    /// A quoted value or one word, from its start.
    value: Regex,
    named_block: Regex,
    /// The start of a journal entry, up to its message.
    entry: Regex,
    /// A message that can be a line of a list or an object.
    element: Regex,
    /// `AUTH_TOKEN=Bearer x`: the shared masker takes the scheme for the
    /// value.
    scheme: Regex,
    /// `"--password", "x"`: an argument vector as text.
    listed: Regex,
    cookie: Regex,
    key: Regex,
    key_end: Regex,
    /// Perhaps a line of a key, anywhere in a line.
    key_word: Regex,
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
        // The login part of a URL, also with a `/` in the password.
        r#"([A-Za-z][A-Za-z0-9+.-]*://)(?:[^/\s"']*|[^/\s"':]*:[^\s"']*)(@)"#.to_owned(),
        r"(?i)\b(basic\s+)[a-z0-9+/]{12,}={0,2}".to_owned(),
        // The shared masker wants 16 characters.
        r"(?i)\b(bearer\s+)[\w.~+/-]*[0-9][\w.~+/-]*=*".to_owned(),
        format!(r"(?i)(--?{NAME}\s+){VALUE}"),
        r#"(?i)([?&](?:(?:x-amz-)?sig(?:nature)?|key|code)=)[^\s&"']+"#.to_owned(),
        // Addresses that are a secret themselves.
        r#"(?i)(hooks\.slack\.com/[a-z]+/|discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/|api\.telegram\.org/(?:file/)?bot)[^\s"']+"#.to_owned(),
        // Token formats the shared masker does not have.
        [
            r"(?:AKIA|ASIA)[A-Z0-9]{12,}",
            r"\brk_test_\w{8,}",
            r"AGE-SECRET-KEY-\w+",
            r"whsec_[\w+/=-]{8,}",
            r"dckr_pat_[\w-]{8,}",
        ]
        .join("|"),
    ];
    Patterns {
        general: general.iter().map(|p| re(p)).collect(),
        programs: PROGRAMS
            .iter()
            .map(|(name, joined, option)| Program {
                name: re(&format!("^(?:{name})$")),
                line: re(&format!(r"\b(?:{name})\b.*")),
                option: re(&format!(r"(\s-{joined}{option}[\s=]*){VALUE}")),
                argument: re(&format!("(?s)^(-{joined}{option})(.*)$")),
            })
            .collect(),
        name: re(&format!("(?i)^{NAME}$")),
        phrase_name: re(PHRASE_NAME),
        flag_alone: re(&format!("(?i)^--?{NAME}$")),
        assignment: re(&format!("(?is)^(-{{0,2}}{NAME}[:=])(.+)$")),
        // Without the value: a pattern that looks past where the next search
        // starts makes masking quadratic.
        named_value: re(&format!(r#"(?i)({NAME})(\\?["']?\s*[:=]\s*)"#)),
        value: re(&format!("^{VALUE}")),
        named_block: re(&format!(r#"(?i){NAME}\\?["']?\s*[:=]\s*("""|'''|\[|\{{)"#)),
        entry: re(
            r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]\S* [^\s:]+: (?:(?:TRACE|DEBUG|INFO|WARN|ERROR) +)?",
        ),
        element: re(r#"^\s*(?:["'\[\]{}]|[\w.-]+\s*[:=]\s*["'\[{])"#),
        scheme: re(&format!(
            r#"(?i)({NAME}\\?["']?\s*[:=]\s*\\?["']?)(?:bearer|basic)\s+[^\s"'\\]+"#
        )),
        listed: re(&format!(r#"(?i)(["']--?{NAME}\\?["']\s*,\s*){VALUE}"#)),
        // To the closing quote when the whole header is quoted.
        cookie: re(
            r#"(?i)("(?:set-)?cookie:\s*)(?:[^"\\]|\\.)+|('(?:set-)?cookie:\s*)[^']+|(\b(?:set-)?cookie:\s*).+"#,
        ),
        key: re(
            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----|$)",
        ),
        key_end: re(r"(?:[A-Za-z0-9+/=]|\\[nr])*-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----"),
        key_word: re(&format!("[A-Za-z0-9+/=]{{{KEY_LINE},}}")),
    }
});

/// What a line left unfinished.
#[derive(Clone, Copy)]
enum Open {
    /// The body of a private key. After a line that is none of it only
    /// `long` pieces count, or a key that never ends would hide words.
    Key { long: bool },
    /// A quoted text, or a list or object `depth` levels deep, that ends
    /// with this. `paused`: the last entry was none of it, and neither are
    /// that entry's further lines.
    Value {
        end: &'static str,
        depth: usize,
        paused: bool,
    },
}

/// Masks a text line by line, because a key or a value may span lines.
#[derive(Default)]
pub struct Lines {
    /// And how many more lines it may take.
    open: Option<(Open, usize)>,
    /// The text may start inside a key.
    cut: bool,
}

/// One line, masked.
pub struct Line {
    pub text: String,
    /// It ends a key that did not begin in this text: [`key_body`] applies
    /// to the lines right before it.
    pub ends_key: bool,
    /// A value had no end within [`MAX_OPEN`] lines: they are all masked.
    pub gave_up: bool,
}

impl Lines {
    /// For a text of which only the end may have been captured.
    pub fn cut() -> Self {
        Self {
            open: None,
            cut: true,
        }
    }

    /// `line` has no line end: the shared masker would carry an unpaired
    /// quote over it.
    pub fn line(&mut self, line: &str) -> Line {
        let mut l = self.blocks(line);
        shared::line(&mut l.text);
        l.text = rest(&l.text, true);
        l
    }

    /// Masks what may span lines, and what the shared masker would take
    /// apart.
    fn blocks(&mut self, line: &str) -> Line {
        let done = |text: String| Line {
            text,
            ends_key: false,
            gave_up: false,
        };
        let open = self.open.take();
        let still = |o: Open| {
            let left = open.map_or(MAX_OPEN, |(_, left)| left) - 1;
            (left > 0).then_some((o, left))
        };
        let p = &*PATTERNS;
        let mut line = Cow::Borrowed(line);
        if let Some((Open::Value { end, depth, paused }, _)) = open {
            let (before, l) = line.split_at(p.entry.find(&line).map_or(0, |m| m.end()));
            // Another entry is part of the value only when it looks like it:
            // a value that never ends must not hide what others log.
            let part = match before.is_empty() {
                true => !paused,
                false => p.element.is_match(l),
            };
            let value = |depth, paused| Open::Value { end, depth, paused };
            if part {
                let rest = match (unclosed(l, end, depth), l.rfind(end)) {
                    (None, Some(at)) => &l[at + end.len()..],
                    (left, _) => {
                        self.open = still(value(left.unwrap_or(depth), false));
                        return Line {
                            gave_up: self.open.is_none(),
                            ..done(format!("{before}{MASK}"))
                        };
                    }
                };
                line = format!("{before}{MASK}{rest}").into();
            } else {
                self.open = still(value(depth, true));
            }
        }
        if let Some(m) = p.key.find_iter(&line).last() {
            if !m.as_str().contains("-----END") {
                self.open = Some((Open::Key { long: false }, MAX_OPEN));
            }
            line = p.key.replace_all(&line, MASK).into_owned().into();
        } else if p.key_end.is_match(&line) {
            return Line {
                ends_key: true,
                ..done(p.key_end.replace_all(&line, MASK).into_owned())
            };
        } else if let Some((Open::Key { long }, _)) = open {
            // The headers of an encrypted key, and the empty line after them.
            let l = line.trim_end();
            let header = l.contains("Proc-Type: ") || l.contains("DEK-Info: ");
            let masked = key_body(l, long);
            if header || l.is_empty() || l.ends_with("]:") || masked.is_some() {
                self.open = still(Open::Key { long });
                return done(masked.unwrap_or_else(|| l.to_owned()));
            }
            // With other text after it.
            let words = p
                .key_word
                .replace_all(l, |c: &Captures| match mixed(&c[0]) {
                    true => MASK.to_owned(),
                    false => c[0].to_owned(),
                });
            let long = long || words == l;
            line = words.into_owned().into();
            self.open = still(Open::Key { long });
        } else if self.cut
            && let Some(masked) = key_body(&line, true)
        {
            self.open = Some((Open::Key { long: false }, MAX_OPEN));
            return done(masked);
        }
        done(self.values(&line))
    }

    /// Lists, objects and `"""` texts under a secret name, and cookies.
    fn values(&mut self, line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let mut at = 0;
        while let Some(start) = PATTERNS
            .named_block
            .captures_at(line, at)
            .and_then(|c| c.get(1))
        {
            let from = start.start();
            out.push_str(&line[at..from]);
            if line[from..].starts_with(MASK) {
                out.push_str(MASK);
                at = from + MASK.len();
                continue;
            }
            // In quotes, so what is left still reads as a value.
            out.push_str(&format!("\"{MASK}\""));
            let end = match start.as_str() {
                "[" => "]",
                "{" => "}",
                "'''" => "'''",
                _ => "\"\"\"",
            };
            let l = &line[start.end()..];
            at = match (unclosed(l, end, 1), l.rfind(end)) {
                (None, Some(n)) => start.end() + n + end.len(),
                (left, _) => {
                    let depth = left.unwrap_or(1);
                    let paused = false;
                    self.open = Some((Open::Value { end, depth, paused }, MAX_OPEN));
                    line.len()
                }
            };
        }
        out.push_str(&line[at..]);
        let out = PATTERNS
            .listed
            .replace_all(&out, format!("${{1}}\"{MASK}\""));
        let out = PATTERNS.scheme.replace_all(&out, format!("$1{MASK}"));
        PATTERNS
            .cookie
            .replace_all(&out, format!("$1$2$3{MASK}"))
            .into_owned()
    }
}

/// How deep `text` leaves a list or object that is `depth` deep where it
/// starts, or `None` when it ends there. What is in quotes does not count.
fn unclosed(text: &str, end: &str, mut depth: usize) -> Option<usize> {
    let (open, close) = match end {
        "]" => (b'[', b']'),
        "}" => (b'{', b'}'),
        _ => return (!text.contains(end)).then_some(depth),
    };
    let b = text.as_bytes();
    // A quote that is not closed on this line is an apostrophe.
    let mut pairs = [true; 2];
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            c if c == open => depth += 1,
            c if c == close => {
                depth -= 1;
                if depth == 0 {
                    return None;
                }
            }
            q @ (b'"' | b'\'') if pairs[usize::from(q == b'"')] => {
                let mut n = i + 1;
                while n < b.len() && b[n] != q {
                    n += 1 + usize::from(b[n] == b'\\');
                }
                match n < b.len() {
                    true => i = n,
                    false => pairs[usize::from(q == b'"')] = false,
                }
            }
            _ => {}
        }
        i += 1;
    }
    Some(depth)
}

/// The mix of characters in a key's lines that a hash, a path or a word does
/// not have.
fn mixed(s: &str) -> bool {
    let has = |f: fn(&u8) -> bool| s.as_bytes().iter().any(f);
    has(u8::is_ascii_digit) && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase)
}

/// `line` with the piece of a key at its end masked, when it has one: base64
/// alone or after a prefix (`x:`, `INFO`, `-`, a number). With `long`, after
/// anything, but only one as long as a key's lines are and as [`mixed`].
fn key_body(line: &str, long: bool) -> Option<String> {
    let line = line.trim_end();
    let (before, last) = line.split_at(line.rfind([' ', '\t']).map_or(0, |n| n + 1));
    let prefix = before.split_whitespace().next_back().unwrap_or_default();
    let is_prefix =
        prefix.ends_with([':', '|', '>']) || !prefix.contains(|c: char| c.is_lowercase());
    if !long && !is_prefix {
        return None;
    }
    let body = last.trim_matches(['"', '\'', ',']).replace("\\n", "");
    let base64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    let is_key = !body.is_empty()
        && body.bytes().all(base64)
        && (!long || (body.len() >= KEY_LINE && mixed(&body)));
    is_key.then(|| format!("{before}{MASK}"))
}

/// Masks the pieces of a key in `lines`, given newest first, up to one that
/// is none. Returns how many bytes shorter and longer they became.
pub fn mask_key_before<'a>(lines: impl Iterator<Item = &'a mut String>) -> (usize, usize) {
    let (mut old, mut new) = (0, 0);
    for l in lines.take(MAX_OPEN) {
        let Some(masked) = key_body(l, false) else {
            break;
        };
        old += l.len();
        new += masked.len();
        *l = masked;
    }
    (old, new)
}

/// `s` with every secret it recognises replaced by [`MASK`].
pub fn redact(s: &str) -> String {
    let mut lines = Lines::default();
    let mut out: Vec<String> = Vec::new();
    for l in s.split('\n') {
        let l = lines.line(l);
        if l.ends_key {
            mask_key_before(out.iter_mut().rev());
        }
        out.push(l.text);
    }
    out.join("\n")
}

/// [`redact`] for an argument vector, where an option and its value are
/// separate strings.
pub fn redact_args(args: &[String]) -> Vec<String> {
    let by_line = |a: &str, f: &mut dyn FnMut(&str) -> String| {
        let lines: Vec<String> = a.split('\n').map(f).collect();
        lines.join("\n")
    };
    let mut args: Vec<String> = args
        .iter()
        .map(|a| {
            let mut lines = Lines::default();
            by_line(a, &mut |l| lines.blocks(l).text)
        })
        .collect();
    shared::args(&mut args);
    let mut programs: Vec<&Program> = Vec::new();
    let (mut mask_next, mut script_next) = (false, false);
    for a in &mut args {
        // In a script (`sh -c`) a value ends before the command does.
        let script = std::mem::take(&mut script_next);
        if std::mem::take(&mut mask_next) {
            *a = MASK.to_owned();
            continue;
        }
        // Not only the first: `sudo mysql ...`.
        let base = a.rsplit('/').next().unwrap_or(a);
        if let Some(p) = PATTERNS.programs.iter().find(|p| p.name.is_match(base))
            && !programs.iter().any(|known| std::ptr::eq(*known, p))
        {
            programs.push(p);
        }
        if PATTERNS.flag_alone.is_match(a) {
            mask_next = true;
            continue;
        }
        if let Some(c) = programs.iter().find_map(|p| p.argument.captures(a)) {
            mask_next = c[2].is_empty();
            if !mask_next {
                *a = format!("{}{MASK}", &c[1]);
            }
            continue;
        }
        script_next = a.starts_with('-') && !a.starts_with("--") && a.ends_with('c');
        let assigned = PATTERNS.assignment.captures(a).filter(|_| !script);
        *a = match assigned.filter(|c| !c[2].starts_with(MASK)) {
            Some(c) => format!("{}{MASK}", &c[1]),
            None => by_line(a, &mut |l| rest(l, false)),
        };
    }
    args
}

/// One line, after the shared masker: the names, programs and formats it
/// does not know. `joined`: where an argument ended is lost.
fn rest(line: &str, joined: bool) -> String {
    let mut s = Cow::Borrowed(line);
    let mut replace = |re: &Regex, f: &dyn Fn(&Captures) -> String| {
        if let Cow::Owned(new) = re.replace_all(&s, f) {
            s = Cow::Owned(new);
        }
    };
    for p in &PATTERNS.programs {
        replace(&p.line, &|c| {
            let masked = p.option.replace_all(&c[0], format!("${{1}}{MASK}"));
            masked.into_owned()
        });
    }
    for re in &PATTERNS.general {
        replace(re, &|c| {
            let group = |n| c.get(n).map_or("", |m| m.as_str());
            format!("{}{MASK}{}", group(1), group(2))
        });
    }
    named_values(&s, joined)
}

/// Masks `password=x` and `"password": "x"`.
fn named_values(s: &str, joined: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut done = 0;
    while let Some(c) = PATTERNS.named_value.captures_at(s, done) {
        let (Some(name), Some(sep)) = (c.get(1), c.get(2)) else {
            break;
        };
        let from = sep.end();
        let v = &s[from..];
        if v.is_empty() {
            break;
        }
        let before = s[..name.start()].chars().next_back();
        let (name, sep) = (name.as_str(), sep.as_str());
        // `"DBPASS=two words"`
        let quote = before.filter(|q| matches!(q, '"' | '\'') && !sep.contains(*q));
        let phrase = joined
            && PATTERNS.phrase_name.is_match(name)
            && !name.starts_with('-')
            // `PASSWORD=x command`: a variable's value is one word.
            && (sep.contains(':') || name.contains(|c: char| c.is_ascii_lowercase()));
        // Each looks no further than the end it returns, or the time is
        // quadratic in the length of `s`.
        let quoted = v.starts_with(['"', '\'', '\\']);
        let word_end = || match v.starts_with(MASK) {
            // Where the shared masker ended a value it knew the quoting.
            true => from + MASK.len(),
            false => from + PATTERNS.value.find(v).map_or(v.len(), |m| m.end()),
        };
        let end = match quote {
            Some(q) if !quoted => v.find(q).map_or(s.len(), |n| from + n),
            None if phrase && !quoted => phrase_end(s, word_end()),
            _ => word_end(),
        };
        out.push_str(&s[done..from]);
        out.push_str(MASK);
        done = end;
    }
    out.push_str(&s[done..]);
    out
}

/// Where a value of several words that reaches `end` ends: before an
/// option, another `name=`, a URL, an operator or a quote.
fn phrase_end(s: &str, mut end: usize) -> usize {
    loop {
        let after = &s[end..];
        let word = after.trim_start_matches([' ', '\t']);
        let gap = after.len() - word.len();
        // Before the search for the word's end: see `named_values`.
        if gap == 0 {
            return end;
        }
        let word = word.split([' ', '\t']).next().unwrap_or_default();
        let stop = |c: char| "=|;&<>\"'{}".contains(c);
        if word.is_empty() || word.starts_with('-') || word.contains("://") || word.contains(stop) {
            return end;
        }
        end += gap + word.len();
    }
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
        // Line by line, so a journal keeps its shape.
        assert_eq!(r, format!("a {MASK}\n{MASK}\n{MASK}\n{MASK} b"));
        assert_eq!(
            redact(&format!("{begin}\nplanted")),
            format!("{MASK}\n{MASK}")
        );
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
