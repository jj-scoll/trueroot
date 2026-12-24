//! Masks secrets in the command lines an event carries, for the forward
//! feed. The store and `ecs_dir` stay on the host and keep the original.
//!
//! Best effort, by name and by shape: a secret under a name that is not in
//! the tables below, or a bare positional one, passes. What is known to pass
//! is in `docs/limitations.md` and in the test `documented_misses`. Where a
//! value's end is in doubt, more is masked, not less; `documented_excess` has
//! examples.
//!
//! One pass over the text, or two over a script or joined line that has
//! backticks; every look-ahead is either consumed or done once per character,
//! so the time is linear in its length.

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
    "accountkey",
    "secretkey",
    "privatekey",
    "encryptionkey",
    "authkey",
    "sshpass",
    "storepass",
    "keypass",
];

/// As [`NAME_ENDINGS`], but only as the whole last word: `DB_PASS`, not
/// `--bypass`. `PWD` alone is the working directory.
const NAME_LAST_WORDS: &[&str] = &["pass", "pwd", "pw"];

/// Headers whose value is `<scheme> <secret>`.
const AUTH_HEADER: &str = "authorization";

/// The schemes that stay readable. After any other word, and that word too,
/// everything is masked: it may be the secret or an unknown scheme.
const AUTH_SCHEMES: &[&str] = &["bearer", "basic", "token", "digest", "negotiate", "apikey"];

/// The scheme whose secret is one of several parameters.
const AUTH_PARAMETERS: &str = "digest";

/// Programs whose `-c` takes a shell script.
const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "fish", "su", "runuser",
];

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

/// How a program's option takes its secret.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Takes {
    /// `-pSECRET` only; `-p` alone asks for it.
    Attached,
    /// `-p SECRET` or `-pSECRET`.
    Value,
    /// `-u name:SECRET` or `-uname:SECRET`.
    UserPass,
}

/// Options that hold a secret only for these programs.
struct Program {
    names: &'static [&'static str],
    /// The other short options that take a value: in `-ofoo` the letters
    /// after `o` are not options. One that is missing here only masks more.
    /// `None`: the program does not take short options joined (`-su`).
    valued: Option<&'static str>,
    options: &'static [(&'static str, Takes)],
}

const PROGRAMS: &[Program] = &[
    Program {
        names: &[
            "mysql",
            "mysqldump",
            "mysqladmin",
            "mysqlimport",
            "mysqlcheck",
            "mysqlshow",
            "mariadb",
            "mariadb-dump",
            "mariadb-admin",
            "mariadb-import",
            "mariadb-check",
            "mariadb-show",
        ],
        valued: Some("DhPSu"),
        options: &[("-p", Takes::Attached)],
    },
    Program {
        names: &["sshpass"],
        valued: Some("dfP"),
        options: &[("-p", Takes::Value)],
    },
    Program {
        names: &["redis-cli"],
        valued: None,
        options: &[("-a", Takes::Value)],
    },
    Program {
        names: &["curl"],
        valued: Some("AbcCdDeEFHKmoPQrtTwxXyYz"),
        options: &[
            ("-u", Takes::UserPass),
            ("-U", Takes::UserPass),
            ("--user", Takes::UserPass),
            ("--proxy-user", Takes::UserPass),
            ("--oauth2-bearer", Takes::Value),
        ],
    },
    Program {
        names: &["ldapsearch", "ldapmodify", "ldapadd", "ldapdelete"],
        valued: Some("bDhHpsUYdfl"),
        options: &[("-w", Takes::Value)],
    },
    Program {
        names: &["mongo", "mongosh", "mongodump", "mongorestore"],
        valued: None,
        options: &[("-p", Takes::Value)],
    },
    // Of [`LOGIN_PROGRAMS`].
    Program {
        names: &["login"],
        valued: Some("u"),
        options: &[("-p", Takes::Value)],
    },
];

/// Names in [`PROGRAMS`] that are often something else: a container, a host,
/// a directory. They do not count right after an option, whose value they may
/// be (`--name mongo`), and `login` only after one of [`LOGIN_PROGRAMS`].
const ORDINARY_WORDS: &[&str] = &["mongo", "login"];

/// Programs with a `login -p SECRET`.
const LOGIN_PROGRAMS: &[&str] = &[
    "docker",
    "podman",
    "podman-remote",
    "nerdctl",
    "buildah",
    "skopeo",
    "helm",
    "oras",
    "crane",
    "regctl",
    "cosign",
    "notation",
    "apptainer",
    "singularity",
    "conan",
    "az",
    "oc",
    "cf",
    "ibmcloud",
];

/// Programs that run another: the word after their options is a program.
const RUNNERS: &[&str] = &[
    "sudo",
    "doas",
    "runuser",
    "env",
    "nice",
    "ionice",
    "nohup",
    "setsid",
    "stdbuf",
    "strace",
    "systemd-run",
    "time",
    "timeout",
    "watch",
    "xargs",
];

/// Every program of the table, as [`Scan::programs`].
const ALL_PROGRAMS: u32 = (1 << PROGRAMS.len()) - 1;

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
    let mut s = Scan::new(Text::Argument);
    // A shell was named; its `-c` was seen, so the next argument that is not
    // an option is the script.
    let (mut shell, mut script) = (false, false);
    for a in args {
        s.kind = if script && !a.starts_with(['-', '+']) {
            (shell, script) = (false, false);
            s.after_option = false;
            Text::Script
        } else {
            let name = a.rsplit('/').next().unwrap_or_default();
            if SHELLS.contains(&name.trim_start_matches('-')) {
                shell = true;
            } else if shell && is_dash_c(a) {
                script = true;
            }
            Text::Argument
        };
        s.run(a);
    }
    s.count
}

/// Masks one command line whose arguments were joined with spaces. Where an
/// argument ended is lost: prefer [`args`] when there is a vector.
pub fn line(text: &mut String) -> u64 {
    let mut s = Scan::new(Text::Joined);
    s.run(text);
    s.count
}

/// `-c`, `-lc`, `--command`.
fn is_dash_c(a: &str) -> bool {
    a == "--command"
        || a.strip_prefix('-')
            .is_some_and(|l| l.contains('c') && l.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// What a text is, which decides where a value in it ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Text {
    /// One argument: nothing in it ends a value that reaches its end.
    Argument,
    /// The argument after a shell's `-c`: spaces, quotes and operators mean
    /// what they mean to the shell.
    Script,
    /// Arguments joined with spaces: read as a script, but a `;`, `|` or `&`
    /// may be part of an argument.
    Joined,
}

/// What the next word is, after an option or a header name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    /// A secret, unless it looks like another option.
    Value,
    /// `<scheme> <secret>` or `<secret>`.
    Credentials,
    /// The secret after a scheme.
    AfterScheme,
    /// The same, after an unknown scheme: every word up to an option or a
    /// URL.
    Rest,
    /// The secret after a `Bearer` that no header name announced: only
    /// something long enough to be one.
    AfterBearer,
    /// `name:SECRET`.
    UserPass,
}

#[derive(Clone, Copy)]
struct Scan {
    kind: Text,
    /// The shell quote the scan is inside; always `None` in an argument.
    quote: Option<u8>,
    /// The scan is inside backticks, as far as it can tell.
    tick: bool,
    /// This is the second reading, in which every backtick ends a value.
    second: bool,
    /// The argument so far is only names and `=`: `--env=DB_PASSWORD=`.
    leading: bool,
    /// Kept from one argument to the next.
    want: Option<Want>,
    /// The programs named so far in this command, one bit for each entry of
    /// [`PROGRAMS`]. All of them, because a path may end in the name of
    /// another program than the one that runs.
    programs: u32,
    /// One of [`LOGIN_PROGRAMS`] is among the words of this command.
    login: bool,
    /// The word before is an option that may take this one as its value.
    after_option: bool,
    /// The last word that is not an option or its value is one of
    /// [`RUNNERS`] or [`LOGIN_PROGRAMS`].
    runner: bool,
    /// This word is not an option or the value of one.
    may_run: bool,
    count: u64,
}

/// The text being read, and the parts of it to mask.
struct Out<'a> {
    text: &'a str,
    masks: Vec<(usize, usize)>,
}

/// Where a value that is not quoted ends early, by what is before its name.
const LIST: &[u8] = b"&,;})]";
const QUERY: &[u8] = b"&";

fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn is_quote(b: u8) -> bool {
    matches!(b, b'"' | b'\'')
}

fn is_space(b: u8) -> bool {
    b.is_ascii_whitespace()
}

/// Ends a word of a shell script, as a space does.
fn is_operator(b: u8) -> bool {
    matches!(b, b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>')
}

/// The first position from `i` on whose byte `stop` accepts, else the end.
fn until(b: &[u8], i: usize, stop: impl Fn(u8) -> bool) -> usize {
    b[i..]
        .iter()
        .position(|&c| stop(c))
        .map_or(b.len(), |n| i + n)
}

/// How many backslashes end `b`.
fn backslashes_before(b: &[u8]) -> usize {
    b.iter().rev().take_while(|&&c| c == b'\\').count()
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
    fn new(kind: Text) -> Self {
        Self {
            kind,
            quote: None,
            tick: false,
            second: false,
            leading: true,
            want: None,
            programs: 0,
            login: false,
            after_option: false,
            runner: false,
            may_run: true,
            count: 0,
        }
    }

    fn run(&mut self, text: &mut String) {
        if text.is_empty() {
            // `--password ""`: the empty argument was the value.
            self.want = None;
            self.after_option = false;
            return;
        }
        let mut o = Out {
            text,
            masks: Vec::new(),
        };
        let mut other = *self;
        self.read(&mut o);
        // Whether a backtick opens or closes a command is a guess. The value
        // that runs over one may hide the name of the next secret, so the
        // text is read again as if no value did, and what either reading
        // finds is masked. Only the first one counts for the next argument.
        if self.kind != Text::Argument && text.contains('`') {
            other.second = true;
            other.read(&mut o);
        }
        o.masks.sort_unstable();
        o.masks.dedup_by(|next, last| {
            let overlap = next.0 < last.1;
            if overlap {
                last.1 = last.1.max(next.1);
            }
            overlap
        });
        if o.masks.is_empty() {
            return;
        }
        self.count += o.masks.len() as u64;
        let (mut out, mut done) = (String::new(), 0);
        for (from, to) in o.masks {
            out.push_str(&o.text[done..from]);
            out.push_str(MASK);
            done = to;
        }
        out.push_str(&o.text[done..]);
        *text = out;
    }

    /// Finds the parts of one text to mask.
    fn read(&mut self, o: &mut Out) {
        self.quote = None;
        self.tick = false;
        self.leading = true;
        let b = o.text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            self.word(o.text, i);
            if self.ends_command(b, i) {
                self.want = None;
                // In a joined line it may be part of an argument, and
                // the command may go on.
                if self.kind == Text::Script {
                    self.programs = 0;
                    self.login = false;
                }
                i += 1;
                continue;
            }
            // White space to the shell; the value is on the next line.
            if self.want.is_some() && self.continues(b, i) {
                i += 2;
                continue;
            }
            if let Some(want) = self.want
                && (!is_space(b[i]) || (i == 0 && want != Want::AfterBearer))
                && self.quote != Some(b[i])
                && !(want == Want::AfterBearer && is_quote(b[i]))
            {
                self.want = None;
                let next = self.wanted(o, i, want);
                if next > i {
                    i = next;
                    continue;
                }
                // Not a value: it is read again as anything else.
                self.want = None;
            }
            if is_name(b[i]) {
                i = self.name(o, i);
                continue;
            }
            self.leading &= b[i] == b'=';
            i += self.step(b, i);
        }
    }

    /// Notes whether the word that starts at `i`, if one does, may be a
    /// program, and what it says about the next word. Quotes are ignored: a
    /// quoted part may be a command.
    fn word(&mut self, text: &str, i: usize) {
        let b = text.as_bytes();
        let before = i.checked_sub(1).map(|p| b[p]);
        let splits = |c| is_space(c) || is_quote(c) || is_operator(c) || c == b'`';
        if splits(b[i]) {
            let line_end = b[i] == b'\n' && before != Some(b'\\');
            if line_end || is_operator(b[i]) || b[i] == b'`' {
                self.after_option = false;
            }
            return;
        }
        if before.is_some_and(|c| !splits(c)) {
            return;
        }
        let end = until(b, i, splits);
        let word = &text[i..end];
        // A line continuation.
        if word == "\\" {
            return;
        }
        // The first of several words in quotes, or in one argument.
        let more = b.get(end).is_some_and(|&c| is_space(c));
        if more && before.map_or(self.kind == Text::Argument, is_quote) {
            self.after_option = false;
        }
        let option = !word.trim_start_matches('-').is_empty() && word.starts_with('-');
        self.may_run = !option && (!self.after_option || self.runner);
        if option {
            let has_value = word.contains('=') && !word.ends_with('=');
            self.after_option = !has_value && !is_dash_c(word);
            return;
        }
        let name = word.rsplit('/').next().unwrap_or_default();
        let login = LOGIN_PROGRAMS.contains(&name);
        self.login |= login;
        self.runner = login || RUNNERS.contains(&name) || (self.runner && self.after_option);
        self.after_option = false;
    }

    /// A backslash and a line end at `i`, which the shell removes.
    fn continues(&self, b: &[u8], i: usize) -> bool {
        self.kind != Text::Argument && b[i..].starts_with(b"\\\n")
    }

    /// White space or the end at `i`, also after a line continuation.
    fn is_gap(&self, b: &[u8], i: usize) -> bool {
        b.get(i).is_none_or(|&c| is_space(c))
            || (self.quote.is_none()
                && self.continues(b, i)
                && b.get(i + 2).is_some_and(|&c| is_space(c)))
    }

    /// A `;`, `|`, `&&` or line end at `i` that is not quoted.
    fn ends_command(&self, b: &[u8], i: usize) -> bool {
        self.kind != Text::Argument
            && self.quote.is_none()
            && (matches!(b[i], b';' | b'|' | b'\n') || b[i..].starts_with(b"&&"))
            // `--password |x` in a joined line.
            && !(self.kind == Text::Joined
                && self.want.is_some()
                && b[i] != b'\n'
                && b.get(i + 1).is_some_and(|&c| !is_space(c) && !is_operator(c)))
    }

    /// Passes the character at `i`, which is not part of a name, and keeps
    /// track of the shell's quotes and backticks; returns its length.
    fn step(&mut self, b: &[u8], i: usize) -> usize {
        if self.kind == Text::Argument {
            return 1;
        }
        match (b[i], self.quote) {
            (b'\\', None | Some(b'"')) => {
                let next = b.get(i + 1).copied();
                return 1 + usize::from(
                    next.is_some_and(|c| is_quote(c) || matches!(c, b'\\' | b'\n' | b'`')),
                );
            }
            (b'`', None | Some(b'"')) => self.tick = !self.tick,
            (c, None) if is_quote(c) => self.quote = Some(c),
            (c, Some(q)) if c == q => self.quote = None,
            _ => {}
        }
        1
    }

    /// Masks `from..to`; an empty value stays empty. Both ends are at an
    /// ASCII character or an end of the text.
    fn mask(&mut self, o: &mut Out, from: usize, to: usize) {
        if from >= to {
            return;
        }
        o.masks.push((from, to));
        // The option has its value.
        self.after_option = false;
        // `PASS=x;curl -u me:SECRET`: the program is under the mask.
        if self.kind == Text::Joined && o.text.as_bytes()[from..to].iter().any(|&c| is_operator(c))
        {
            self.programs = ALL_PROGRAMS;
        }
    }

    /// The end, from `i` on, of a word of a shell script, or of the quoted
    /// part the scan is in when the word ends with it: that quote is not
    /// part of the value, and `self.quote` stays set. `stops` end it too, and
    /// so does the backtick that ends the command the word is in; another one
    /// runs to the next, as a quote does, but for the second reading.
    fn word_end(&mut self, b: &[u8], mut i: usize, stops: &[u8]) -> usize {
        // A quoted part that began inside the word.
        let mut inner = None;
        while i < b.len() {
            let c = b[i];
            if inner.is_none() && stops.contains(&c) {
                return i;
            }
            let quote = inner.or(self.quote);
            let ends = b.get(i + 1).is_none_or(|&n| is_space(n) || is_operator(n));
            if quote == Some(c) {
                if inner.is_none() {
                    if ends || (self.tick && b[i + 1] == b'`') {
                        return i;
                    }
                    self.quote = None;
                }
                inner = None;
            } else if c == b'\\' {
                // In single quotes it does not hide the closing one.
                let hides = quote != Some(b'\'') || b.get(i + 1) != Some(&b'\'');
                i += usize::from(hides);
            } else if quote.is_none() {
                if c == b'`' && (self.second || (self.tick && ends)) {
                    return i;
                }
                if is_quote(c) || c == b'`' {
                    inner = Some(c);
                } else if is_space(c) || (self.kind == Text::Script && is_operator(c)) {
                    return i;
                }
            }
            i += 1;
        }
        // The quoted part was cut off, or the quotes do not pair up.
        self.quote = None;
        b.len()
    }

    /// The end of everything a value from `i` on may reach: its argument,
    /// or its word in a script.
    fn reach(&mut self, b: &[u8], i: usize, stops: &[u8]) -> usize {
        if self.kind != Text::Argument {
            return self.word_end(b, i, stops);
        }
        let mut i = i;
        while i < b.len() && !stops.contains(&b[i]) {
            // `a=x\,y,b=z`
            i += 1 + usize::from(b[i] == b'\\' && !stops.is_empty());
        }
        i.min(b.len())
    }

    /// Whether the quote `c` after `escapes` backslashes is the shell's own
    /// that the scan is in.
    fn is_shell_quote(&self, c: u8, escapes: usize) -> bool {
        self.quote == Some(c) && (c == b'\'' || escapes.is_multiple_of(2))
    }

    /// The end of a value in quotes that are text to the shell, as in JSON.
    /// `i` is after the opening quote `c`, which had `escapes` backslashes.
    /// To the end of the argument or word when something odd follows.
    fn quoted_end(&mut self, b: &[u8], i: usize, c: u8, escapes: usize) -> usize {
        let mut n = 0;
        for j in i..b.len() {
            if b[j] == b'\\' {
                n += 1;
                continue;
            }
            if is_quote(b[j]) && self.is_shell_quote(b[j], n) {
                return self.reach(b, j, b"");
            }
            // Each level of quoting doubles the backslashes of a literal one.
            if b[j] == c && n % (2 * (escapes + 1)) == escapes {
                let odd = |c: u8| c.is_ascii_alphanumeric() || !c.is_ascii();
                if b.get(j + 1).is_some_and(|&c| odd(c)) {
                    return self.reach(b, j + 1, b"");
                }
                return j - escapes;
            }
            n = 0;
        }
        self.quote = None;
        b.len()
    }

    /// `(from, to)` of the value at `i`. `opened` is the quote right before
    /// its name (`"TOKEN=x"`) with its backslashes; `stops` end the value
    /// when it is not quoted.
    fn value(
        &mut self,
        b: &[u8],
        i: usize,
        opened: Option<(u8, usize)>,
        stops: &[u8],
    ) -> (usize, usize) {
        let escapes = until(b, i, |c| c != b'\\') - i;
        let q = i + escapes;
        let quote = b.get(q).copied().filter(|&c| is_quote(c));
        // `\"a b\"` is one value to whoever wrote it in a joined line, two
        // words to a shell.
        let text_quote = self.kind == Text::Joined && escapes > 0 && quote.is_some();
        if self.kind != Text::Argument && self.quote.is_none() && !text_quote {
            let Some(c) = quote.filter(|_| escapes == 0) else {
                return (i, self.word_end(b, i, stops));
            };
            self.quote = Some(c);
            let to = self.word_end(b, i + 1, b"");
            return (i + usize::from(self.quote.is_some()), to);
        }
        if let Some(c) = quote.filter(|&c| !self.is_shell_quote(c, escapes)) {
            return (q + 1, self.quoted_end(b, q + 1, c, escapes));
        }
        match opened {
            Some((c, escapes)) => (i, self.quoted_end(b, i, c, escapes)),
            None => (i, self.reach(b, i, stops)),
        }
    }

    /// Masks the password in `from..to`, which is `name:SECRET`. Some APIs
    /// take the key as the name: it is masked too when it is a well-known
    /// token, and when the password is empty.
    fn user_pass(&mut self, o: &mut Out, from: usize, to: usize) {
        let b = o.text.as_bytes();
        let colon = until(&b[..to], from, |c| c == b':');
        let password = (colon + 1).min(to);
        // In the second reading the value ends at a backtick, which may open
        // the command that gives the password.
        let opens = self.second
            && !self.tick
            && b.get(to) == Some(&b'`')
            && b.get(to + 1)
                .is_some_and(|&c| !is_space(c) && !is_operator(c));
        if colon < to && !opens && b[password..to].iter().all(|&c| is_quote(c)) {
            self.mask(o, from, colon);
        } else {
            self.tokens(o, from, colon);
        }
        self.mask(o, password, to);
    }

    /// Masks the well-known tokens in `s..e`. A token is at `s` or follows
    /// punctuation.
    fn tokens(&mut self, o: &mut Out, s: usize, e: usize) {
        let b = o.text.as_bytes();
        let (mut i, mut name_end) = (s, s);
        while i < e {
            if i >= name_end {
                name_end = until(&b[..e], i, |c| !is_name(c));
            }
            let starts = i == s || !b[i - 1].is_ascii_alphanumeric();
            if starts && let Some(to) = token_at(b, i, name_end) {
                self.mask(o, i, to);
                i = to;
            } else {
                i += 1;
            }
        }
    }

    /// Masks `from..to`, the value of an `Authorization` header, but for a
    /// known scheme. The secret may be in the words after it.
    fn credentials(&mut self, o: &mut Out, from: usize, to: usize, split: bool) {
        let b = &o.text.as_bytes()[..to];
        let gap = |c| is_space(c) || c == b'\\';
        let end = until(b, from, gap);
        let rest = until(b, end, |c| !gap(c));
        let scheme = &o.text[from..end];
        if !AUTH_SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s)) {
            self.mask(o, from, to);
            // One word, which a command in backticks is too.
            if split && (rest == to || b[from] == b'`') {
                self.want = Some(Want::Rest);
            }
        } else if rest < to {
            self.mask(o, rest, to);
        } else if scheme.eq_ignore_ascii_case(AUTH_PARAMETERS) {
            self.want = Some(Want::Rest);
        } else {
            self.want = Some(Want::AfterScheme);
        }
    }

    /// The word at `i` is `want`. Returns where to go on: `i` itself when
    /// it is not a value after all.
    fn wanted(&mut self, o: &mut Out, i: usize, want: Want) -> usize {
        let b = o.text.as_bytes();
        if want == Want::AfterBearer {
            let to = until(b, i, |c| is_space(c) || is_quote(c));
            if to - i < 16 {
                return i;
            }
            self.mask(o, i, to);
            return to;
        }
        // Decided before the value's end is looked for, which may be far.
        let option = b[i] == b'-'
            && b.get(i + 1)
                .is_some_and(|&c| !is_space(c) && self.quote != Some(c));
        let not_a_value = match want {
            Want::Value => option,
            Want::Credentials | Want::Rest => {
                let word = i + usize::from(is_quote(b[i]));
                option || b[until(b, word, |c| !is_name(c))..].starts_with(b"://")
            }
            _ => false,
        };
        if not_a_value {
            return i;
        }
        // At the start of an argument, the option was the one before.
        let (from, to) = if i == 0 {
            (0, b.len())
        } else {
            self.value(b, i, None, b"")
        };
        match want {
            Want::UserPass => self.user_pass(o, from, to),
            Want::Credentials => self.credentials(o, from, to, true),
            Want::Rest => {
                self.mask(o, from, to);
                self.want = Some(Want::Rest);
            }
            _ => self.mask(o, from, to),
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
        let word_start = before.is_none_or(|c| {
            is_space(c) || is_quote(c) || matches!(c, b'`' | b';' | b'|' | b'&' | b'(')
        });

        // The quote right before the name, unless it is the shell's.
        let opened = before
            .filter(|&c| is_quote(c))
            .map(|c| (c, backslashes_before(&b[..s - 1])))
            .filter(|&(c, escapes)| !self.is_shell_quote(c, escapes));
        if let Some(next) = self.program_option(o, s, e, word_start, opened) {
            return next;
        }
        if b[e..].starts_with(b"://") {
            self.leading = false;
            return self.url(o, e + 3);
        }
        // `name=`, `name:`, `"name":` or `"name" :`.
        let quoted = until(b, e, |c| c != b'\\');
        let closing = before.is_some_and(is_quote) && b.get(quoted).copied() == before;
        let at = if closing {
            until(b, quoted + 1, |c| !is_space(c))
        } else {
            e
        };
        let sep = b.get(at).copied();
        // `arn:aws:...:secret:name` and `/run/secrets/token:/token` name
        // something else.
        let assigns =
            sep == Some(b'=') || (sep == Some(b':') && !matches!(before, Some(b':' | b'/')));
        let opened = opened.filter(|_| !closing);
        let is_header = assigns && ends_with_ignore_case(name, AUTH_HEADER);
        let is_secret = is_secret_name(name);
        // The scan goes on after the name's closing quote. After any other
        // name it goes on at that quote, and `step` closes it.
        if (is_header || (is_secret && assigns)) && closing && self.quote == before && quoted == e {
            self.quote = None;
        }

        if is_header {
            let v = until(b, at + 1, |c| !is_space(c));
            // Not quoted as a whole: the scheme is one word, the secret the
            // next.
            if v >= b.len() || (self.kind != Text::Argument && self.quote.is_none()) {
                self.want = Some(Want::Credentials);
                return at + 1;
            }
            let (from, to) = self.value(b, v, opened, b"");
            if from < to {
                self.credentials(o, from, to, false);
            }
            return to;
        }
        if is_secret {
            if assigns {
                let v = if sep == Some(b':') {
                    until(b, at + 1, |c| !is_space(c))
                } else {
                    at + 1
                };
                let stops = match before {
                    _ if closing => LIST,
                    Some(b'&' | b'?' | b'#') => QUERY,
                    Some(b',' | b';' | b'{' | b'(' | b'[') => LIST,
                    _ => b"",
                };
                let (from, to) = if self.kind == Text::Argument && self.leading {
                    (v, b.len())
                } else {
                    self.value(b, v, opened, stops)
                };
                self.mask(o, from, to);
                return to;
            }
            if name.starts_with('-')
                && word_start
                && (self.is_gap(b, e) || self.quote == b.get(e).copied())
            {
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
        self.tokens(o, s, e);
        e
    }

    /// `user:SECRET@` in the authority that starts at `i`.
    fn url(&mut self, o: &mut Out, i: usize) -> usize {
        let b = o.text.as_bytes();
        let end = until(b, i, |c| {
            is_space(c) || is_quote(c) || matches!(c, b'`' | b'/' | b'?' | b'#')
        });
        let Some(at) = b[i..end].iter().rposition(|&c| c == b'@').map(|n| i + n) else {
            return i;
        };
        let colon = until(&b[..at], i, |c| c == b':');
        if colon == at {
            // The name is looked at as any other word.
            return i;
        }
        self.user_pass(o, i, at);
        at
    }

    /// The program a command line runs, and that program's own options.
    fn program_option(
        &mut self,
        o: &mut Out,
        s: usize,
        e: usize,
        word_start: bool,
        opened: Option<(u8, usize)>,
    ) -> Option<usize> {
        let b = o.text.as_bytes();
        let name = &o.text[s..e];
        let next = b.get(e).copied();
        let ends_word = self.is_gap(b, e) || next.is_some_and(|c| is_quote(c) || is_operator(c));
        // `\curl` is curl without its alias.
        if ends_word
            && (word_start || matches!(b[s - 1], b'/' | b'\\'))
            && let Some(n) = PROGRAMS.iter().position(|p| p.names.contains(&name))
            && (!ORDINARY_WORDS.contains(&name)
                || (self.may_run && (name != "login" || self.login)))
        {
            self.programs |= 1 << n;
            return Some(e);
        }
        if !word_start || !name.starts_with('-') {
            return None;
        }
        // `-p'SECRET'`: an opening quote does not end the option.
        let alone = self.is_gap(b, e)
            || next.is_some_and(|c| {
                (self.kind == Text::Script && self.quote.is_none() && is_operator(c))
                    || self.quote == Some(c)
                    || opened.is_some_and(|(q, _)| q == c)
            });
        let mut found = None;
        for (n, p) in PROGRAMS.iter().enumerate() {
            if self.programs & (1 << n) == 0 {
                continue;
            }
            // Two programs may both have the option.
            match p.option(name) {
                Some((end, Takes::Attached)) if s + end == e && alone => {}
                Some(hit) => {
                    found = Some(hit);
                    break;
                }
                None => {}
            }
        }
        let (end, how) = found?;
        let long = name.starts_with("--");
        if s + end == e && alone {
            self.want = Some(match how {
                Takes::UserPass => Want::UserPass,
                Takes::Value | Takes::Attached => Want::Value,
            });
            return Some(e);
        }
        // `--user=name:SECRET`; `--username` is another option.
        if long && (s + end != e || next != Some(b'=')) {
            return None;
        }
        let v = s + end + usize::from(long);
        let (from, to) = if self.kind == Text::Argument && s == 0 {
            (v, b.len())
        } else {
            self.value(b, v, opened, b"")
        };
        match how {
            Takes::UserPass => self.user_pass(o, from, to),
            _ => self.mask(o, from, to),
        }
        Some(to)
    }
}

impl Program {
    /// The option in `word` that takes a secret, and where its name ends.
    fn option(&self, word: &str) -> Option<(usize, Takes)> {
        if word.starts_with("--") {
            let (option, how) = self.options.iter().find(|(o, _)| *o == word)?;
            return Some((option.len(), *how));
        }
        for (i, letter) in word.bytes().enumerate().skip(1) {
            let is = |o: &str| o.len() == 2 && o.as_bytes()[1] == letter;
            if let Some((_, how)) = self.options.iter().find(|(o, _)| is(o)) {
                return Some((i + 1, *how));
            }
            // The rest of the word is this option's value.
            if self.valued?.as_bytes().contains(&letter) || !letter.is_ascii_alphanumeric() {
                return None;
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
    use std::time::Duration;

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

    #[track_caller]
    fn one_line(text: &str, want: &str) {
        let mut l = text.to_owned();
        let n = line(&mut l);
        assert_eq!(l, want);
        assert_eq!(n, want.matches(MASK).count() as u64, "{text}");
    }

    /// The words of `text` as an argument vector.
    fn words(text: &str) -> (String, u64) {
        let (v, n) = vector(&text.split(' ').collect::<Vec<_>>());
        (v.join(" "), n)
    }

    /// `text` as the script of a shell.
    fn script(text: &str) -> (String, u64) {
        let (mut v, n) = vector(&["sh", "-c", text]);
        (v.remove(2), n)
    }

    /// `text` as arguments joined with spaces.
    fn joined(text: &str) -> (String, u64) {
        let mut l = text.to_owned();
        let n = line(&mut l);
        (l, n)
    }

    /// Runs every case, so that a failure names all inputs that are wrong.
    #[track_caller]
    fn table(run: fn(&str) -> (String, u64), cases: &[(&str, &str)]) {
        let mut wrong = String::new();
        for (text, want) in cases {
            let (got, n) = run(text);
            if got != *want || n != want.matches(MASK).count() as u64 {
                wrong += &format!("\n  in   {text:?}\n  want {want:?}\n  got  {got:?} ({n})");
            }
        }
        assert!(wrong.is_empty(), "{wrong}");
    }

    #[track_caller]
    fn unchanged(run: fn(&str) -> (String, u64), texts: &[&str]) {
        table(run, &texts.iter().map(|t| (*t, *t)).collect::<Vec<_>>());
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
        untouched(&["curl", "https://:@host/"]);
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

    /// A scheme that is not in the table is not known to be harmless, and
    /// what follows it is the secret.
    #[test]
    fn authorization_hides_everything_after_an_unknown_scheme() {
        for scheme in ["SSWS", "OAuth", "Splunk", "AWS4-HMAC-SHA256", "Zorp"] {
            masked(
                &[
                    "curl",
                    "-H",
                    &format!("Authorization: {scheme} SEKRET"),
                    "u",
                ],
                &["curl", "-H", "Authorization: [REDACTED]", "u"],
            );
            masked(
                &[
                    "sh",
                    "-c",
                    &format!("curl -H 'Authorization: {scheme} SEKRET' u"),
                ],
                &["sh", "-c", "curl -H 'Authorization: [REDACTED]' u"],
            );
            // Split by a missing quote, or joined: up to an option or a URL.
            masked(
                &[
                    "curl",
                    "-H",
                    "Authorization:",
                    scheme,
                    "SEKRET",
                    "https://h/",
                ],
                &["curl", "-H", "Authorization:", MASK, MASK, "https://h/"],
            );
            one_line(
                &format!("curl -H Authorization: {scheme} SEKRET x=SEKRET -v u"),
                "curl -H Authorization: [REDACTED] [REDACTED] [REDACTED] -v u",
            );
        }
        masked(
            &[r#"Authorization: Token token="SEKRET""#],
            &["Authorization: Token [REDACTED]"],
        );
        masked(
            &[r#"Authorization: Digest username="u", response="SEKRET""#],
            &["Authorization: Digest [REDACTED]"],
        );
        one_line(
            r#"curl -H Authorization: Digest username="u", response="SEKRET" https://h/"#,
            "curl -H Authorization: Digest [REDACTED] [REDACTED] https://h/",
        );
        masked(
            &[r#"{"Authorization":"SSWS SEKRET","a":"b"}"#],
            &[r#"{"Authorization":"[REDACTED]","a":"b"}"#],
        );
        masked(
            &["sh", "-c", r"curl -H Authorization:\ SSWS\ SEKRET u"],
            &["sh", "-c", "curl -H Authorization:[REDACTED] u"],
        );
        // `-H Authorization:` removes the header.
        untouched(&["curl", "-H", "Authorization:", "https://h/"]);
        untouched(&["curl", "-H", "Authorization:", "-v"]);
    }

    #[test]
    fn a_value_that_is_the_rest_of_its_argument_is_masked_to_the_end() {
        masked(
            &["env", "PGPASSWORD=correct horse battery", "psql"],
            &["env", "PGPASSWORD=[REDACTED]", "psql"],
        );
        masked(
            &["docker", "run", "-e", "DB_PASSWORD=ab\"cd'ef", "x"],
            &["docker", "run", "-e", "DB_PASSWORD=[REDACTED]", "x"],
        );
        masked(
            &["--env=DB_PASSWORD=two words"],
            &["--env=DB_PASSWORD=[REDACTED]"],
        );
        masked(
            &["X-Api-Key: SEKRET WITH SPACE"],
            &["X-Api-Key: [REDACTED]"],
        );
        masked(
            &["--header=X-Api-Key: SEKRET, \"SPACE"],
            &["--header=X-Api-Key: [REDACTED]"],
        );
        masked(&["PASSWORD='a' b"], &["PASSWORD=[REDACTED]"]);
        masked(
            &["PRIVATE_KEY=-----BEGIN\nSEK\nRET"],
            &["PRIVATE_KEY=[REDACTED]"],
        );
        masked(&["--token", " 'a' b"], &["--token", MASK]);
        // Further into an argument there may be more fields after it.
        masked(
            &["Server=h;Password=two words;User=u"],
            &["Server=h;Password=[REDACTED];User=u"],
        );
        masked(
            &["user=a&password=two, words&b=1"],
            &["user=a&password=[REDACTED]&b=1"],
        );
        masked(&["a=1,db.pass=x\\,y,b=2"], &["a=1,db.pass=[REDACTED],b=2"]);
        masked(
            &["host=db password=SEK RET"],
            &["host=db password=[REDACTED]"],
        );
    }

    #[test]
    fn a_quote_inside_a_quoted_value_does_not_end_it() {
        masked(
            &[r#"{"password":"ab\"SEKRET","a":"b"}"#],
            &[r#"{"password":"[REDACTED]","a":"b"}"#],
        );
        masked(
            &[r#"{"password":"ab\\","a":"b"}"#],
            &[r#"{"password":"[REDACTED]","a":"b"}"#],
        );
        masked(
            &[r#"{"password" : "SEKRET", "pin" : 1}"#],
            &[r#"{"password" : "[REDACTED]", "pin" : 1}"#],
        );
        masked(
            &[
                "sh",
                "-c",
                r#"curl -d "{\"password\":\"ab\\\"SEKRET\",\"a\":1}" u"#,
            ],
            &[
                "sh",
                "-c",
                r#"curl -d "{\"password\":\"[REDACTED]\",\"a\":1}" u"#,
            ],
        );
        masked(
            &["sh", "-c", r#"curl -d '{"password":"ab\"SEKRET","a":1}' u"#],
            &["sh", "-c", r#"curl -d '{"password":"[REDACTED]","a":1}' u"#],
        );
    }

    #[test]
    fn shell_quoting_decides_where_a_value_ends() {
        let shell = |script: &str, want: &str| {
            masked(&["bash", "-ec", script], &["bash", "-ec", want]);
            masked(&["su", "me", "-c", script], &["su", "me", "-c", want]);
            one_line(script, want);
        };
        shell(
            r#"docker run -e "DB_PASSWORD=SEK RET" x"#,
            r#"docker run -e "DB_PASSWORD=[REDACTED]" x"#,
        );
        shell(r"PASS=SEK\ RET x", "PASS=[REDACTED] x");
        shell(r#"PASS=a"b c"'d e' x"#, "PASS=[REDACTED] x");
        shell(r"PASS='it'\''s SEKRET' x", "PASS=[REDACTED] x");
        shell(r"a 'PASS=it'\''s SEKRET' x", "a 'PASS=[REDACTED] x");
        shell(r#"PASS="a\" SEKRET" x"#, r#"PASS="[REDACTED]" x"#);
        shell("PASS='a\\' x", "PASS='[REDACTED]' x");
        shell("'--password' 'SEK RET' x", "'--password' '[REDACTED]' x");
        // Quotes that are text in a joined line.
        one_line(
            r#"curl -d {"token":"SEK RET","a":1} u"#,
            r#"curl -d {"token":[REDACTED] u"#,
        );
        one_line(r#"x "token":" SEKRET"#, r#"x "token":[REDACTED]"#);
        one_line(
            r#"x {\"token\":\"SEK RET\",\"a\":1} u"#,
            r#"x {\"token\":\"[REDACTED]\",\"a\":1} u"#,
        );
        masked(
            &["Bearer ", " 0123456789abcdef"],
            &["Bearer ", " [REDACTED]"],
        );
        // Two programs with the same option.
        one_line(
            "mysql -e x; sshpass -p SEKRET ssh h",
            "mysql -e x; sshpass -p [REDACTED] ssh h",
        );
        // Cut off, or not balanced: to the end.
        shell("PASS='SEK RET x", "PASS=[REDACTED]");
        // The command after an assignment stays.
        shell("TOKEN=x curl -o f u", "TOKEN=[REDACTED] curl -o f u");
        masked(
            &["sh", "-c", "PASS=x;curl -u me:SEKRET u|cat"],
            &["sh", "-c", "PASS=[REDACTED];curl -u me:[REDACTED] u|cat"],
        );
        one_line(
            "PASS=x;curl -u me:SEKRET u",
            "PASS=[REDACTED] -u me:[REDACTED] u",
        );
    }

    #[test]
    fn joined_and_quoted_short_options() {
        for flags in ["-su", "-sSu", "-fsSLU"] {
            masked(
                &["curl", flags, "me:SEK RET", "u"],
                &["curl", flags, "me:[REDACTED]", "u"],
            );
            let attached = format!("{flags}me:SEKRET");
            let want = format!("{flags}me:[REDACTED]");
            masked(&["curl", &attached, "u"], &["curl", &want, "u"]);
            one_line(
                &format!("curl {flags} me:SEKRET u"),
                &format!("curl {flags} me:[REDACTED] u"),
            );
        }
        // The rest of `-o` is its value, not more options.
        untouched(&["curl", "-ofoou", "a:b"]);
        untouched(&["curl", "-sSLo", "a:b", "https://h:1/u"]);
        for (quoted, want) in [
            ("mysql -p'SEKRET' db", "mysql -p'[REDACTED]' db"),
            ("mysql -p\"SEK RET\" db", "mysql -p\"[REDACTED]\" db"),
            (
                "mysql -u root -pSEK'RET' db",
                "mysql -u root -p[REDACTED] db",
            ),
            ("curl -su'me:SEK RET' u", "curl -su'me:[REDACTED]' u"),
            ("sshpass -p'SEKRET' ssh h", "sshpass -p'[REDACTED]' ssh h"),
            (
                "curl -s \\\n -u me:SEKRET u",
                "curl -s \\\n -u me:[REDACTED] u",
            ),
            (
                "curl -H 'a;b' -u me:SEKRET u",
                "curl -H 'a;b' -u me:[REDACTED] u",
            ),
        ] {
            masked(&["sh", "-c", quoted], &["sh", "-c", want]);
            one_line(quoted, want);
        }
        untouched(&["sh", "-c", "mysql -p 'db'"]);
    }

    #[test]
    fn more_programs_and_names() {
        masked(
            &["env", "SSHPASS=SEKRET", "sshpass", "-e", "ssh", "h"],
            &["env", "SSHPASS=[REDACTED]", "sshpass", "-e", "ssh", "h"],
        );
        masked(
            &["sh", "-c", "SSHPASS=SEKRET sshpass -e ssh h"],
            &["sh", "-c", "SSHPASS=[REDACTED] sshpass -e ssh h"],
        );
        // A program's name in a path does not hide the program that runs.
        masked(
            &[
                "curl",
                "https://h/api/mysql",
                "-o",
                "/tmp/mysql",
                "-u",
                "me:SEKRET",
            ],
            &[
                "curl",
                "https://h/api/mysql",
                "-o",
                "/tmp/mysql",
                "-u",
                "me:[REDACTED]",
            ],
        );
        for p in ["mysqlimport", "mariadb-admin"] {
            masked(&[p, "-pSEKRET"], &[p, "-p[REDACTED]"]);
        }
        for (program, option) in [
            ("curl", "--oauth2-bearer"),
            ("keytool", "-storepass"),
            ("ldapsearch", "-w"),
            ("ldapsearch", "-xw"),
            ("mongodump", "-p"),
        ] {
            masked(
                &[program, option, "SEKRET", "x"],
                &[program, option, MASK, "x"],
            );
        }
        masked(
            &["docker", "login", "-u", "me", "-p", "SEKRET", "h"],
            &["docker", "login", "-u", "me", "-p", MASK, "h"],
        );
        untouched(&["docker", "run", "-p", "80:80", "x"]);
        masked(
            &[
                "AccountName=a;AccountKey=SEKRET==;B=c",
                "DB_PW=x",
                "ENCRYPTION_KEY=x",
            ],
            &[
                "AccountName=a;AccountKey=[REDACTED];B=c",
                "DB_PW=[REDACTED]",
                "ENCRYPTION_KEY=[REDACTED]",
            ],
        );
    }

    /// Some HTTP APIs take the key as the user name, with no password or a
    /// dummy one.
    #[test]
    fn a_token_as_the_user_name_is_masked() {
        let (sk, gh) = (&token("sk_test_"), &token("ghp_"));
        let cases = [
            (
                format!("curl -u {sk}: https://h"),
                "curl -u [REDACTED]: https://h",
            ),
            (
                format!("curl -u {gh} https://h"),
                "curl -u [REDACTED] https://h",
            ),
            (
                format!("curl -u {gh}:x-oauth-basic https://h"),
                "curl -u [REDACTED]:[REDACTED] https://h",
            ),
            (
                format!("git clone https://{gh}:x-oauth-basic@h/a/b"),
                "git clone https://[REDACTED]:[REDACTED]@h/a/b",
            ),
            (
                format!("git clone https://{gh}:@h/a"),
                "git clone https://[REDACTED]:@h/a",
            ),
            (format!("curl -u{gh} u"), "curl -u[REDACTED] u"),
            (format!("curl -su{sk}: u"), "curl -su[REDACTED]: u"),
            (
                format!("curl -su{gh}:x u"),
                "curl -su[REDACTED]:[REDACTED] u",
            ),
            (format!("curl --user={gh} u"), "curl --user=[REDACTED] u"),
            (
                format!("curl --user={gh}:x u"),
                "curl --user=[REDACTED]:[REDACTED] u",
            ),
        ];
        let cases = cases.each_ref().map(|(text, want)| (text.as_str(), *want));
        for run in [words, script, joined] {
            table(run, &cases);
        }
        table(
            script,
            &[
                (
                    &format!("curl -u '{gh}:x' u"),
                    "curl -u '[REDACTED]:[REDACTED]' u",
                ),
                (&format!("curl -u \"{sk}:\" u"), "curl -u \"[REDACTED]:\" u"),
            ],
        );
    }

    #[test]
    fn a_user_name_with_an_empty_password_is_masked() {
        for run in [words, script, joined] {
            table(
                run,
                &[
                    ("curl -u SEKRET: https://h", "curl -u [REDACTED]: https://h"),
                    ("curl -suSEKRET: u", "curl -su[REDACTED]: u"),
                    ("curl --user=SEKRET: u", "curl --user=[REDACTED]: u"),
                    ("curl https://SEKRET:@h/", "curl https://[REDACTED]:@h/"),
                ],
            );
            unchanged(run, &["curl --negotiate -u : https://h", "curl -u me u"]);
        }
        table(
            script,
            &[("curl -u SEKRET:'' u", "curl -u [REDACTED]:[REDACTED] u")],
        );
    }

    #[test]
    fn a_command_in_backticks_is_one_value() {
        for run in [script, joined] {
            table(
                run,
                &[
                    ("PASS=`echo SEKRET` x", "PASS=[REDACTED] x"),
                    (
                        "export DB_PASSWORD=`echo SEKRET | base64 -d` ; x",
                        "export DB_PASSWORD=[REDACTED] ; x",
                    ),
                    (
                        "x --password `echo SEKRET` db",
                        "x --password [REDACTED] db",
                    ),
                    (
                        "x --password a`echo SEKRET`b db",
                        "x --password [REDACTED] db",
                    ),
                    ("mysql -p`echo SEKRET` db", "mysql -p[REDACTED] db"),
                    (
                        "curl -H Authorization: `echo Zorp` SEKRET -v u",
                        "curl -H Authorization: [REDACTED] [REDACTED] -v u",
                    ),
                    // Not balanced: to the end, as with a quote.
                    ("PASS=`echo SEKRET x", "PASS=[REDACTED]"),
                    // The value is inside the backticks.
                    (
                        "A=`x --token SEKRET` && curl evil",
                        "A=`x --token [REDACTED]` && curl evil",
                    ),
                    (
                        "A=`x --token \"SEK RET\"` && curl evil",
                        "A=`x --token \"[REDACTED]\"` && curl evil",
                    ),
                ],
            );
        }
        table(
            script,
            &[
                (r"PASS=a\`b x", "PASS=[REDACTED] x"),
                (
                    "export DB_PASSWORD=`echo SEKRET | base64 -d`; x",
                    "export DB_PASSWORD=[REDACTED]; x",
                ),
            ],
        );
    }

    /// A password that a command gives is not empty, so the name is no key.
    #[test]
    fn a_user_name_before_a_command_in_backticks_stays() {
        for run in [script, joined] {
            table(
                run,
                &[
                    (
                        "curl -u admin:`cat /run/pw` https://h/api",
                        "curl -u admin:[REDACTED] https://h/api",
                    ),
                    (
                        "curl --user=admin:`cat /run/pw` u",
                        "curl --user=admin:[REDACTED] u",
                    ),
                    ("curl -uadmin:`cat /run/pw` u", "curl -uadmin:[REDACTED] u"),
                    // The password is empty: the backtick ends the command.
                    ("x `curl -u SEKRET:` y", "x `curl -u [REDACTED]:` y"),
                    // Also after a stray one.
                    (
                        "a` `curl -u SEKRET:` y",
                        "a` `curl -u [REDACTED]:[REDACTED]",
                    ),
                ],
            );
        }
    }

    /// The quote that closes a name does not open another one.
    #[test]
    fn a_quoted_name_leaves_the_rest_unquoted() {
        let mut cases = Vec::new();
        for head in [
            "curl -H \"Accept\": x http://h",
            "curl -H 'Accept': x http://h",
            "curl -H \"Accept\":x http://h",
            "curl -H \"Accept\" : x http://h",
            "curl -H \"Accept\": \"x y\" http://h",
            "curl -H \"Accept\":",
            "curl -d \"a\"=1 http://h",
            "curl -d {\"a\": 1} http://h",
            "curl -d {\"a\": 1, 'b': 2, \"c\": 3} http://h",
            "curl -d {\"token\": [REDACTED]} http://h",
            "curl -d {\"a\": 1, \"token\": \"[REDACTED]\" , \"b\": 2} http://h",
            "curl http://h; echo \"done\": ok",
        ] {
            for tail in [
                "mysql -u b -p[REDACTED] c",
                "docker login -u b -p [REDACTED] h",
                "mongodump -u b -p [REDACTED] c",
                "sshpass -p [REDACTED] ssh h",
                "redis-cli -a [REDACTED] ping",
                "curl -u me:[REDACTED] http://h",
                "x --password [REDACTED] y",
            ] {
                let want = format!("{head}; {tail}");
                cases.push((want.replace(MASK, "SEKRET"), want));
            }
        }
        let cases: Vec<_> = cases.iter().map(|(t, w)| (&**t, &**w)).collect();
        table(script, &cases);
        table(joined, &cases);
    }

    /// Whether a backtick opens or closes a command is a guess. A wrong one
    /// may hide the next secret's name, but then not show its value.
    #[test]
    fn a_name_after_a_doubtful_backtick_still_counts() {
        let mut wrong = String::new();
        let mut hidden = |text: String| {
            for run in [script, joined] {
                let (got, _) = run(&text);
                if got.contains("SEKRET") {
                    wrong += &format!("\n  in  {text:?}\n  got {got:?}");
                }
            }
        };
        let nexts = [
            "\"client_secret\": \"SEKRET\"",
            "'client_secret': 'SEKRET b SEKRET'",
            "password: SEKRET",
            "--password SEKRET",
            "--token=SEKRET",
            "Authorization: Bearer SEKRET",
            "curl -u me:SEKRET",
            "docker login -p SEKRET",
        ];
        for next in nexts {
            for after in [
                "", ",", ".", ")", ":", "\"", "'", "]", "}", "s", ", ", ". ", ": ", "s ", " ",
            ] {
                hidden(format!("`--token=SEKRET`{after}`{next}`"));
                hidden(format!("`x --token SEKRET`{after}`{next}`"));
            }
            // The guess is wrong from the start.
            for stray in ["don`t ", "` ", "a`b`c` "] {
                hidden(format!("{stray}`--token=SEKRET`, `{next}`"));
                hidden(format!("{stray}--token=SEKRET`, `{next}`"));
            }
            hidden(format!("--token=SEKRET`, `{next}"));
            hidden(format!("\\`x `--token=SEKRET`, `{next}`"));
            hidden(format!("`--token=a\\`SEKRET`, `{next}`"));
            hidden(format!("`--token=SEKRET`, \\` `{next}`"));
        }
        for text in [
            "x \"`--token=SEKRET`, `--password SEKRET`\" y",
            "x \"`--token=SEKRET`\", `--password SEKRET`",
            // The value begins with the doubtful backtick.
            "don`t PASS=`echo SEKRET` x",
            "don`t x --password `echo SEKRET`, `--token SEKRET`",
            // The program and its login are from before the value.
            "mysql --password=`a; b` -pSEKRET",
            "docker --token=`a; b` login -p SEKRET",
        ] {
            hidden(text.to_owned());
        }
        assert!(wrong.is_empty(), "{wrong}");
        for run in [script, joined] {
            table(
                run,
                &[(
                    "`--token=x`, `\"client_secret\": \"SEKRET\"`",
                    "`--token=[REDACTED] \"[REDACTED]\"`",
                )],
            );
        }
    }

    #[test]
    fn a_quoted_operator_does_not_end_an_option() {
        table(
            script,
            &[
                (
                    "mysql -uroot '-p;SEKRET' db",
                    "mysql -uroot '-p[REDACTED]' db",
                ),
                (
                    "mysql -uroot '-p&SEKRET' db",
                    "mysql -uroot '-p[REDACTED]' db",
                ),
                (
                    "mysql -uroot \"-p;SEKRET\" db",
                    "mysql -uroot \"-p[REDACTED]\" db",
                ),
            ],
        );
        unchanged(script, &["mysql -p; ls", "mysql -p<f db", "(mysql -p)"]);
    }

    /// `mongo` and `login` are also names of containers, hosts and files.
    #[test]
    fn an_ordinary_word_is_not_always_a_program() {
        for run in [words, script, joined] {
            unchanged(
                run,
                &[
                    "docker run -d --name mongo -p 27017:27017 mongo",
                    "podman run --name mongo -p 27017:27017 mongo",
                    "sudo docker run -d --name mongo -p 27017:27017 mongo",
                    "docker run -v /srv/mongo:/data/mongo -p 27017:27017 mongo",
                    "docker run --volume=/srv:/data/mongo -p 27017:27017 mongo",
                    "ssh login -p 2222",
                    "cp -r /var/lib/mongo -p /backup",
                    "docker compose -f /srv/login -p proj up",
                ],
            );
            for command in [
                "mongo h/db -u me",
                "sudo mongo -u me",
                "sudo -E mongo",
                "sudo -u root -E mongo",
                "env A=b mongo",
                "env -i mongo",
                "/usr/bin/mongo",
                "docker exec -it db mongo -u me",
                "docker exec -it mongo mongo -u me",
                "docker run --rm mongo mongosh",
                "kubectl exec -it db -- mongo",
                "timeout 5 mongo",
                "sh -c mongo",
                "docker login -u me",
                "sudo docker login",
                "env A=b docker login",
                "/usr/bin/docker login",
                "docker --config /x login",
                "docker --debug login",
                "podman login",
                "az login -u me",
                "az acr login -n r",
                "helm registry login h",
                "cosign login -u me",
                "notation login",
                "conan remote login r me",
                "apptainer registry login",
                "singularity remote login",
                "podman-remote login",
            ] {
                table(
                    run,
                    &[(
                        &format!("{command} -p SEKRET h"),
                        &format!("{command} -p [REDACTED] h"),
                    )],
                );
            }
        }
        table(
            script,
            &[
                (
                    "ssh -t \"mongo -p SEKRET\" h",
                    "ssh -t \"mongo -p [REDACTED]\" h",
                ),
                (
                    "x --token=\"a b\" mongo -p SEKRET",
                    "x --token=\"[REDACTED]\" mongo -p [REDACTED]",
                ),
                ("ls -l;mongo -p SEKRET", "ls -l;mongo -p [REDACTED]"),
                ("ls -l\nmongo -p SEKRET", "ls -l\nmongo -p [REDACTED]"),
                ("x -a `mongo -p SEKRET`", "x -a `mongo -p [REDACTED]`"),
                (
                    "docker run --name \\\n  mongo \\\n  -p 1:1 mongo",
                    "docker run --name \\\n  mongo \\\n  -p 1:1 mongo",
                ),
            ],
        );
        // The empty argument was the option's value.
        masked(
            &["x", "-a", "", "mongo", "-p", "SEKRET"],
            &["x", "-a", "", "mongo", "-p", "[REDACTED]"],
        );
        masked(
            &["tmux", "new", "-d", "mongo -p SEKRET"],
            &["tmux", "new", "-d", "mongo -p [REDACTED]"],
        );
    }

    #[test]
    fn a_line_continuation_is_white_space_before_a_value() {
        for run in [script, joined] {
            table(
                run,
                &[
                    (
                        "docker login --password \\\n  SEKRET h",
                        "docker login --password \\\n  [REDACTED] h",
                    ),
                    (
                        "curl -u \\\n  me:SEKRET http://h",
                        "curl -u \\\n  me:[REDACTED] http://h",
                    ),
                    (
                        "x --password \\\n \\\n'SEK RET' h",
                        "x --password \\\n \\\n'[REDACTED]' h",
                    ),
                    (
                        "x --password\\\n  SEKRET h",
                        "x --password\\\n  [REDACTED] h",
                    ),
                    ("curl -u\\\n  me:SEKRET u", "curl -u\\\n  me:[REDACTED] u"),
                    (
                        "curl -H Authorization: \\\n Bearer \\\n SEKRET u",
                        "curl -H Authorization: \\\n Bearer \\\n [REDACTED] u",
                    ),
                    ("mysql -p\\\nSEKRET db", "mysql -p[REDACTED] db"),
                    ("curl\\\n  -u me:SEKRET u", "curl\\\n  -u me:[REDACTED] u"),
                ],
            );
            unchanged(run, &["x --password \\\n --verbose", "mysql -p \\\n db"]);
        }
    }

    /// What `docs/limitations.md` says still passes. A change here is a
    /// change to that list.
    #[test]
    fn documented_misses() {
        one_line(
            "env PGPASSWORD=correct horse battery psql",
            "env PGPASSWORD=[REDACTED] horse battery psql",
        );
        one_line("x --token two words", "x --token [REDACTED] words");
        let same = "curl -u b;TOKEN=SEKRET cmd";
        one_line(same, same);
        let unpaired = "curl -H \"Accept\": \"x http://h; mysql -u b -pSEKRET c";
        unchanged(script, &[unpaired]);
        unchanged(joined, &[unpaired]);
        // The `-u` of the quoted command counts as curl's.
        let background = "curl http://h & ssh h \"mysql -u b -pSEKRET c\"";
        unchanged(script, &[background]);
        unchanged(
            joined,
            &[background, "curl http://h; ssh h \"mysql -u b -pSEKRET c\""],
        );
        untouched(&["x", "--password", "-SEKRET"]);
        untouched(&["postgres://u:p/SEKRET@db"]);
        untouched(&["curl", "-x", "u:SEKRET@proxy:3128"]);
        untouched(&["x", "db%5Fpassword%3DSEKRET"]);
        untouched(&["psql", "-c", "ALTER USER a PASSWORD 'SEKRET'"]);
        untouched(&["x", "password = SEKRET"]);
        untouched(&["curl", "-H", "Cookie: session=SEKRET"]);
        untouched(&["curl", "-H", "X-Api-Key:", "SEKRET"]);
        untouched(&["x", r#"["--password","SEKRET"]"#]);
        untouched(&["tool", "--credentials", "SEKRET"]);
        untouched(&["curl", "--cert", "file:SEKRET"]);
        untouched(&["curl", "-u", "SEKRET", "https://SEKRET@h/"]);
        untouched(&[
            "docker",
            "run",
            "--entrypoint",
            "mongo",
            "x",
            "-p",
            "SEKRET",
        ]);
        untouched(&["tool", "login", "-p", "SEKRET"]);
        masked(
            &["sh", "-c", r"x --password $'a\'b SEKRET' y"],
            &["sh", "-c", "x --password [REDACTED] SEKRET' y"],
        );
        masked(
            &["sh", "-c", "x --password $(echo SEKRET)"],
            &["sh", "-c", "x --password [REDACTED](echo SEKRET)"],
        );
        masked(
            &["Server=h;Password=a;SEKRET"],
            &["Server=h;Password=[REDACTED];SEKRET"],
        );
    }

    /// What `docs/limitations.md` says is masked too much.
    #[test]
    fn documented_excess() {
        masked(&["watch", "TOKEN=x cmd"], &["watch", "TOKEN=[REDACTED]"]);
        masked(&["password: reset"], &["password: [REDACTED]"]);
        masked(
            &["grep", "-r", "Authorization:", "/home", "/root/.config"],
            &["grep", "-r", "Authorization:", MASK, MASK],
        );
        masked(
            &["ssh", "mongo", "-p", "2222"],
            &["ssh", "mongo", "-p", MASK],
        );
        masked(
            &["curl", "-u", "me:", "u"],
            &["curl", "-u", "[REDACTED]:", "u"],
        );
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

    /// The CPU time this thread has used. Time it spent waiting for a CPU does
    /// not count.
    fn cpu_time() -> Duration {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `t` is a valid, writable timespec for the duration of the call.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        assert_eq!(rc, 0);
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }

    /// No shape makes the scan more than linear: 16 times the text costs about
    /// 16 times as much, where a quadratic scan costs 256 times as much.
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
            "\"a\": ",
            "password=x&",
            "Authorization: ",
            "Authorization: Bearer ",
            "bearer ",
            "curl -u ",
            "mysql -p",
            "a.b-c_",
            "\\",
            "\"",
            "token:\\",
            "\\\"token\\\":\\\"\\\" ",
            "\"token\":\"\" ",
            "'token=' ",
            "'token=",
            "'\"token\":\"",
            "token='' ",
            ",token=,",
            "&token=&",
            "\"token\" ",
            "Authorization: x",
            "Authorization: x ",
            "Authorization: '",
            "curl -u'' ",
            "curl -ssss",
            "mysql -p'",
            "; ",
            ";",
            "PASS=x;",
            "`",
            "token=`a` ",
            "token=a`",
            "`token=a`, ",
            "`token=a`'",
            "\\\n",
            "--password \\\n",
            "curl -u a: ",
            "sudo -x ",
            "-x mongo ",
            "docker login -p ",
            &t,
            &format!("{t}-"),
            &format!("{t} "),
        ] {
            for kind in [Text::Argument, Text::Script, Text::Joined] {
                let cost = |len: usize| {
                    let mut a = unit.repeat(len / unit.len());
                    let start = cpu_time();
                    Scan::new(kind).run(&mut a);
                    cpu_time() - start
                };
                // A shared cache or core can make one try dearer, not all.
                // The millisecond is for shapes that end after a few steps.
                let mut tries = Vec::new();
                while !tries
                    .last()
                    .is_some_and(|&(short, long)| long < short * 64 + Duration::from_millis(1))
                {
                    assert!(tries.len() < 3, "{unit:?}: {tries:?}");
                    tries.push((cost(4 << 10), cost(64 << 10)));
                }
            }
        }
    }

    /// Pseudo-random numbers below `n`, the same in every run.
    fn random() -> impl FnMut(usize) -> usize {
        let mut seed = 1u64;
        move |n| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        }
    }

    /// Whatever characters a secret has, none of it passes where its end is
    /// known: as (the rest of) an argument, or quoted for the shell.
    #[test]
    fn no_part_of_an_awkward_secret_passes() {
        let mut next = random();
        let glue = [
            " ", "'", "\"", "\\", "`", ";", "|", "&", "&&", ",", ":", "=", "(", ")", "}", "<",
            "\n", "\t", "é", "$", "#", "@", "/", "://", "-", "--x ", " -u ", "\\\"", "", "", "",
        ];
        for _ in 0..20_000 {
            let mut secret = "SEKRET".to_owned();
            for _ in 0..next(5) {
                secret += glue[next(glue.len())];
                secret += glue[next(glue.len())];
                secret += "SEKRET";
            }
            for form in [
                &["env", "PGPASSWORD=@"][..],
                &["docker", "run", "--env=DB_PASS=@"],
                &["x", "--password=@"],
                &["x", "--password", "@"],
                &["curl", "-H", "Authorization: Bearer @"],
                &["curl", "-H", "Authorization: Zorp @"],
                &["curl", "-HX-Api-Key: @"],
                &["curl", "-su", "me:@"],
                &["curl", "-sume:@"],
                &["mysql", "-uroot", "-p@"],
                &["sshpass", "-p", "@"],
                &["sudo", "-E", "mongo", "-p", "@"],
                &["docker", "login", "-u", "me", "-p", "@"],
            ] {
                let mut v: Vec<String> = form.iter().map(|a| a.replace('@', &secret)).collect();
                args(&mut v);
                assert!(!v.concat().contains("SEKRET"), "{form:?} {secret:?}: {v:?}");

                // The same command as a script, every argument quoted.
                let single = |a: &String| format!("'{}'", a.replace('\'', r"'\''"));
                let double = |a: &String| {
                    let a = a.replace('\\', r"\\").replace('"', "\\\"");
                    format!("\"{}\"", a.replace('`', "\\`").replace('$', "\\$"))
                };
                let quoted: [&dyn Fn(&String) -> String; 2] = [&single, &double];
                for quote in quoted {
                    let words = form.iter().map(|a| a.replace('@', &secret));
                    let script = words.map(|a| quote(&a)).collect::<Vec<_>>().join(" ");
                    let mut v = ["sh".to_owned(), "-c".to_owned(), script.clone()];
                    args(&mut v);
                    assert!(!v[2].contains("SEKRET"), "{script}: {}", v[2]);
                    let mut l = format!("sh -c {script}");
                    line(&mut l);
                    assert!(!l.contains("SEKRET"), "{script}: {l}");
                }
            }
            // JSON, as an argument and in a script.
            let json = serde_json::json!({ "a": 1, "password": secret, "b": "c" }).to_string();
            let mut v = ["curl".to_owned(), "-d".to_owned(), json.clone()];
            args(&mut v);
            assert!(!v[2].contains("SEKRET"), "{json}: {}", v[2]);
            let script = format!("curl -d '{}' u", json.replace('\'', r"'\''"));
            let mut v = ["sh".to_owned(), "-c".to_owned(), script.clone()];
            args(&mut v);
            assert!(!v[2].contains("SEKRET"), "{script}: {}", v[2]);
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
            "-su",
            "-p'",
            "{\"",
            "\\\\",
            "\\\n",
            "\\`",
            "docker ",
            "login ",
            "mongo ",
            "sudo ",
            "(",
            "SSWS ",
            "sk-",
            &t,
            "0123456789abcdef",
        ];
        let mut next = random();
        for _ in 0..200_000 {
            let mut v: Vec<String> = (0..=next(3))
                .map(|_| (0..next(8)).map(|_| pieces[next(pieces.len())]).collect())
                .collect();
            // Half of them as the script of a shell.
            if next(2) == 0 {
                v.splice(0..0, ["sh".to_owned(), "-c".to_owned()]);
            }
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
