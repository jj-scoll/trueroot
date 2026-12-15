//! `trueroot kill-lineage | freeze | thaw | isolate`: the response
//! commands. Each sends one request to the daemon's control socket and
//! prints the replies.

use std::io;

use trueroot_events::{Outcome, Phase, Response};

use super::{EXIT_ERROR, EXIT_NOT_RUNNING, EXIT_PERMISSION};
use crate::config::Config;
use crate::response::sock::{self, Command, Request};

/// The daemon refused, or the action did not finish (`partial`,
/// `pending`, `abandoned`).
pub const EXIT_REFUSED_OR_INCOMPLETE: u8 = 1;

/// One response command as the user gave it.
pub struct Args {
    pub cmd: Command,
    pub session: Option<String>,
    pub pid: Option<u32>,
    pub lease_s: Option<u64>,
    pub dry_run: bool,
    pub json: bool,
}

/// A lease duration: `90`, `90s`, `15m` or `4h`, in seconds.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let bad = || format!("{s:?} is not a duration (90, 90s, 15m, 4h)");
    let (num, mult) = match s.char_indices().last() {
        Some((i, 's')) => (&s[..i], 1),
        Some((i, 'm')) => (&s[..i], 60),
        Some((i, 'h')) => (&s[..i], 3600),
        Some(_) => (s, 1),
        None => return Err(bad()),
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(bad)
}

pub fn run(cfg: &Config, a: Args) -> u8 {
    let req = Request {
        v: sock::VERSION,
        cmd: a.cmd,
        session: a.session,
        pid: a.pid,
        lease_s: a.lease_s,
        dry_run: a.dry_run,
    };
    let path = cfg.run_dir.join(sock::SOCKET);
    let json = a.json;
    let mut progress = |text: &str| {
        if !json {
            println!("{text}");
        }
    };
    let (action, r) = match sock::request(&path, &req, &mut progress) {
        Ok(v) => v,
        Err(e) => {
            return match e.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    eprintln!("trueroot: daemon not running ({}: {e})", path.display());
                    EXIT_NOT_RUNNING
                }
                io::ErrorKind::PermissionDenied => {
                    eprintln!("trueroot: {}: {e}; run as root", path.display());
                    EXIT_PERMISSION
                }
                _ => {
                    eprintln!("trueroot: {e}");
                    EXIT_ERROR
                }
            };
        }
    };
    if json {
        match serde_json::to_string(&r) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("trueroot: {e}");
                return EXIT_ERROR;
            }
        }
    } else {
        print_human(&action, &r);
    }
    exit_of(&r)
}

fn exit_of(r: &Response) -> u8 {
    match (r.phase, r.outcome) {
        (Phase::Completed, None | Some(Outcome::Complete)) => 0,
        _ => EXIT_REFUSED_OR_INCOMPLETE,
    }
}

fn snake<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn print_human(action: &str, r: &Response) {
    let phase = snake(&r.phase);
    if r.phase == Phase::Refused {
        eprintln!(
            "{action} refused: {}",
            r.reason.as_deref().unwrap_or("no reason given")
        );
        return;
    }
    let outcome = r
        .outcome
        .map(|o| format!(" {}", snake(&o)))
        .unwrap_or_default();
    println!(
        "{action} {phase}{outcome} ({}): {} members",
        snake(&r.mode),
        r.members.unwrap_or(0)
    );
    for m in &r.member_sample {
        println!("  {} {} {} {}", m.pid, m.state, m.executable, m.entity_id);
    }
    if let Some(why) = &r.reason {
        println!("  {why}");
    }
}
