//! Listing a session's members.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

use aya::Ebpf;
use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use aya::programs::Iter;
use trueroot_common::{IterTaskRec, SessionRef, TaskLineage, maps};
use trueroot_events::Enumeration;

use super::{Enumerator, MemberRec};
use crate::btf;
use crate::config::Config;
use crate::loader::{self, PinLayout};

/// Lists the rows of the `LINEAGE_BY_TGID` mirror whose `agent_session` is
/// the target. The mirror has no start time, so `start_ns` is 0, and one
/// row per process, so `threads` is 1. The pin is opened on every call, so
/// a map replaced since is followed.
pub struct MirrorEnumerator {
    pin: PathBuf,
}

impl MirrorEnumerator {
    pub fn new(pin: PathBuf) -> Self {
        Self { pin }
    }
}

impl Enumerator for MirrorEnumerator {
    fn members(&mut self, s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
        let data = MapData::from_pin(&self.pin)
            .map_err(|e| format!("opening {}: {e}", self.pin.display()))?;
        let map: BpfHashMap<MapData, u32, TaskLineage> =
            BpfHashMap::try_from(Map::HashMap(data)).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in map.iter() {
            let (tgid, l) = row.map_err(|e| format!("reading the mirror: {e}"))?;
            if l.agent_session == s {
                out.push(MemberRec {
                    tgid,
                    start_ns: 0,
                    threads: 1,
                });
            }
        }
        out.sort_unstable_by_key(|m| m.tgid);
        Ok((out, Enumeration::Mirror))
    }
}

/// Makes an enumerator for one action; Err says why it cannot.
pub type Load = Box<dyn FnMut() -> Result<Box<dyn Enumerator + Send>, String> + Send>;

/// The iterator on demand (design: "loaded when an action starts", never
/// pinned): loaded at an action's first listing and dropped at
/// [`Enumerator::release`], so between actions no `trueroot_iter` program
/// exists. When it will not load, that action lists from `fallback`.
pub struct OnDemand {
    load: Load,
    fallback: Box<dyn Enumerator + Send>,
    loaded: Option<Box<dyn Enumerator + Send>>,
}

impl OnDemand {
    pub fn new(load: Load, fallback: Box<dyn Enumerator + Send>) -> Self {
        Self {
            load,
            fallback,
            loaded: None,
        }
    }
}

impl Enumerator for OnDemand {
    fn members(&mut self, s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
        if self.loaded.is_none() {
            match (self.load)() {
                Ok(e) => self.loaded = Some(e),
                Err(why) => {
                    log::warn!("response: listing from the LINEAGE_BY_TGID mirror: {why}");
                    return self.fallback.members(s);
                }
            }
        }
        match self.loaded.as_mut() {
            Some(e) => e.members(s),
            None => self.fallback.members(s),
        }
    }

    fn release(&mut self) {
        self.loaded = None;
    }
}

/// Bytes of one `IterTaskRec` in the iterator's output.
const REC: usize = size_of::<IterTaskRec>();

/// Lists a session from one pass of `trueroot_iter`, the task iterator:
/// every thread with an agent session, read from the kernel's task list
/// when asked, so a process the mirror missed is still found.
pub struct IterEnumerator {
    ebpf: Ebpf,
}

impl IterEnumerator {
    /// Loads `trueroot_iter` from `ebpf` (the object [`load_on_demand`]
    /// gave). Err: why the kernel refused it.
    ///
    /// [`load_on_demand`]: crate::loader::load_on_demand
    pub fn new(mut ebpf: Ebpf) -> Result<Self, String> {
        let kernel = aya::Btf::from_sys_fs().map_err(|e| format!("reading kernel BTF: {e}"))?;
        program(&mut ebpf)?
            .load("task", &kernel)
            .map_err(|e| format!("the kernel refused {PROG}: {e}"))?;
        Ok(Self { ebpf })
    }

    /// One pass of the iterator: every record, as the kernel wrote them.
    fn pass(&mut self) -> Result<Vec<u8>, String> {
        let p = program(&mut self.ebpf)?;
        let id = p.attach().map_err(|e| format!("attaching {PROG}: {e}"))?;
        let link = p.take_link(id).map_err(|e| format!("{PROG} link: {e}"))?;
        let mut f = link
            .into_file()
            .map_err(|e| format!("bpf_iter_create: {e}"))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .map_err(|e| format!("reading {PROG}: {e}"))?;
        Ok(buf)
    }
}

const PROG: &str = "trueroot_iter";

fn program(ebpf: &mut Ebpf) -> Result<&mut Iter, String> {
    ebpf.program_mut(PROG)
        .ok_or_else(|| format!("no {PROG} in the object"))?
        .try_into()
        .map_err(|e| format!("{PROG}: {e}"))
}

/// The task iterator when the kernel takes it, else the mirror, with one
/// WARN line naming why.
///
/// The layout is checked here, once; the program itself is loaded only
/// while an action runs ([`OnDemand`]).
pub fn best(cfg: &Config, pins: &PinLayout) -> Box<dyn Enumerator + Send> {
    let mirror = || {
        Box::new(MirrorEnumerator::new(
            pins.maps().join(maps::LINEAGE_BY_TGID),
        ))
    };
    let layout = btf::kernel_btf()
        .map_err(|e| e.to_string())
        .and_then(|raw| {
            loader::iter_ctx_matches(&raw).then_some(()).ok_or_else(|| {
                "this kernel's struct bpf_iter__task is not the layout trueroot_iter reads".into()
            })
        });
    if let Err(why) = layout {
        log::warn!("response: sessions are listed from the LINEAGE_BY_TGID mirror: {why}");
        return mirror();
    }
    let (cfg, pins) = (cfg.clone(), pins.clone());
    let load: Load = Box::new(move || {
        let ebpf = loader::load_on_demand(&cfg, &pins).map_err(|e| e.to_string())?;
        Ok(Box::new(IterEnumerator::new(ebpf)?) as Box<dyn Enumerator + Send>)
    });
    Box::new(OnDemand::new(load, mirror()))
}

impl Enumerator for IterEnumerator {
    fn members(&mut self, s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
        let buf = self.pass()?;
        Ok((fold(&buf, s)?, Enumeration::Iterator))
    }
}

/// The members of `s` in the iterator output `buf`: one [`MemberRec`] per
/// tgid, its threads counted, sorted by tgid. Err when `buf` is not whole
/// records: a partial list must never pass for a complete one.
fn fold(buf: &[u8], s: SessionRef) -> Result<Vec<MemberRec>, String> {
    if !buf.len().is_multiple_of(REC) {
        return Err(format!(
            "the iterator gave {} bytes, not whole {REC}-byte records",
            buf.len()
        ));
    }
    let u32_at = |c: &[u8], i: usize| u32::from_ne_bytes(c[i..i + 4].try_into().unwrap());
    let u64_at = |c: &[u8], i: usize| u64::from_ne_bytes(c[i..i + 8].try_into().unwrap());
    let mut by_tgid: BTreeMap<u32, MemberRec> = BTreeMap::new();
    for c in buf.as_chunks::<REC>().0 {
        // IterTaskRec: tgid @0, pid @4, start_ns @8, session {root_tgid
        // @16, root_start_ns @24}.
        let c = c.as_slice();
        if u32_at(c, 16) != s.root_tgid || u64_at(c, 24) != s.root_start_ns {
            continue;
        }
        let tgid = u32_at(c, 0);
        by_tgid
            .entry(tgid)
            .and_modify(|m| m.threads += 1)
            .or_insert(MemberRec {
                tgid,
                start_ns: u64_at(c, 8),
                threads: 1,
            });
    }
    Ok(by_tgid.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Lists nothing, tagged with `how`; counts the live instances.
    struct Counted(Enumeration, Arc<AtomicUsize>);

    impl Enumerator for Counted {
        fn members(&mut self, _: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
            Ok((Vec::new(), self.0))
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            self.1.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn on_demand(fails: bool) -> (OnDemand, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (loads, live) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (l2, v2) = (loads.clone(), live.clone());
        let load: Load = Box::new(move || {
            l2.fetch_add(1, Ordering::Relaxed);
            if fails {
                return Err("refused".into());
            }
            v2.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Counted(Enumeration::Iterator, v2.clone())) as Box<dyn Enumerator + Send>)
        });
        let fb_live = Arc::new(AtomicUsize::new(1));
        let fallback = Box::new(Counted(Enumeration::Mirror, fb_live));
        (OnDemand::new(load, fallback), loads, live)
    }

    #[test]
    fn the_iterator_is_loaded_at_first_listing_and_dropped_at_release() {
        let (mut e, loads, live) = on_demand(false);
        assert_eq!(live.load(Ordering::Relaxed), 0, "loaded before any action");
        assert_eq!(e.members(S1).unwrap().1, Enumeration::Iterator);
        assert_eq!(e.members(S1).unwrap().1, Enumeration::Iterator);
        assert_eq!(loads.load(Ordering::Relaxed), 1, "loaded once per action");
        e.release();
        assert_eq!(live.load(Ordering::Relaxed), 0, "still held after release");
        assert_eq!(e.members(S1).unwrap().1, Enumeration::Iterator);
        assert_eq!(loads.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_refused_load_lists_from_the_fallback() {
        let (mut e, loads, _) = on_demand(true);
        assert_eq!(e.members(S1).unwrap().1, Enumeration::Mirror);
        assert_eq!(loads.load(Ordering::Relaxed), 1);
    }

    const S1: SessionRef = SessionRef {
        root_tgid: 100,
        _pad: 0,
        root_start_ns: 7,
    };
    const S2: SessionRef = SessionRef {
        root_tgid: 200,
        _pad: 0,
        root_start_ns: 9,
    };

    fn rec(tgid: u32, pid: u32, start_ns: u64, s: SessionRef) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&tgid.to_ne_bytes());
        b.extend_from_slice(&pid.to_ne_bytes());
        b.extend_from_slice(&start_ns.to_ne_bytes());
        b.extend_from_slice(&s.root_tgid.to_ne_bytes());
        b.extend_from_slice(&0u32.to_ne_bytes());
        b.extend_from_slice(&s.root_start_ns.to_ne_bytes());
        b
    }

    #[test]
    fn record_is_32_bytes() {
        assert_eq!(REC, 32);
        assert_eq!(std::mem::offset_of!(IterTaskRec, start_ns), 8);
        assert_eq!(std::mem::offset_of!(IterTaskRec, session), 16);
        assert_eq!(rec(1, 1, 1, S1).len(), REC);
    }

    #[test]
    fn threads_fold_into_one_member() {
        let mut buf = Vec::new();
        for pid in [300, 301, 302] {
            buf.extend(rec(300, pid, 55, S1));
        }
        buf.extend(rec(100, 100, 7, S1));
        assert_eq!(
            fold(&buf, S1).unwrap(),
            vec![
                MemberRec {
                    tgid: 100,
                    start_ns: 7,
                    threads: 1
                },
                MemberRec {
                    tgid: 300,
                    start_ns: 55,
                    threads: 3
                },
            ]
        );
    }

    #[test]
    fn other_sessions_are_filtered_out() {
        let mut buf = rec(100, 100, 7, S1);
        buf.extend(rec(200, 200, 9, S2));
        buf.extend(rec(201, 201, 10, S2));
        let got = fold(&buf, S1).unwrap();
        assert_eq!(got.iter().map(|m| m.tgid).collect::<Vec<_>>(), [100]);
        assert_eq!(fold(&buf, S2).unwrap().len(), 2);
    }

    #[test]
    fn a_short_read_is_an_error_not_a_partial_list() {
        let mut buf = rec(100, 100, 7, S1);
        buf.extend(&rec(101, 101, 8, S1)[..20]);
        let e = fold(&buf, S1).unwrap_err();
        assert!(e.contains("52 bytes"), "{e}");
    }

    #[test]
    fn empty_output_is_no_members() {
        assert_eq!(fold(&[], S1).unwrap(), vec![]);
    }
}
