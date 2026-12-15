//! S2: verifier and stack cost of a slice-1 `taint_fopen` with the leaf
//! read and web slice 5's suffix scan, plus a functional check that the
//! suffix variant matches what §13 K-T2 expects.

use std::fs;

use anyhow::{Context, Result};
use aya::maps::{Array, HashMap, MapData, RingBuf};
use aya::programs::Lsm;
use aya::{Btf, Pod};
use trueroot_common::{InodeKey, NameKey, SUFFIX_DEV, suffix, tags};

use crate::{banner, counts, load, verdict};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rule {
    consumer_tags: u32,
    writer_tags: u32,
    scope: u32,
    handoff_only: u32,
    action: u32,
    mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rules {
    n: u32,
    suffix_word: u32,
    leaf_set: u32,
    _pad: u32,
    r: [Rule; 8],
}
// SAFETY: plain repr(C) integers.
unsafe impl Pod for Rules {}

const LEAF_DEV: u64 = u64::MAX - 1;
const DIR: &str = "/var/tmp/p3s2";

fn named_key(dev: u64, set: u64, name: &str) -> NameKey {
    let mut n = [0u8; 32];
    n[..name.len()].copy_from_slice(name.as_bytes());
    NameKey {
        dir: InodeKey { dev, ino: set },
        name: n,
    }
}

fn stat(bpf: &aya::Ebpf, i: u32) -> u64 {
    Array::<_, u64>::try_from(bpf.map("STATS").unwrap())
        .ok()
        .and_then(|m| m.get(&i, 0).ok())
        .unwrap_or(0)
}

pub fn run() -> Result<()> {
    banner("S2 taint_fopen cost");
    let mut bpf = load(0)?;
    let btf = Btf::from_sys_fs()?;
    for name in ["p3_s2_base", "p3_s2_leaf", "p3_s2_suffix"] {
        let p: &mut Lsm = bpf.program_mut(name).context(name)?.try_into()?;
        if verdict(name, p.load("file_open", &btf)) {
            println!("  {name}: {}", counts(&bpf, name));
        }
    }

    // Functional check of the suffix variant.
    let web_sfx = [
        ".php",
        ".phtml",
        ".phar",
        ".inc",
        ".php3",
        ".php4",
        ".php5",
        ".php7",
        ".php8",
        ".pht",
        ".phps",
        ".user.ini",
        ".htaccess",
        ".shtml",
        ".cgi",
        ".pl",
    ];
    let leaves = [".bashrc", ".zshenv", ".profile", ".bash_profile"];
    let mut lens = 0u32;
    {
        let mut named: HashMap<_, NameKey, u32> =
            HashMap::try_from(bpf.map_mut("NAMED").context("NAMED")?)?;
        for s in web_sfx {
            lens |= 1 << (s.len() - 1);
            named.insert(&named_key(SUFFIX_DEV, 1, s), &1, 0)?;
        }
        for l in leaves {
            named.insert(&named_key(LEAF_DEV, 2, l), &1, 0)?;
        }
    }
    {
        let mut rules = Rules {
            n: 2,
            suffix_word: (1 << suffix::SET_SHIFT) | lens,
            leaf_set: 2,
            ..Default::default()
        };
        // handoff.web.include: WEB_RUNTIME reads a WEB_SPAWN-written .php.
        rules.r[0] = Rule {
            consumer_tags: tags::WEB_RUNTIME,
            writer_tags: tags::WEB_SPAWN,
            scope: 2,
            handoff_only: 1,
            action: 1,
            mode: 0,
        };
        // handoff.rc.source shape: an untagged reader of a tainted rc file.
        rules.r[1] = Rule {
            consumer_tags: 0,
            writer_tags: tags::ALL & !tags::PKG_MANAGER,
            scope: 1,
            handoff_only: 1,
            action: 1,
            mode: 0,
        };
        let mut a: Array<_, Rules> = Array::try_from(bpf.map_mut("TAINT_RULES").context("R")?)?;
        a.set(0, &rules, 0)?;
    }
    {
        let p: &mut Lsm = bpf.program_mut("p3_s2_suffix").context("s")?.try_into()?;
        p.attach()?;
        println!("  attach p3_s2_suffix: OK");
    }
    let me = std::process::id();
    let set_role = |bpf: &mut aya::Ebpf, r: Option<u32>| -> Result<()> {
        let mut m: HashMap<_, u32, u32> = HashMap::try_from(bpf.map_mut("ROLE").context("ROLE")?)?;
        match r {
            Some(r) => m.insert(&me, &r, 0)?,
            None => {
                let _ = m.remove(&me);
            }
        }
        Ok(())
    };
    let _ = fs::remove_dir_all(DIR);
    fs::create_dir_all(DIR)?;
    let snap = |bpf: &aya::Ebpf, what: &str| {
        println!(
            "  after {what}: set={} read_tainted={} leaf_hit={} suffix_hit={} rule_hit={} ring_fail={} create_fail={}",
            stat(bpf, 16),
            stat(bpf, 17),
            stat(bpf, 23),
            stat(bpf, 22),
            stat(bpf, 18),
            stat(bpf, 19),
            stat(bpf, 21)
        );
    };
    let p = |f: &str| format!("{DIR}/{f}");
    fs::write(p("index.php"), "<?php ok")?;
    set_role(&mut bpf, Some(tags::WEB_SPAWN))?;
    for f in ["zz.php", "out.jpg", "x.phtml", ".bashrc", "a.user.ini"] {
        fs::write(p(f), "payload")?;
    }
    set_role(&mut bpf, None)?;
    snap(
        &bpf,
        "WEB_SPAWN writes 5 files (index.php written untagged)",
    );
    set_role(&mut bpf, Some(tags::WEB_RUNTIME))?;
    for f in ["zz.php", "out.jpg", "index.php", "x.phtml", "a.user.ini"] {
        let _ = fs::read(p(f))?;
        snap(&bpf, &format!("WEB_RUNTIME reads {f}"));
    }
    set_role(&mut bpf, Some(tags::WEB_SPAWN))?;
    let _ = fs::read(p("zz.php"))?;
    snap(&bpf, "WEB_SPAWN (the writer) reads zz.php");
    set_role(&mut bpf, None)?;
    let _ = fs::read(p(".bashrc"))?;
    snap(&bpf, "untagged reads .bashrc");
    let _ = fs::read(p("zz.php"))?;
    snap(&bpf, "untagged reads zz.php");
    let mut ring: RingBuf<&mut MapData> =
        RingBuf::try_from(bpf.map_mut("TAINT_EVENTS").context("ring")?)?;
    let mut n = 0;
    while let Some(item) = ring.next() {
        let b: &[u8] = &item;
        // rule at offset 68 (after hdr[8] u64 and sub u32), name at the tail.
        let rule = u32::from_le_bytes(b[68..72].try_into().unwrap());
        let name_off = b.len() - 256;
        let end = b[name_off..].iter().position(|c| *c == 0).unwrap_or(0);
        println!(
            "  ring record: rule={rule} name={} (len {})",
            String::from_utf8_lossy(&b[name_off..name_off + end]),
            b.len()
        );
        n += 1;
    }
    println!("  ring records: {n}");
    let _ = fs::remove_dir_all(DIR);
    Ok(())
}
