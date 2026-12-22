"""Temporary: how many `record_only` records a boot and package installs leave.

`measure.py boot` runs after a reboot with the shipped unit enabled;
`measure.py packages` runs next, in the same boot. Every line it prints
starts with `measure`.
"""

import collections
import datetime
import glob
import json
import shutil
import subprocess
import sys
import time

BUDGET_WINDOW_S = 10


def out(argv):
    r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return r.returncode, r.stdout


def uptime():
    with open("/proc/uptime") as f:
        return float(f.read().split()[0])


def limited():
    code, text = out(["/usr/local/bin/trueroot", "status", "--json"])
    if code != 0:
        return f"no status: {text.strip()[:200]}"

    def find(v):
        if isinstance(v, dict):
            if "record_only_limited" in v:
                return v["record_only_limited"]
            for x in v.values():
                r = find(x)
                if r is not None:
                    return r
        return None

    return find(json.loads(text))


def events():
    for path in sorted(glob.glob("/var/log/trueroot/ecs/events-*.jsonl")):
        with open(path) as f:
            for line in f:
                try:
                    yield json.loads(line)
                except ValueError:
                    pass


def at(e):
    # Any number of fraction digits; Python 3.9 parses 3 or 6 only.
    whole, _, frac = e["@timestamp"].rstrip("Z").partition(".")
    t = datetime.datetime.fromisoformat(whole + "+00:00").timestamp()
    return t + float("0." + (frac or "0"))


def report(phase, since):
    boot = time.time() - uptime()
    rows = collections.Counter()
    times = collections.defaultdict(list)
    suppressed = 0
    coverage = []
    for e in events():
        if at(e) < since:
            continue
        lin = e.get("lineage") or {}
        sp = lin.get("self_protection") or {}
        if sp.get("record_only"):
            root = ((e.get("user") or {}).get("effective") or {}).get("id") == "0"
            rows[(sp["hook"], sp["target"], e["process"].get("executable"), root)] += 1
            times[(sp["hook"], root)].append(at(e))
            suppressed += sp.get("suppressed") or 0
        if e["event"]["action"] == "coverage":
            c = lin.get("coverage") or {}
            nonzero = {k: v for k, v in (c.get("kernel_drops") or {}).items() if v}
            coverage.append((round(at(e) - boot, 1), c.get("status"), nonzero))
    print(f"measure {phase}: records {sum(rows.values())}, repeats folded {suppressed}, over budget since daemon start {limited()}")
    for (hook, target, exe, root), n in rows.most_common():
        print(f"measure {phase}:   {n} {hook} | {target} | {exe} | root={root}")
    for (hook, root), ts in sorted(times.items()):
        ts.sort()
        peak = max(sum(1 for u in ts if t <= u < t + BUDGET_WINDOW_S) for t in ts)
        print(
            f"measure {phase}:   peak {peak} in {BUDGET_WINDOW_S} s, {hook} root={root},"
            f" first at uptime {ts[0] - boot:.1f} s, last {ts[-1] - boot:.1f} s"
        )
    for c in coverage:
        print(f"measure {phase}:   coverage at uptime {c[0]} s: {c[1]} {c[2]}")


def boot():
    print("measure boot: system", out(["timeout", "170", "systemctl", "is-system-running", "--wait"])[1].strip())
    while uptime() < 180:
        time.sleep(5)
    for p in ["ActiveEnterTimestampMonotonic", "NRestarts", "ActiveState"]:
        print("measure boot:", out(["systemctl", "show", "-p", p, "trueroot"])[1].strip())
    with open("/proc/modules") as f:
        print("measure boot: modules loaded", len(f.readlines()))
    print("measure boot: lsm", open("/sys/kernel/security/lsm").read())
    report("boot", time.time() - uptime())


def packages():
    if shutil.which("apt-get"):
        out(["apt-get", "update"])
        install = ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-o", "DPkg::Lock::Timeout=300", "install", "-y"]
        image = ["update-initramfs", "-u"]
    else:
        install = ["dnf", "-y", "install"]
        image = ["dracut", "-f"]
    for name, argv in [
        ("install-tree", install + ["tree"]),
        ("install-nginx", install + ["nginx"]),
        ("rebuild-initramfs", image),
    ]:
        since = time.time()
        code, text = out(argv)
        took = time.time() - since
        print(f"measure {name}: exit {code} in {took:.0f} s")
        if code != 0:
            print(f"measure {name}: {text[-400:]!r}")
        time.sleep(15)
        report(name, since)


{"boot": boot, "packages": packages}[sys.argv[1]]()
