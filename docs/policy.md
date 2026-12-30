# Policy

How trueroot decides what to record or block: the policy file and the
rules it ships with.

The shipped policy is `crates/trueroot/assets/policy.toml`. It is compiled
into the binary and loaded when `/var/lib/trueroot/policy/active.toml` does
not exist. It defines object classes (credential files, persistence paths,
web-app paths, kernel settings) and rules that pair a class with lineage
tags. Every rule in it is `mode = "audit"`: it records, it never denies.

One credential class and one of its rules:

```toml
[[object_class]]
id = "cred.ssh"
hooks = ["file_open", "inode_rename", "inode_link"]
paths = ["~/.ssh/"]
exclude = ["*.pub", "known_hosts*", "config*", "authorized_keys"]

[[rule]]
id = "cred.ssh.install"
object_class = "cred.ssh"
tags = ["PKG_INSTALL", "ORPHAN_OF"]
action = "deny"
mode = "audit"
except_openers = ["ssh", "ssh-keygen", "ssh-add", "ssh-agent", "scp", "sftp"]
```

`except_openers` names the programs a rule lets through. Their opens are
recorded as excepted, at informational severity, and raise no alert. The
exception does not hold for a process that loaded code from a file that not
only root can write, such as a library preloaded from a home directory, for
one that was started as another program and changed its `/proc/<pid>/exe`,
or for one whose start the sensor has no record of: the rule then applies to
it as to any other program.

`exclude` takes files out of a class. It works on the files that exist when
the policy is loaded, and each takes a row in a kernel map of fixed size. If
a directory is reached through a symlink of someone other than its owner, a
pattern with a `/` is compared with the real path of the files in it, and a
file with more than one hard link stays in the class. If there are more rows
than the map holds, excluded files are the first to go without one: they are
then guarded like the rest of the class, and `policy.last_error` says how
many. A policy that is too large by itself is refused
([limits](limitations.md#policy)).

To change policy, edit a copy, then check and load it:

```sh
trueroot policy check my-policy.toml        # parse, check and compile; loads nothing
sudo trueroot policy apply my-policy.toml   # the running daemon swaps it in atomically
```

Before a rule goes from audit to enforce, replay the record against it:

```sh
sudo trueroot plan --since 7d                         # the policy in force, every deny rule as enforce
sudo trueroot plan --since 7d --policy my-policy.toml # a candidate, as written
```

`plan` reads the event store and changes nothing. It lists, per rule, the
recorded operations the policy would have denied, grouped by executable,
file, tags and hook, with one event id each for `trueroot explain`. It
exits 1 and says where when the record cannot speak for the whole window
(the daemon was not running, records were dropped or a loss counter rose,
a coverage report carries tamper or a failed hook, a rule of the policy
was not being recorded then, an excepted program was replaced or removed
since). Only matches are recorded, so a rule with tags or exceptions the
recording policy did not have is reported as not recorded. So is every rule
once any class or `[web] roots` differs from the recording policy, because
any class can take a file from another one: `plan` confirms a change of
mode, not a change of what is guarded. A store written before this command
existed reads as incomplete: see `docs/limitations.md`, "Plan (replay)".

A rule denies only when all of these hold:

1. The host is at tier T2.
2. The config sets `enforce_enabled = true` (default `false`).
3. The rule says `mode = "enforce"`.
4. Boot assessment has not latched to observe-only. That latch trips after
   3 boots in a row that never confirmed healthy. `trueroot enforce rearm`
   clears it.

These conditions are for the rules in the policy file. Self-protection is
built in and has no mode of its own. At T2, `enforce_enabled = true` is enough
for it to refuse processes tagged `AGENT`, `PKG_INSTALL`, `AGENT_UNSAFE_LAUNCH`,
`ORPHAN_OF` or `HANDOFF` (reserved: nothing sets it yet), even if every rule is
in audit ([what it refuses](limitations.md#self-protection)). Egress rules, and
rules that name `HANDOFF`, cannot deny yet: `policy check` rejects one with
`mode = "enforce"`.

The shipped `AGENT` rules are meant to stay audit-only. A day of audit on a
real desktop found 65 legitimate lineage, class and opener combinations.
The `PKG_INSTALL` and `ORPHAN_OF` rules are the enforce-ready part of the
policy, except `cred.agent-tokens.install`, which could break an agent's own
installer, and the `persist.repo-*.install` and `kernel.*.install` rules,
which have had no audit period and most of which match an agent whose parent
exited. The web-runtime rules ship audit-only and are not yet meant to be
switched to enforce ([docs/limitations.md](limitations.md)). The `.handoff`
rules match nothing yet.
