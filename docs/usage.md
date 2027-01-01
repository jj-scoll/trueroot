# Install and use

How to build trueroot from source, install it on a host and run its
commands. Check [requirements.md](requirements.md) first for what your
kernel supports.

## Build

The dev shell from `flake.nix` provides the Rust toolchains, `bpf-linker`,
`cargo-zigbuild` and `zig`:

```sh
nix develop -c cargo xtask dist --target x86_64-unknown-linux-musl
```

This writes a static binary to
`target/x86_64-unknown-linux-musl/release/trueroot`. Without `--target` it
builds both targets, x86_64 and ARM64 (aarch64). The ARM64 build has never
been run in a test.

## Install and run (systemd)

Download a release archive, check where it was built, and unpack it in a
directory only root can write to (not `/tmp`): whoever can change the
unpacked files controls what gets installed.

```sh
gh attestation verify trueroot-*.tar.gz --repo jj-scoll/trueroot
sudo tar -C /root -xzf trueroot-*.tar.gz
```

Run `install.sh` as root (`sudo -i`) in the unpacked directory. It checks the
files against the archive's `SHA256SUMS`, installs the binary, the units and
the Sigma rule packs, starts the daemon and waits until it is healthy:

```sh
./install.sh [--expect-tier T2|T1|T0] [--config FILE]
```

`--expect-tier` is the lowest [tier](requirements.md) that counts as healthy.
Without it, that is T1, which cannot block. On an upgrade it is T2 if the
installed version has T2, or had it when it last started since the boot. If
neither is known, the script says so. To accept an upgrade that can no longer
block, pass `--expect-tier T1`.

The script also logs `policy error:` and the error if the daemon reports one.
If the new version refuses a policy that the installed version takes, the
upgrade counts as failed. If both refuse it, the install goes on: repair the
file, as after a reboot no policy is in force. A policy that is in force
without some of its objects never fails an install.

There is one exception: if the new version refuses your own policy because it
does not fit the kernel maps, the new version stays. The script logs the error
and exits 0. The rules from before stay in force until the next reboot, and
after it no policy is in force; until you load a policy that fits,
`trueroot status` exits 1. This can happen to a policy just under the size of
a map, which v0.1.0-rc.3 still loaded. The limits, for what only root can
change, are 4080 files, 1008 directories, 496 names of files that do not exist
(fewer if the policy uses `suffixes`) and 1022 classes with rules. So test your
policy before you upgrade, as root, with the binary in the unpacked directory:

```sh
./trueroot policy check /var/lib/trueroot/policy/active.toml
```

For a server, use the profile in the archive. It turns on Sigma detection,
file integrity, the antivirus and the forward feed, and blocks nothing; its
comments explain each value:

```sh
./install.sh --config profiles/server.toml
```

The packs go to `/etc/trueroot/sigma/<pack>/` with any config; without
`sigma_rules_dir` they are not read. Each run replaces the shipped packs as a
whole, so changes made inside them are lost (the script logs which packs were
edited) and a deleted one comes back. Put your own rules at the top of
`/etc/trueroot/sigma`, or in a pack of your own: the script does not touch
those. It knows a shipped pack by the file `installed-by-trueroot` in it, whose
first line is the pack's name; a pack without it, or with another name in it,
is yours. Copying a pack over a shipped one with `cp -r` leaves that file in
place, so the result still counts as shipped and the next run replaces it:
delete the shipped one first. If an archive has a pack with the name of one of
yours, yours is moved to `/etc/trueroot/sigma.replaced/` and the script logs
the path. The daemon does not load it from there: rename it and move it back to
use it again. Only `uninstall.sh --purge` deletes it.

If the daemon does not get healthy, it puts the previous version back, with
its packs and any pack of yours that this upgrade moved, or removes a first
install. Until the previous version has loaded its programs there can be a time
without enforcement: see "An upgrade to a version that does not get healthy" in
the [known limits](limitations.md). If the disk is too full to put a shipped
pack or a unit file back, the previous binary still goes back and is started,
and the script says so and exits 3: make space and run it again. It never overwrites
`/etc/trueroot/config.toml`. Run it again from a newer archive to upgrade. If
a run is killed or the host loses power, run it again: until then the new
version may be in place without having passed the check. The result is also in
`journalctl -t trueroot-install`. `uninstall.sh` (also kept at
`/var/lib/trueroot-install/uninstall.sh`) removes trueroot but keeps
`/etc/trueroot` (config and rules) and its event data; `--purge` deletes
those too. The aarch64 archive is untested.

A policy's `except_openers` do not count for a process that loaded a library
or other code from a file that not only root can write. What a change of
version does to that:

- **Up from 0.1.0-rc.3 or 0.1.0-rc.4**: once, after this upgrade, a program
  that was already running has no exception until it is started again, whatever
  it loaded. In enforce mode it is denied what the exception allowed; in audit
  mode there are more alerts. End your agent sessions, and `ssh-agent`,
  `gpg-agent` and the like, and start them again. What a running shell starts
  after the upgrade is not affected. The daemon's log has the number of
  programs in a WARN line that begins with `no opener exception counts for`.
- **Back to one of them**, by hand or because the script put it back: these
  versions keep that knowledge in another form and start without it. An
  exception that did not count for a running process counts again. Start such
  programs again here too.

By hand, from a source build: the units in `packaging/systemd/` expect the
binary at `/usr/local/bin/trueroot`. The daemon unit must sit at exactly
`/etc/systemd/system/trueroot.service`, because self-protection expects it
there. Do not leave out `trueroot.slice`: without it the daemon runs, but the
kernel keeps no memory for it when the host runs out. The file in
`init.scope.d` is for systemd itself: see
[Memory for systemd](#memory-for-systemd).

```sh
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/trueroot /usr/local/bin/trueroot
sudo install -m 0644 packaging/systemd/trueroot.service \
  packaging/systemd/trueroot.slice \
  packaging/systemd/trueroot-watchdog.service \
  packaging/systemd/trueroot-watchdog.timer /etc/systemd/system/
sudo install -D -m 0644 packaging/systemd/init.scope.d/10-trueroot.conf \
  /etc/systemd/system/init.scope.d/10-trueroot.conf
sudo systemctl daemon-reload
sudo systemctl enable --now trueroot.service trueroot-watchdog.timer
```

Every 10 seconds the watchdog unpins trueroot's BPF links if the daemon is
dead and its heartbeat stale, so the host fails open. It also reports a
daemon that is alive but frozen, and gets it running again
([failure table](failure-table.md)). While the memory of the host is full, do
not count on a warning from it: it needs memory too ("A host that runs out of
memory" in the [known limits](limitations.md#self-protection)). No file under
`/etc/trueroot` is required: without one the daemon uses its built-in
config, tag catalogue and policy. Read [Off by default](#off-by-default) to
see what that leaves out.

On NixOS, use the flake's module:

```nix
imports = [ trueroot.nixosModules.default ];
services.trueroot.enable = true;
```

It writes `services.trueroot.settings` to `/etc/trueroot/config.toml`.

### Memory for systemd

When a daemon ends while the host's memory is full, systemd (PID 1) has to start
the next one, and it does not get on if the kernel takes its own memory away. So
the script writes `/etc/systemd/system/init.scope.d/10-trueroot.conf` with
`MemoryMin=64M`: the kernel then leaves up to 64 MB of what PID 1 uses alone. The
setting holds for PID 1 only, needs no reboot, and `uninstall.sh` removes it
("A host that runs out of memory" in the
[known limits](limitations.md#self-protection)).

To switch it off, write a file of your own beside it:

```sh
printf '[Scope]\nMemoryMin=0\n' | sudo tee /etc/systemd/system/init.scope.d/override.conf
sudo systemctl daemon-reload
systemctl show -p MemoryMin init.scope
```

The last command must say `MemoryMin=0`. Your file wins over the one of trueroot,
and no upgrade or uninstall touches it. Do not change or delete
`10-trueroot.conf` instead: the next upgrade writes it again.
`systemctl set-property init.scope` works too, but only until the next reboot,
and `systemctl edit init.scope` does not work, because systemd has no file for
this unit. On NixOS set:

```nix
systemd.units."init.scope" = {
  overrideStrategy = "asDropin";
  text = "[Scope]\nMemoryMin=0\n";
};
```

### Upgrade from v0.1.0-rc.6 to v0.1.0-rc.7

rc.7 repairs faults of the scanner; its release notes say whom they
concern. From rc.5 or rc.4 you can upgrade directly: do the steps of the next
section with the rc.7 archive.

1. Download, verify and unpack the rc.7 archive as above.
2. Run `./install.sh --expect-tier T2` on a host that must block, and
   `./install.sh` on any other.
3. Run `trueroot status`. The line `policy: generation ...` must end in
   `last error: none`, or in an error with `applied with`.
4. Run `systemctl is-active trueroot-watchdog.timer`. It must say `active`.
5. If you had set `av_mode = "audit"` because of the first fault, set it back in
   `/etc/trueroot/config.toml` and run `sudo systemctl restart trueroot`.

`scanner.quarantine.failed` can now rise where it did not before: when the name
of a scanned file holds another file by then, that file stays, and if the scanned
file still has a name elsewhere, the event `av_quarantine` says so. Do not
delete the file at the path in this event because of it: that is the one that
stayed. The hash is that of the scanned file.

Below T2, a matching program that cannot be removed is now ended each time it
starts, if `av_mode = "enforce"` and `enforce_enabled = true` are set.

### Upgrade from v0.1.0-rc.5 to v0.1.0-rc.6

1. Check that trueroot runs on the host itself. In a container or a system
   container (LXC, systemd-nspawn) with process numbers of its own rc.6 refuses
   to start ([requirements](requirements.md#where-the-daemon-runs)).
2. Download, verify and unpack the rc.6 archive as above.
3. If the host has a policy of its own, test it as root with the rc.6 binary
   from the unpacked directory:

   ```sh
   ./trueroot policy check /var/lib/trueroot/policy/active.toml
   ```

4. If you changed the unit yourself, check your drop-in with
   `systemctl cat trueroot.service`. A `MemoryMax=` of your own below 144 MiB
   can keep rc.6 from starting: measured on Ubuntu 26.04 with 4 CPUs, where 128
   and 136 MiB failed in all eight starts and 144 MiB worked; other hosts can
   need more, and the shipped 1 GiB is not affected. A `SystemCallFilter=` of
   your own has to allow `mlock2` ("The daemon's program stays in memory" in the
   [known limits](limitations.md#self-protection)).
5. Run `./install.sh --expect-tier T2` on a host that must block.
6. Run `trueroot status`. The line `policy: generation ...` must end in
   `last error: none`, or in an error with `applied with`: then the policy is in
   force without what it names.
7. Run `systemctl is-active trueroot-watchdog.timer`. It must say `active`.
8. If you watch the counter `scanner.quarantine.failed`, watch
   `scanner.quarantine.unsettled` too. rc.6 counts a quarantine there, and not
   in `failed`, when the only problem is that the search for processes that have
   the file ran out of time. The file is quarantined all the same
   ([which processes](limitations.md#which-processes-a-quarantine-kills)).
9. If a script reads the exit code of `trueroot plan`, expect 1 in some cases
   where rc.5 gave 0 (below).

What is new:

- **The kernel keeps up to 64 MB of memory for systemd (PID 1)**, so that it can
  start the next daemon while the host's memory is full. The script writes
  `/etc/systemd/system/init.scope.d/10-trueroot.conf` for this. To switch it
  off see [Memory for systemd](#memory-for-systemd).
- **A failed upgrade is undone sooner.** A new version that crashes at its start
  gets 10 s instead of 60 s, so that the previous one is normally back before
  enforcement ends. One that runs without its BPF programs (tier Tx) is undone
  at once, and the script shows what that version said. A first install still
  has 60 s. There can be a time without enforcement all the same: see "An
  upgrade to a version that does not get healthy" in the
  [known limits](limitations.md#self-protection).
- **Another user of the host can no longer hold up a daemon that runs.** Events
  still come, and in our tests a stop gets through if the daemon has a procfs of
  its own. A start can still be held up before the daemon's program runs ([known limits](limitations.md#self-protection)).
- **The scanner gives up on a file or directory that does not answer.** It
  counts that in `scanner.unscanned.timeout`, with an `av_skip` event for the
  path. A stop waits for the scanner for 15 s at most
  ([known limits](limitations.md#antivirus)).
- **A quarantine looks again for processes that have the file** until nothing
  new turns up. One such search lasts 2 s at most. So it also finds programs
  that start meanwhile, but not always.
- **Self-protection also covers resource limits.** At T2 an agent cannot set one
  on the daemon or on what the daemon starts. The event names the hook
  `task_setrlimit`.
- **At T2 more events name the program that a tag comes from** (`tag_origin`),
  also when the kernel did not report the start of that program.
- **The event store keeps older days beside a large file of today.** When
  today's file alone is over the limit, for example after you lowered
  `store_max_bytes`, rc.5 deleted all older days and gained no room. rc.6 keeps
  those that fit ([event store](limitations.md#event-store)).
- **`trueroot plan` finds more gaps in its evidence**, and then exits 1: a file
  excluded from a class that has a second name in a guarded directory, two
  excluded files with the same inode number on two file systems, and, for most
  patterns, a directory that can be listed but not searched
  ([known limits](limitations.md#plan-replay)).
- **After a crash the next daemon says so**, also when a daemon before it was
  killed. `trueroot status` has the line `after a crash` until that daemon ends;
  its exit code does not change. The first coverage event has `after_crash` and
  reads `degraded`. `trueroot plan` exits 1 as long as that event is in its
  window, which is 7 days without `--since`. An ordinary stop, restart or
  upgrade does not cause this, but a daemon that is stopped before its first
  event leaves it to the next one to say
  ([what can be lost](limitations.md#what-a-daemon-loses-when-it-crashes)).
- **`trueroot status` and the journal say when the daemon's queue was full** and
  how many records and alerts were lost
  ([alerts under load](limitations.md#alerts-under-load)). Before, only
  `status.json` and the coverage events had it.
- **At its own memory limit the daemon is ended at once and started again**, or
  with swap as soon as that is full. On some systems rc.5 could stand still
  first. For this, about 16 MiB of the program stay in memory. If the kernel
  refuses that, the journal of `trueroot.service` says
  `the program is not locked in memory`. For a unit that you changed yourself
  see step 4.
- **`trueroot status` also exits 1 when a directory that the policy names files
  in did not answer while the policy was loaded.** `policy.last_error` names the
  first such directory. The first load of a policy after a start takes 35 s at
  most ([known limits](limitations.md#policy)).
- **`trueroot policy apply` waits 15 s for the daemon instead of 5 s**, and says
  `policy still being applied` when the daemon needs longer. The exit code is 1
  as before, but the policy can come into force after that: `trueroot status`
  shows the outcome ([known limits](limitations.md#policy)).

### Go back to the previous version

A failed upgrade is undone by itself. To go back later, install the older
archive over the newer version. Do not uninstall first. The config, the policy
and the event data stay, with the exceptions under "What you lose".

From v0.1.0-rc.7 and v0.1.0-rc.6 this is supported to v0.1.0-rc.4 at the oldest.

From v0.1.0-rc.5 this is supported to v0.1.0-rc.4 only.

#### From v0.1.0-rc.7 to v0.1.0-rc.6

rc.6 has the faults of the scanner that rc.7 repairs. On a host with btrfs
set `av_mode = "audit"` in `/etc/trueroot/config.toml` first; this helps against
the first of them only. Then do steps 2 to 5 of the next section, with rc.6 in
place of rc.5 and rc.7 in place of rc.6.

#### From v0.1.0-rc.6 to v0.1.0-rc.5

Do this if rc.6 causes a problem on your host that rc.5 did not have. It is no
way around rc.6's refusal to start in a container: rc.5 starts there, but guards
another process of the host in its own place
([requirements](requirements.md#where-the-daemon-runs)).

1. While rc.6 still runs, look at `trueroot status`. If it says that a directory
   `did not answer in time`, or `no answer from` one, first end what keeps it
   from answering. rc.5 loads the policy without a time limit: if the policy
   leads to such a directory, the install can fail, and there can be a time
   without enforcement.
2. Download the rc.5 archive, check where it was built, and unpack it:

   ```sh
   name=trueroot-0.1.0-rc.5-x86_64-unknown-linux-musl
   url=https://github.com/jj-scoll/trueroot/releases/download/v0.1.0-rc.5
   curl -fLO "$url/$name.tar.gz"
   gh attestation verify "$name.tar.gz" --repo jj-scoll/trueroot &&
     sudo tar -C /root -xzf "$name.tar.gz"
   ```

3. If the host has a policy of its own, test it as root with the rc.5 binary
   from the unpacked directory:

   ```sh
   ./trueroot policy check /var/lib/trueroot/policy/active.toml
   ```

4. Run rc.5's `./install.sh --expect-tier T2` on a host that must block. It
   checks the files against the archive's `SHA256SUMS`, and puts rc.6 back if
   rc.5 does not get healthy. Until rc.6 is back there can be a time without
   enforcement.
5. Check the result:
   - `trueroot --version` says `0.1.0-rc.5`.
   - The `policy:` line of `trueroot status` ends in `last error: none`, or in
     an error with `applied with`: then the policy is in force without what it
     names.
   - On a host that must block, `trueroot status` exits 0 and says `tier: T2`,
     `enforcement: armed` and `self-protection: enforce`.
   - `systemctl is-active trueroot-watchdog.timer` says `active`.

No reboot is needed. Processes keep their tags. If a failed upgrade put rc.5
back, do step 5. The script then also asks for a reboot; that is for a host
where it put rc.3 back. Another request, to restart the host once because other
users could list directories of the daemon, comes from before and stays until
you do that.

The config, the policy, your rules, the event data, the quarantine and the file
integrity baseline stay, and rc.5 can read them. rc.6 has no configuration key
and no policy setting that rc.5 does not know.

What you lose:

- What the list "What is new" above has. So an agent can set resource limits on
  the daemon again, and a file or directory that does not answer can hold up the
  scanner, the load of a policy, and a start or stop of the daemon.
- **Older event data, if today's file alone is over the limit of the event
  store.** rc.6 keeps the older days that fit beside it. rc.5 deletes them as
  soon as it runs, so also if the install then fails and puts rc.6 back. It does
  the same if an older file is over the limit by itself and cannot be deleted
  (from the code, not tested). If you need the older days, copy them from
  `/var/lib/trueroot/store` before step 4.
- The mark of a crash. rc.5 does not know the one that rc.6 left in the events:
  `trueroot coverage` says `degraded` without the reason, and `trueroot plan`
  can call its evidence complete although a crash is in its window. After the
  next upgrade rc.6 finds it again. A crash of rc.6 after which only rc.5 starts
  gets no mark at all.
- The counter `scanner.quarantine.unsettled`.

If a helper process of rc.6 waits for a directory at that moment, it stays until
the directory answers, and then ends. If it was to remove a file that is already
in the quarantine, it still does that first. The empty file `/run/trueroot/ran`
stays until the next reboot; rc.5 does not use it.

`/etc/systemd/system/init.scope.d/10-trueroot.conf` stays, also when you
uninstall rc.5 later: rc.5 does not know the file. It goes on keeping up to 64 MB
for systemd and does nothing else. To remove it, delete the file and run
`systemctl daemon-reload`.

To go up again, follow the
[upgrade steps](#upgrade-from-v010-rc5-to-v010-rc6). There is nothing to undo
first.

On NixOS, do step 1, set the URL of the flake input to
`github:jj-scoll/trueroot/v0.1.0-rc.5`, switch, and do step 5. Nothing puts rc.6
back there by itself.

#### From v0.1.0-rc.5 to v0.1.0-rc.4

1. Download, verify and unpack the rc.4 archive as above.
2. If the host has imported antivirus rules, look at `sudo trueroot status`.
   Put the rule sets it names right before you go on
   ([rule files](#antivirus-rule-files)). With `RULE FILES MISSING` rc.4's
   scanner does not start, and rc.4's `install.sh` refuses the host and puts
   rc.5 back. rc.4 does not see `RULE FILES DAMAGED`: it scans with whatever the
   file holds.
3. If the host has a policy of its own, test it as root with the rc.4 binary
   from the unpacked directory:

   ```sh
   ./trueroot policy check /var/lib/trueroot/policy/active.toml
   ```

4. Run rc.4's `./install.sh --expect-tier T2` on a host that must block.
5. Run `trueroot status`. The `policy:` line must end in `last error: none`, or
   in an error with `applied with`: then the policy is in force without what it
   names.
6. End and start again the programs in `except_openers` that run for long, such
   as `ssh-agent`: rc.4 does not know which of them loaded a file that not only
   root can write ([Install and run](#install-and-run-systemd)).

`/etc/systemd/system/trueroot.slice` stays, also when you uninstall rc.4 later:
rc.4 does not know the file. It does nothing there, because rc.4's service is
not in that slice. To remove it, run `systemctl stop trueroot.slice`, delete
the file, and run `systemctl daemon-reload`.

No reboot is needed. Processes keep their tags. If a failed upgrade put rc.4
back, do steps 5 and 6. The script then also asks for a reboot; that is for a
host where it put rc.3 back.

#### From v0.1.0-rc.5 to v0.1.0-rc.3

Do not install rc.3 over rc.5. Its `install.sh` does that without a warning and
reports it as healthy. But with the `server` profile on Fedora, Ubuntu and
Debian 13 a tagged process can then reach one of rc.3's own BPF links, and after
the next restart of the daemon all its programs and links, until the host
reboots. `trueroot status` still says `enforce`
([self-protection](limitations.md#self-protection)). Use one of these ways:

- Go back to rc.4 first, as above, and from there to rc.3, as below, with the
  reboot.
- Or run rc.5's `./uninstall.sh --keep-lsm`, and then rc.3's `./install.sh`.
  Config, policy and event data stay. Without `--keep-lsm` the script also
  removes the boot parameter that `trueroot enable-bpf-lsm` added, and after the
  next reboot the host can no longer block. In between nothing is recorded or
  blocked, and no running process keeps its tags: end your agent sessions first
  and start them again afterwards. Test the policy before, as in the next
  section.

If a failed upgrade from rc.3 put rc.3 back, check the policy and reboot, as the
script says.

#### From v0.1.0-rc.4 to v0.1.0-rc.3

Check the policy before you reboot. rc.4 loads some policies that rc.3
refuses. The rules from before then stay in force only until the reboot. After
it no policy is in force, and rc.3's `trueroot status` still exits 0.

1. Download, verify and unpack the rc.3 archive as above.
2. While rc.4 still runs, read the `policy:` line of `trueroot status`. If it
   says `applied with objects left out`, look for these, which rc.3 refuses:
   - More files, directories or names than a kernel map holds. This can also
     be the shipped policy, on a host with many homes. Make the policy smaller.
   - A name of more than 31 bytes, of a file that does not exist. Take it out.
   - An `untagged_paths` entry that its class does not cover, or that another
     rule names too. Take it out.

   Make the change in a copy and load that with `trueroot policy apply`, until
   the line names none of these.
3. If the host has a policy of its own, test it as root with the rc.3 binary
   from the unpacked directory:

   ```sh
   ./trueroot policy check /var/lib/trueroot/policy/active.toml
   ```

   This finds the last two kinds. It says nothing about a policy that is too
   large for the maps: only step 2 and step 5 show that.
4. Run rc.3's `./install.sh --expect-tier T2` on a host that must block. Without
   the option, rc.3's script also accepts T1.
5. Run `trueroot status` before the reboot; rc.3's script does not check the
   policy. The `policy:` line must end in `last error: none`, or in an error
   with `applied with excluded objects`: then the policy is in force without the
   objects it names. With any other error, load a corrected policy with
   `trueroot policy apply` first.
6. Reboot, and look at the `policy:` line again. Until the reboot, some or all
   of rc.3's own BPF programs and links can be without protection
   ([self-protection](limitations.md#self-protection)).

If a failed upgrade to rc.4 put rc.3 back, do steps 5 and 6 as well. The
script of rc.4 does not ask for the reboot.

#### From v0.1.0-rc.3 to v0.1.0-rc.2

1. Download, verify and unpack the rc.2 archive as above.
2. If the host has a policy of its own, test it as root with the rc.2 binary
   from the unpacked directory:

   ```sh
   ./trueroot policy check /var/lib/trueroot/policy/active.toml
   ```

   rc.2 refuses `names` that start with `/`, such as `/enforce`. Take them out
   of a copy, test the copy the same way, and load it with
   `trueroot policy apply` while rc.3 still runs. Without this step rc.2
   starts, but after a reboot no policy is in force.
3. Run rc.2's `./install.sh --expect-tier T2` on a host that must block. Without
   the option, rc.2's script also accepts T1.
4. Run `trueroot status`; rc.2's script does not check the policy. The
   `policy:` line must end in `last error: none`, or in an error with
   `applied with excluded objects`: then the policy is in force without the
   objects it names.

What you lose:

- The fixes and the kernel setting rules of rc.3.
- Part of the daemon's own protection: rc.2 does not guard its run directory,
  its event feeds or its cgroup, and does not refuse signals that the kernel
  sends it for a file. Its watchdog does not thaw a frozen cgroup.
- rc.2 cannot read stored events with `lineage.effective: "excepted"`:
  `trueroot explain` fails on them, and `trueroot plan` calls its evidence
  incomplete while they are in its window.
- The network counters in `trueroot status` start again at 0.
- Alerts that rc.3 had not yet read from its second ring buffer are not read.
- A file that rc.3 quarantined and whose path is not valid UTF-8 is restored
  under a changed name. Restore it before you go back.

## Commands

Every subcommand of `trueroot --help`. Run `trueroot <command> --help` for
options and exit codes.

| Command | What it does |
|---|---|
| `daemon` | Run the agent in the foreground (systemd runs this) |
| `watchdog` | Unpin trueroot's links if the daemon is dead and its heartbeat stale; report and resume a frozen daemon |
| `status` | Show the running daemon's tier and counters |
| `coverage` | Show the latest coverage report from the event store |
| `explain` | Explain one event: its rule, lineage chain and tags |
| `bundle` | Collect a support and triage bundle, also when the daemon is dead |
| `plan` | Replay recorded policy matches against a policy and list what it would have denied |
| `policy` | Validate (`check`) or load (`apply`) a policy file |
| `enforce` | Boot assessment of enforcement; `rearm` clears the observe-only latch |
| `enable-bpf-lsm` | Add `bpf` to the kernel's LSM list (Ubuntu GRUB only; dry run unless `--apply`) |
| `sigma` | Check a directory of Sigma rules |
| `sigs` | List, import or remove antivirus (YARA) rule files |
| `quarantine` | List, add, restore or purge quarantined files |
| `fim` | File integrity: findings, the watch set and the baseline |
| `kill-lineage` | Kill every process of an agent session (dry run by default) |
| `freeze` / `thaw` | Planned: freeze, or thaw, every process of an agent session |
| `isolate` | Planned: isolate the host from the network, renew the isolation or release it |

`sudo trueroot status` exits 0 when the daemon is healthy at T2 and 3 when it
is not running. It exits 1 below T2, with a stale heartbeat, or when a part
that is turned on is not working: the event pipeline, a feed, the Sigma rules
or the antivirus scanner, which also counts as not working while the file of an
imported rule set is [missing or damaged](#antivirus-rule-files), or when ten
rounds of the exec canary in a row did not come back. It exits 1 while a
directory that the tag catalogue is looked up in [does not
answer](limitations.md#agent-identity), or one that the policy names files in
did not when the policy was loaded. It also exits 1 when the
policy asked for last was rejected, so that it is not in force; a policy in
force without some of its objects is only a warning. A stock Ubuntu 24.04 host
starts at T1, so `status` exits 1 there until you [turn on
BPF-LSM](requirements.md). It exits 70 when the status file cannot be read and
77 when you lack permission to read it. While the memory of the host is full,
the answer can take more than a minute. If a check of your own gets no answer,
treat that as an alarm. It still exits 0 when self-protection
is only [`partial`](limitations.md#self-protection), and when it says `after a
crash`: a daemon before this one was killed or crashed, and [events can be
missing](limitations.md#what-a-daemon-loses-when-it-crashes). So it does when
its last line begins with `LOST`: under load the daemon has dropped that many
[records or alerts](limitations.md#alerts-under-load) since it started, and
its journal says when.

### Antivirus rule files

`trueroot sigs add` copies a rule file into `/var/lib/trueroot/sigs` and
records its sha256. Change a rule set by importing it again, not by editing
the copy. `trueroot status` and `trueroot sigs list` name a set whose file is
gone (`MISSING`) or does not hold what was imported (`DAMAGED`). Files are
scanned without it until one of these commands, as root, puts it right:

| Situation | Command |
|---|---|
| You have the original | `trueroot sigs add --licence <SPDX id> <file>` |
| You edited the copy and want to keep that | `trueroot sigs add --licence <SPDX id> /var/lib/trueroot/sigs/<name>.yar` |
| You do not need the set | `trueroot sigs remove <name>` |

After `trueroot sigs remove`, a file that the set had flagged and that is
still there (the quarantine failed, or it has another hard link) stays denied
until a scan finds it clean. In a watched directory (`av_watch_dirs`) that
happens by itself. A library elsewhere is not scanned again, and programs that
load it keep failing. Run `sudo touch <library>`: the denial is tied to the
file's change time and ends with it.

Read the file before you use the second command of the table: it accepts what is
there.

If `manifest.json` in that directory is gone or unreadable, trueroot goes by its
copy, `/var/lib/trueroot/sigs.json`. Without the copy every rule file counts as
damaged, because nothing tells what it should hold. With no rule file either,
an unreadable manifest is itself named as the missing set: import what the host
should have, then run `trueroot sigs remove manifest.json`.

### Response commands

Of these commands, only `kill-lineage` can act today. `response_enabled` is
`false` by default. `quarantine` is separate and does not depend on it.

| Command | `response_enabled = false` | `response_enabled = true` |
|---|---|---|
| `kill-lineage` | Dry run: lists the session's processes | Kills them (`--dry-run` only lists them) |
| `freeze` | Dry run: lists the session's processes | Refused (`--dry-run` still lists them) |
| `thaw` | Dry run: lists the session's processes | Refused |
| `isolate` | Dry run: changes nothing | Refused (`--dry-run` still changes nothing) |
| `isolate --renew`, `isolate --release` | Dry run: changes nothing | Refused |

Where the table says refused, the command prints `not implemented in this
build` and exits 1. A dry run exits 0 and prints `completed (audit)`. For
`isolate`, that does not mean the host is isolated.

Every response command, dry run or not, is also refused when trueroot has no
sensor loaded (tier Tx), or when it is run from a process that carries a tag.
An unknown session, or a kill that does not finish, also exits 1, with its own
message.

## Explain an event

`trueroot explain <event-id>` prints the rule an event matched and the chain
of processes behind it, from the root down to the process itself. This is
the unedited output for one event in the Ubuntu 24.04 VM test in CI.
`lt-agent` is the test's stand-in for an agent binary and the file is the
test's canary. Step 7 is where the `AGENT` tag was set; `cat` in step 8
inherited it.

```console
$ sudo trueroot explain 01a27d36-8e03-7309-b23a-2c5acc3a9518
Event
  id:       01a27d36-8e03-7309-b23a-2c5acc3a9518
  time:     2026-12-16T04:57:37.027725384Z
  action:   policy_match
  outcome:  success

Rule
  id:       audit.canary
  name:     audit.canary
  class:    trueroot-canary
  mode:     audit (effective: audit)
  reason:   audit by rule audit.canary on class trueroot-canary; mode audit
  hook:     file_open
  file:     /var/lib/trueroot/canary
  directory: /var/lib/trueroot

Lineage chain (root to self)
  1. 79349b71-1-130000000  (process not in store)
  2. 79349b71-1110-16660000000  (process not in store)
  3. 79349b71-1111-16670000000  (process not in store)
  4. 79349b71-1203-16910000000  (process not in store)
  5. 79349b71-1208-17000000000  (process not in store)
  6. 79349b71-1212-17020000000  (process not in store)
  7. 79349b71-1480-57904947384  /usr/local/bin/lt-agent  /usr/local/bin/lt-agent -c cat /var/lib/trueroot/canary >/dev/null; exit $?
       +AGENT: exe match, catalogue lt-agent
  8. 79349b71-1481-57906120598  /usr/bin/cat  cat /var/lib/trueroot/canary

Tags
  AGENT
```

A file guarded by name in any directory, such as a git hook, has a bare name
in `file:`. An `fs directory:` line then says where it is on its filesystem
(`u/api/.git/hooks (from the root of its filesystem)`), or marks the path as
cut. See `lineage.fs_directory` in [limitations.md](limitations.md).

## Collect a support bundle

For a bug report, or a first look at a suspicious host:

```sh
sudo trueroot bundle --since 4h
```

This creates `trueroot-bundle-<UTC time>.tar.gz` in the current directory
(`--output` names another file), readable by root only. It sends nothing and
works when the daemon is dead or hung. The archive holds the daemon's status
and latest coverage report, probe results, the effective config, which policy
is loaded, trueroot's programs and pins, processes with their lineage tags,
listening and established sockets with their owners, enabled units and timers,
and the journal lines and alerts of the window (`--since`, default 24h).
`manifest.json` gives each section's status: `ok`, `incomplete` (cut to its
size limit, or a note says what could not be read), `failed` or `timeout`. The
exit code is 0 when all are `ok` and 1 otherwise. Two things are shortened in
place and do not count as incomplete: a command line over 2 KiB ends in
`[cut]`, and a socket lists 16 owners and the number of others.

Collecting takes at most 20 s; compressing and writing the archive come on
top. When writing fails, the file stays, empty: remove it before you use the
same `--output` again, because an existing file is never replaced.

**Look through a bundle before you share it.** The environment of a process is
never read, but variables set on a command line are part of it. Passwords,
tokens and keys are replaced with `[REDACTED]` where they look like one, but
that is pattern matching and can miss a secret. It can also hide too much: in
a journal line such as `password=x and more`, the words after the value go
too, and a list or quoted text under a secret name that has no end hides up to
100 lines of the same journal entry; the section is `incomplete` only when it
reaches that limit. When masking arguments takes too long, the remaining
processes are listed with `"args": null`, and a note says from which pid on. The host's name (in the alerts), host paths, user ids, addresses and
command lines are in there as they are.

Run it from an ordinary root shell. From an agent's session, self-protection
reports the reads of the daemon's `/proc` entries, and refuses them when it
enforces. Sockets are those of the host's network namespace, not of
containers.

## Where events land

| What | Default path | Retention |
|---|---|---|
| ECS JSON lines | `/var/log/trueroot/ecs/events-YYYY-MM-DD.N.jsonl` | 3 days, 512 MiB cap, 64 MiB chunks |
| SQLite event store | `/var/lib/trueroot/store/events-YYYY-MM-DD.db` | 30 days or 2 GiB, whichever comes first; the limit covers today's file too ([what is lost at the limit](limitations.md#event-store)) |
| Daemon status | `/run/trueroot/status.json` | rewritten every heartbeat; `trueroot status` says `NOT CURRENT` when it is older than 10 s |

Each line in the ECS feed is one event. Process events carry `lineage.tags`,
and policy matches carry `rule.id`:

```sh
sudo sh -c 'cat /var/log/trueroot/ecs/events-*.jsonl' \
  | jq -c 'select(.rule) | {id: .event.id, action: .event.action, rule: .rule.id, tags: .lineage.tags}'
```

The ECS feed is rate-limited and lossy by design. The SQLite store keeps what
the feed drops. See [docs/limitations.md](limitations.md#ecs-feed).

## Configuration

The daemon reads `/etc/trueroot/config.toml` (override with
`trueroot daemon --config <path>`). Every key is optional and unknown keys
are ignored. The key defaults are in `crates/trueroot/src/config.rs`.
[docs/config.md](config.md) covers the timing keys, their units and
their clamps.

### Off by default

With no config file, trueroot tags processes, records program starts and
network connections, and checks tagged processes against the shipped policy.
These parts stay off until you set their key:

| Part | Key that turns it on | Limits |
|---|---|---|
| File integrity | `fim_enabled = true` | [limitations](limitations.md#file-integrity) |
| Antivirus | `av_enabled = true` | [limitations](limitations.md#antivirus) |
| Sigma rules, and the web burst alert | `sigma_rules_dir = "<directory>"` | [limitations](limitations.md#detection-and-forward-feed) |
| Alert and coverage feed for a log shipper, tested with Wazuh 5.0.0; 4.x loses lines | `forward_dir = "<directory>"` | [limitations](limitations.md#detection-and-forward-feed) |
| Blocking by policy rules | `enforce_enabled = true`, and more | [policy](policy.md) |
| Self-protection refusals | `enforce_enabled = true` (T2 only), whatever mode the rules have | [limitations](limitations.md#self-protection) |
| `kill-lineage` | `response_enabled = true` | [limitations](limitations.md#response-kill-lineage) |

The shipped policy covers processes started by an AI agent, a package install
or a web server. Someone who logs in over SSH has none of those tags. Their
commands and connections are recorded, but no policy rule raises an alert,
unless they start something that gets a tag, such as `npm install`.
