# Known limitations

What trueroot's lineage tagging does not see, and why. Each entry is a
deliberate trade-off of the Phase 1 design, not a bug. The tag catalogue is
`crates/trueroot/assets/catalogue.toml`.

## Agent identity

- **Rename evasion (spec G1).**
  A renamed copy of an agent binary is not tagged AGENT.
  The catalogue matches executables by (device, inode) of the
  files its names resolve to; there is no content hashing in v1, so
  `cp ~/.local/bin/claude /tmp/x && /tmp/x` runs untagged. Tags are a union
  and inherited, so code that arrived through an install script stays
  `PKG_INSTALL`/`ORPHAN_OF` whatever it renames.
- **Hard links share the inode, so they are tagged.** A hard link to a
  catalogued file, under any name and in any directory on the same
  filesystem, is the same inode and is tagged like the original.
- **Relative-path argv is unmatchable.** For interpreters (`node`, `bun`,
  `deno`, `python`) the catalogue matches the script argument exactly as
  typed. `node ./cli.js` or `python agent.py` never match an absolute
  catalogue value; only the shebang (`scripts`/`exe`) path and absolute
  arguments are seen. Values over 126 bytes (unsafe flags over 48, gate
  subcommands over 122) are reported as unmatchable, and an argv token is
  measured as typed, before any npm `@version` is stripped. Each limit
  except the flag one is the kernel key's buffer minus two bytes: the NUL,
  and one more so that a fixed-size kernel read that fills the buffer
  always means "truncated". Flags are read into larger buffers first, so
  their limit is set on its own.
- **Up to 30 s before a newly installed path is tagged on non-NixOS hosts.**
  The daemon re-resolves the catalogue at start, on SIGHUP and every 30 s.
  On NixOS the trueroot module reloads the service (SIGHUP) on every
  switch that changes the system path, the catalogue or the policy; elsewhere a freshly installed or upgraded agent runs untagged until the
  next pass, unless the package manager's hook sends SIGHUP.
- **One user can over-tag shared system binaries for every user.**
  `~/.local/bin/claude -> /usr/bin/bash` tags bash's inode AGENT, and a tag
  is per inode, so on a multi-user host every user's bash runs AGENT-tagged
  (no FIM auto-accept, and credential rules for agents apply to it). AGENT
  and PKG_INSTALL only restrict, so this over-tags rather than grants. Three
  limits bound it:
  - Root-controlled lookups are resolved first, and a lookup through a
    user-writable path never replaces or merges into a row a root-controlled
    lookup made: a user's symlink cannot strip PKG_MANAGER from dpkg or give
    an interpreter class to a catalogued binary.
  - A lookup through a `home/*` search path that resolves outside that home
    is dropped unless its target is root-controlled, so one user cannot tag
    another user's files. Root-controlled targets (`/usr/bin/bash`, store
    paths) are still reachable, which is the over-tag above.
  - PKG_MANAGER, which relaxes policy, is only granted to files whose lookup
    path and target are root-controlled (`~/.nix-profile/bin/dpkg` is
    rejected even though its target is a root-owned store path).
- **An agent is found only where the catalogue looks.** For root and for
  each user under `/home` that is `~/.local/bin`, the npm, Nix, bun, pnpm
  and opencode directories, and the per-version Node directories of nvm,
  fnm, volta, mise and asdf in their default locations. An agent under a
  custom `NVM_DIR`, `PNPM_HOME` or npm prefix, installed by mise as its own
  tool, or in a home outside `/home` runs untagged until its directory is
  added to `search_paths`.
- **Files in root's home never get PKG_MANAGER.** They are root-controlled,
  but a global npm install run by root can create one named `dpkg`, and no
  system package manager lives there.
- **Agents that share a name with another tool are tagged only where the
  file is unmistakable.** `copilot` is also the AWS Copilot CLI, `goose` a
  database migration tool, `grok` a log-pattern tool and `hermes` a
  JavaScript engine. GitHub Copilot is found by its npm package, Grok and
  Hermes by their installers' own directories, and goose only as
  `npx @aaif/goose` or `goose-tui`. **Untagged: GitHub Copilot and goose
  from their native installers (`~/.local/bin`, `/usr/local/bin`), Copilot
  installed with `pnpm add -g` or `bun add -g`, and Grok installed with
  `npm install -g`** (its command is then a file inside the npm package, not
  the one in `~/.grok/bin`).
  The older `q` entry does match by name, so the `q` text-query tool that
  Debian and Ubuntu package as `python3-q-text-as-data` is tagged AGENT.
- **The catalogue has limits, so that one user cannot fill or stall it.** The
  `*`s of one path below a home read at most 1,024 directory entries and give
  at most 128 directories. One home gets at most 256 files and 2 seconds of
  each refresh. All files together are at most 2,048 (half the kernel map,
  because a refresh adds new rows before it removes old ones); root-controlled
  files are added first. Past a limit the rest are left out with a
  `catalogue:` warning, so agents in a home on very slow storage can be
  missed. The time limit is per home: several users can each use theirs.
- **A directory that does not answer is left out, and `status` says so.** A
  lookup in a home, or in another directory, can take very long. The daemon
  therefore has a process of its own look the catalogue up. A refresh takes 10
  seconds at most, also the one at the start, and uses what answered by then.
  For the rest, `trueroot status` names up to 16 directories, says `NOT
  COMPLETE` and exits 1, and the journal has a warning. It says `maybe others`
  when the refresh ended before it had asked for everything. What was
  catalogued there before stays, also over a restart of the daemon, only not a
  PKG_MANAGER row of an earlier daemon or catalogue file. A program that is new
  there is not tagged until the directory answers. One that already ran at a
  start of the daemon without an answer keeps no tag of its own until it execs
  again; the line about seeding says that.
  - A search path outside the homes that has not answered since the start of the
    daemon, or since the catalogue file changed, can have a file that a user's
    link leads to. Until it answers, the row that a root-controlled file
    already has stays as it is, whatever such a link says. Where there is none,
    as after a boot or where a PKG_MANAGER row was dropped, the link makes one,
    and the search path corrects it later.
  - A daemon leaves at most 32 processes behind that wait like this, and no
    second one for the same directory. With 32 nothing new is looked up, and
    what is catalogued stays. A daemon does not count those of the one before
    it: each start while a directory does not answer can leave one more, and
    they count toward the memory limit of the unit.
  - Every directory without an answer at the end of a refresh waits for the
    same process. One that was only slow is not asked again before the others
    answer, too.
  - Rows that are kept have the entry numbers of the catalogue they were made
    with. When an entry is added or moved in the file meanwhile, the unsafe
    flags that count for those programs can be another entry's.
  - Only `status` and the journal say that a directory stopped answering while
    the daemon was up: no coverage event, and coverage is not `degraded`. One
    without an answer at the start of the daemon makes it `degraded` until the
    next start, also when it answers later.
- **One class per inode.** `bunx` is a symlink to `bun`, so it shares bun's
  inode and is treated as `node`-class; `bunx <pkg>` is not matched by
  package name.
- **On btrfs and bcachefs, (device, inode) is not unique, and a user can
  forge a collision.** The kernel key is the superblock's `s_dev` plus the
  inode number. btrfs and bcachefs number inodes per subvolume, every
  subvolume shares the superblock's `s_dev`, inode numbers are allocated
  sequentially, and an unprivileged user can create subvolumes. So a user
  can create files until one has the key of a catalogued binary, and
  executing it carries that binary's tags. For AGENT and PKG_INSTALL that
  only over-tags the user's own process tree. For PKG_MANAGER it would be a
  grant, so **PKG_MANAGER is refused for any file on btrfs or bcachefs**
  (the reason is logged). On a btrfs root (Fedora Workstation, openSUSE)
  that means rpm and NixOS's `switch-to-configuration` never get
  PKG_MANAGER, and FIM sees every package upgrade as a finding there,
  except of a file whose new content matches an rpm digest (in a set with
  `judge = "truth"`, that is accepted whoever wrote it). For the default
  sets `pam-modules` and `system-bin` that means: with dpkg on btrfs, each
  upgrade of PAM, OpenSSH, sudo, bash and the rest is one finding per
  watched file; with rpm on btrfs it is accepted. The
  real fix, a subvolume id or the inode generation in `InodeKey`, changes
  the kernel contract and is deferred to the plan owner.
- **A freed catalogued inode stays catalogued until the next refresh.**
  When a catalogued file is replaced (a dpkg rename-over upgrade, or
  `nix-collect-garbage` after a switch), its old (device, inode) row stays
  in the kernel map until the next pass, up to 30 s, or for as long as its
  directory does not answer. A file created in that window can reuse the
  inode number and carry the old file's tags.

- **Multicall binaries cannot be PKG_MANAGER.** `nix-daemon` is a symlink
  to the `nix` binary, which every `nix` subcommand shares, so granting its
  inode PKG_MANAGER would grant it to `nix build` and `nix develop` too. Any
  PKG_MANAGER candidate whose target file name differs from the name it was
  found by is rejected, so nix-daemon is not tagged PKG_MANAGER.

- **A terminal on any of 16 ancestors counts as a person present.**
  `AGENT_UNSAFE_LAUNCH` is set when neither the agent's task nor any of its
  16 nearest `real_parent` ancestors has a controlling terminal. A terminal
  nobody sits at counts all the same: `ssh -t` in CI, `script`, a `tmux`
  session left running. `setsid` or `nohup` under an interactive shell is
  not "unattended"; a daemonised launcher, re-parented to PID 1, is. Past
  16 ancestors the walk stops, the launch is treated as unattended and the
  stop is counted (`ancestor_walk_truncated`), not guessed. An ancestor
  whose terminal cannot be read counts as having one. A process that holds
  a console as its controlling terminal counts too: on the NixOS test VM
  the driver's shell holds `/dev/hvc0`, so everything it starts reads as
  interactive; only what systemd starts (parent PID 1) does not.

- **A tagged lineage can ask an untagged process to act for it.**
  Tags follow fork and exec, not requests. `systemd-run --user sh -c …`
  starts a fresh unit under the user's service manager, not a child of
  the caller, so what it runs carries none of the caller's tags. The same
  holds for work handed to a D-Bus service, an IDE's language server or
  `docker.sock`. This defeats every tag, not only a particular rule.
  Closing it is a separate lineage design item (Phase 3 design, §6.4 and
  §14 question 10); until then it is not covered.

- **An agent can plant a script that an untagged cron job, unit or shell
  runs later.** The adversary is code in a tagged lineage at any uid
  (`docs/spec.md:154`); this hands that code to an untagged one. An exec
  keeps the tags it inherited and adds tags only for catalogue hits on the
  script, the executable, an interpreter argument, the file name or a web
  unit (`crates/trueroot-ebpf/src/exec.rs:20-30`), never for who wrote the
  file. So when an agent writes or edits `~/bin/backup.sh`, a repository's
  `scripts/deploy.sh`, or any file an existing crontab line, systemd unit
  or person's shell runs, that later run is untagged, and the file-policy
  walk returns at once for an untagged task
  (`crates/trueroot-ebpf/src/policy.rs`, `policy_hook`), except for a
  `file_open` of a file an `untagged_paths` rule lists (issue #83, audit
  only; see "Untagged reads are recorded for listed decoys only" under
  Policy). The write is seen only at a
  listed path: a G4 persistence class records the agent's write without
  refusing it (every `persist.*.agent` rule in
  `crates/trueroot/assets/policy.toml` is `mode = "audit"`; see "The
  default AGENT rules stay audit" under Policy), and a FIM set records the
  writer's lineage when FIM is on. A script outside those paths leaves no
  record, so nothing links the later run to the agent. Phase 3 plans the
  remedy (`docs/superpowers/specs/2026-12-09-phase3-trust-handoff-design.md`,
  §5): a taint on what a tagged lineage writes, checked when a consumer
  without its tags execs or sources the file (`handoff.service.exec`,
  `handoff.rc.source`, `handoff.hook.exec`, and `handoff.exec.untagged`
  for a person's shell, audit only). Not built.

- **Config text that a later session or tool reads is recorded for listed
  names only.** An agent that writes a git hook, `.mcp.json`,
  `.vscode/tasks.json`, `.git/config` or a project's `.claude/settings.json`
  leaves code that git, a later agent session or the IDE runs. The
  `persist.repo-*` classes record that write by name in any directory, in
  audit, and `persist.agent-config` does for the home-level agent settings.
  What still leaves no record:
  - *Other names.* `AGENTS.md`, `CLAUDE.md`, the rest of a project's
    `.claude/` and `.cursor/`, `.vscode/settings.json`, `.husky/` or any
    other `core.hooksPath` directory, `~/.gitconfig`, and code that a
    listed file already runs (a `Makefile`, a script in `package.json`).
  - *What the system's git writes.* It is excepted for everything but
    hooks, so `git config` run by an agent is not recorded, and neither is
    a checkout or `git apply` that puts a command into one of these files:
    each leaves only its exec record. The exception covers `git` in the
    system bin directories, `/usr/lib/git-core/git` (a second file on
    Debian and Ubuntu, which `git worktree add`, `pull` and `stash` run)
    and `/usr/libexec/git-core/git`. Any other git is recorded, checkouts
    included: one in a per-user profile, where a user can replace the file,
    and a program with git built in, such as cargo (below).
    The exception is by inode, and names resolve when a policy is applied.
    So after an upgrade of the git package, git's own writes are recorded
    until the daemon restarts or a policy is applied. `LD_PRELOAD` into the
    system's git runs other code under the exception; it does not reach
    hooks, where git is not excepted.
  - *Git directories laid out another way*: a submodule's
    `.git/modules/<name>/`, a bare repository, `config.worktree`, and a
    repository's directory that is not called `.git`. Nor is the write of a
    `.git` file, which can point a checkout at such a directory.
  - *A directory moved into place above the last one.* Renaming or linking
    `.git/hooks` itself is recorded; renaming a prepared `.git`, `.claude`,
    `.vscode` or `.cursor`, or the whole repository, is not.
  - *A repository inside a directory another class guards by path*, such as
    a web document root: its files stay in that class.
  - *A write through another name of the same file.* The name matched is
    the one the open ends at, after symbolic links. Making a listed name
    with a hard or symbolic link is recorded. A later write through the
    other hard-linked name is not, and neither is a write through a listed
    name that is already a link to a file called something else
    (`.mcp.json -> config/mcp.json`).

  cargo writes `.git/config` with its built-in git 10 times when it first
  fetches a git dependency, and 5 times for `cargo new`. With one
  `.git/hooks/README.sample`, which is left out, that is about 11 writes
  per dependency; a repeat adds 0. The set is written once per pinned
  commit, so again when the pin changes or the cargo home is new. The
  counts are measured from cargo's file writes, not from trueroot records.

  A git hook with one of the names of git's own samples
  (`pre-commit.sample`), or `README.sample`, is left out, since git does
  not run it. Such an `exclude` also takes the name out of every other
  class's `dir/sub/` entries; a `dir/file` entry with that name still
  matches. The reader decides what to run by interpreting the text, which
  no hook sees. Phase 3 does not close this (design §9): its taint could
  record who wrote such a file, but denying the read would break editing
  and git, and a reader that is itself an agent is not a handoff by the
  tag test. Owner decision 8 (§14) leaves agent config-text handoffs to
  detection, a later Sigma pack.

- **An untagged copy or rewrite launders what a tagged lineage wrote.**
  An agent writes a file; then a person's `cp`, a checkout, stash or
  rebase by the person's git, or an in-place rewriter run untagged (a
  formatter, `sed -i`, an editor's save) writes the bytes again. Every
  later record, from a policy class or a FIM set, names the untagged
  writer; the agent's part shows only if its own earlier write was
  recorded. A tagged lineage can arrange this on purpose by getting a
  person to copy the file. Phase 3 keeps this loss by design: its taint
  follows the bytes a tagged process wrote, not information, so a copy or
  checkout by an untagged process makes a new, untainted inode (design
  §6.1 rows 5, 7, 19 and 20; §6.4), propagation through readers is
  rejected (§6.3), and an untagged in-place `O_TRUNC` rewrite clears the
  taint (§14, owner decision 3). It is not planned to be closed.

## Processes that run before the daemon

At its start the daemon gives the processes that already run the tags they
would have had (seeding). It does so as soon as its core programs are
attached, and records every fork meanwhile, so a tree that forks all the
time is followed to its tips. A process that seeding knows it may have
missed is counted: `trueroot status` prints a reason that starts with
`running processes were not all seeded`, and the coverage is `degraded`
until the next start. The same line says so when the catalogue could not be
read or applied at the start, or a directory did not answer: seeding then
matches no program, or none of that directory, and is not repeated when a
later refresh succeeds. What it cannot know of is below.
`runs of the fork program were skipped by the kernel` counts forks during
seeding that are therefore on no record. That count is host-wide, so it is an
upper bound: such a child may have been found in `/proc` all the same, or have
nothing to do with an agent. On a busy host with a preemptible kernel the
coverage can therefore be `degraded` until the next start although nothing
was missed. A kernel before 5.12 does not count them, and there they are not
reported.

- **A process whose parent exited before seeding began looks like any
  orphan.** `/proc` names init as its parent and nothing links it to the
  agent it came from. It is neither tagged nor counted.
- **Only what a process runs now is seen.** An agent that replaced itself
  with another program before it was read is that other program. The other
  way round, a child forked before the start is taken as a child of what
  its parent runs now: it is tagged even if it was forked before its parent
  ran the agent. The same can happen to a child forked during the start, if
  its parent then runs the agent and one of two moments is hit: the daemon
  finds the child in `/proc` in the instant before its fork is on record, or
  it reads and tags the parent in the instant before the kernel's program for
  that exec has stored its own value. The tag too many is not reported.
  A web runtime that a web server's shell starts during the start lacks
  `WEB_SPAWN` if the shell runs an agent or an install before it is read.
- **A tree that forks faster than it can be tagged is not followed for
  ever.** Seeding ends when a round finds nothing left to tag. It gives up 2
  seconds after its first pass, or after 1,000 rounds, and says so. It also
  says so when it has read the record of forks 10 times in a row and each time
  found a parent it knew nothing of. A child of such a parent may then have a
  tag too many. Any user can cause this with a few forks at the right moments.
- **On a first start the daemon's own process is protected only after
  seeding.** The programs that do so load after it. Until then a signal to the
  daemon, a ptrace or a freeze of it is neither refused nor recorded. The same
  holds for a restart after the pinned programs were removed, and for an
  upgrade from a release without these programs or with another layout of the
  maps they read (`CONFIG`, `DAEMON_CGROUP`): the new daemon then replaces
  those maps, and the old programs do not see what it writes. On any other
  restart the programs of the earlier daemon are still attached, and protect
  the new one from just before seeding begins. Seeding takes its first pass
  over all processes, which has no time limit, then at most 2 seconds, and
  what is left of the round and the listing under way at that moment.
- **The arguments of a process may not come in time.** The daemon waits about
  5 seconds in all for those of the processes that already run at its start,
  and up to 5 ms more for each process. A process whose arguments did not
  come gets every restricting tag (`AGENT`, `PKG_INSTALL` and the like) that
  its program could have got by any arguments, and never `PKG_MANAGER`. The
  `reasons` of `trueroot status` say how many these are. So interpreters that
  already ran at the start, also those of other users, can be taken for
  agents until they end, and so is all that these start. Restarting trueroot
  does not change that, restarting the service concerned does. A process that
  has a value from an earlier daemon keeps that. What did come is what the
  memory says now, and the process can have changed it.
- **A program on a mount the daemon does not see** (in another mount
  namespace) is matched by its name only, not by its file and not by its
  arguments. An agent that is a script of `python` or `node` and was started
  there before the daemon's first start gets no `AGENT` until it execs. When its
  arguments do not come either, it is counted as one that could not be read.
- **Only the first thread is given tags.** A thread that holds no copy of its
  own uses those of its process. One that already holds a copy keeps it when
  seeding adds inherited tags, and so does what it forks.
- **What a value from an earlier daemon lacks is not all added.** Inherited
  tags are; a tag of the program the process itself runs is not.
- **Two events within one clock tick.** A process is told apart by its pid
  and its start time in clock ticks (10 ms on most kernels). A pid that is
  freed and used again within one tick is taken for the same process.
- **An exec in the middle of a write.** Where a process holds tags from its
  own exec and lacks inherited ones, the daemon reads the value and writes it
  back with those added. What the kernel sets between the two calls (another
  exec, the orphan mark) is lost for that process. The other way round, an exec
  or an orphan mark that is under way during the daemon's write can store a
  value without the tags just written. The daemon adds them again in its next
  round, and before the last one it waits until every kernel program that was
  running has ended (`membarrier`). Three cases are left, and none is
  reported beyond what is said here:
  - The process has exited by then. What it forked in between can stay
    untagged.
  - Seeding stopped at its limit, which is reported, but not for which
    process. There is no round after the wait then.
  - The kernel does not wait: with `nohz_full` or without `membarrier`, which
    the daemon logs, and with a single CPU online. The programs have then very
    likely ended, but that is not certain where the kernel can interrupt them.
    One that had not can leave the process without the inherited tags, or
    leave only the copy that the network programs read without them, until its
    next exec.
- **Without a procfs of its own the daemon reads `/proc`,** where root can mount
  something over a process's directory. A process that cannot be read is
  counted; one whose files are replaced by plausible ones is not. The use of
  `/proc` is itself reported as a gap. The thread that decodes events does not
  read it (see "Another user of the host can hold up a start of the daemon").

## Handoff (reserved, audit only)

- **`HANDOFF` is never set.** The tag, its policy spelling, its
  `tag_origin` kind (`handoff`) and the shipped rules exist
  (`<class>.handoff` on ten `cred.*` and six `persist.*` classes,
  `kernel.helper.handoff`, `kernel.mac.handoff`, `audit.canary.handoff`
  and `handoff-egress`), but no kernel
  program sets the bit: that needs the Phase 3 taint programs
  (`taint_bprm` and inode storage, design
  `docs/superpowers/specs/2026-12-09-phase3-trust-handoff-design.md` §12
  slice 1), which are not built. Until then every rule naming `HANDOFF`
  matches nothing, at every tier, and nothing in `coverage` says so. "An
  agent can plant a script that an untagged cron job, unit or shell runs
  later" (under Agent identity) stays fully open.
- **A rule naming `HANDOFF` cannot be enforce.** `policy check` refuses
  it, so a rule that lists `HANDOFF` beside other tags is refused in
  enforce as a whole; give the other tags their own rule. The exception
  is self-protection: its mask holds `HANDOFF` and the self class is
  enforce, so once the tag is set, a `HANDOFF` process is refused what an
  agent is refused there. An agent-written admin script that cron runs to
  restart trueroot will then fail.
- **By design, once it is set** (handoff-tag addendum §5; none of this is
  built or tested):
  - *False positives.* "Unattended" is the launch guard's test, no
    terminal on the task or its 16 nearest ancestors, so an IDE run
    button, a file-manager double-click or a `.desktop` launcher on
    agent-built code, and `ssh host cmd` without `-t`, Ansible or a CI
    runner, are all tagged. A git hook an agent wrote is tagged even at a
    terminal.
  - *Interpreter reads are missed.* Cron runs each job through `sh -c`.
    A crontab line `bash /tmp/x.sh` or `python3 x.py` reads the tainted
    file; it does not exec it, so nothing is tagged. This is the largest
    gap, left to detection (owner decision 3, 2026-12-10).
  - *A terminal nobody sits at reads as attended*, as for
    `AGENT_UNSAFE_LAUNCH` ("A terminal on any of 16 ancestors counts as a
    person present").
  - *Processes that predate the daemon are not tagged.* The seed has no
    taint and no exec-time terminal state to derive `HANDOFF` from.

## Web runtimes (slices 1, 2, 4 and 5, audit only)

- **A web runtime is matched by its executable, not its name.** The
  catalogue's web entries are `exe` entries, so a payload copied to
  `/tmp/php-fpm` is not a runtime and its exec under a worker is
  `WEB_SPAWN`. The flip side: a runtime installed outside the search paths
  (`/usr/local/bin`, `/usr/bin`, `/bin`, `/usr/sbin`, ...) or under a
  versioned name the catalogue does not list is untagged.
- **Java and node are runtimes only inside a listed systemd unit**
  (slice 4, `units` entries, the `WEB_UNITS` map). Tagging every `java` or
  `node` would tag a developer's desktop, so an entry names the units the
  file is a runtime in. The shipped catalogue lists Tomcat's JVM in
  `tomcat.service`, `tomcat9.service`, `tomcat10.service` and
  `tomcat11.service` (from any JDK under `/usr/lib/jvm`), and in the same
  way Jetty, Solr 10 and later, ActiveMQ, Openfire, Elasticsearch and
  Grafana in the units their packages install. Solr 8 and 9 are not covered
  when installed by their own script: it writes an init script that starts
  Solr through `su -`, which can move it to a login session outside any
  unit. Python and Perl servers are left out,
  because `exec.web-deny` lists both interpreters and would record the
  server's own starts. Jenkins is left out because its builds run git, ssh
  and compilers in the same unit. TeamCity, Confluence, GeoServer and Nexus
  have no packaged unit that was confirmed; append an entry. No node entry
  ships, since node apps have no standard unit name, and the catalogue
  shows the line to append. Where it falls short:
  - Only a root-controlled file counts, found by a root-controlled path. A
    user who could choose the file could make a shell a runtime and so hide
    it from the web rules. A server whose `java` or `node` belongs to a
    service account, or sits in a user's home, is not a runtime; a
    `catalogue:` warning names the file.
  - The match is on the executable the kernel runs inside the unit, so
    only the server process is a runtime. A server started through a
    wrapper (`ExecStart=npm start`, `yarn start`, a shell script that
    does not `exec`) is `WEB_SPAWN` of nothing: the wrapper is not a
    runtime, so the server is untagged. Run the server itself as
    `ExecStart` (`/usr/bin/node server.js`). Tomcat's `catalina.sh` does
    `exec` the JVM, so it is covered.
  - The unit is the process's cgroup v2 leaf name. A service that moves
    its processes to a child cgroup (`Delegate=yes` with sub-cgroups, a
    container runtime inside the unit) has a different leaf and is not
    matched. A path under `user.slice` or more than 7 cgroups below
    the root is refused, as for the launch guard's `parent_allow` units, so a user
    cannot name a user unit after a listed one.
  - Only a `WEB_RUNTIME` entry may have `units`, with `exe` or `scripts`
    and no argv, basename, child tags or unsafe flags. The map holds
    1,024 (file, unit) rows; past that the rest are left out with a
    `catalogue:` warning in the daemon log. Units cost no `NAMED` rows.
  - On a host without cgroup v2 (the unified hierarchy) no unit matches.
- **Every web lineage carries its session** (slice 4,
  `lineage.web_session`): the entity id of the process that first became
  a runtime, set by the kernel and inherited by every worker and spawn.
  For a daemonising server that is its first process, which has already
  exited, as its `WEB_RUNTIME` `tag_origin` is. Nothing but the burst
  detector reads it yet: the per-session response marks
  (`SessionMark.tag_filter`) carry a tag filter that is always 0 (every
  member) until a response wires one.
- **`WEB_SPAWN`'s `tag_origin` names the spawn, not the runtime.** It is
  derived at exec, not matched by a catalogue entry, so its origin is the
  first non-runtime exec under the runtime (kind `web_spawn`, or `seed` for
  a process seeded at start) with no catalogue id; the `WEB_RUNTIME` origin
  names the runtime it came from. A detached payload's `lineage.orphan_of`
  names the runtime only, not the spawn.
- **A daemonising runtime is never `ORPHAN_OF`.** The orphan trigger
  ignores `WEB_RUNTIME`, since apache2 and nginx double-fork at start by
  design. A payload a worker detaches is `WEB_SPAWN` and still becomes
  `ORPHAN_OF`.
- **Tagged web workers add fork records.** Every fork in a tagged tree is
  sent to userspace, so a busy prefork server adds one fork record per
  worker it starts.
- **Containers are out of scope for v1** (owner ruling 2026-12-04): a web
  server in a container is tagged only when its executable resolves to a
  catalogued (device, inode) on the host.
- **A service with a mount namespace of its own needs a restart if it was
  there before the daemon.** A web server that runs as a host service with
  `PrivateTmp` or a similar setting, and was running before the daemon's first
  start since the host booted, gets no web tags until the service starts again.
  So this can happen after every boot: nothing orders the two starts. Restarting
  the service is the way out.
- **No deny yet.** Every shipped rule on the web tags is audit: they
  record and never refuse, whatever `enforce_enabled` says. Owner ruling
  D1 (2026-12-09): audit now, revisit after the PHP-site soak. Slice 5
  proves the deny halves of K-W2 and K-W3 with test policies in the VM
  suite only (`web_exec_deny`, `web_docroot`, which switch the shipped
  rules to `enforce`); the enforce half of K-W7 is not built.
  Self-protection still ignores the web tags.
- **Payload tools are guarded by exec only, and only if present at apply**
  (slice 5). `exec.web-deny` holds 17 `/usr/bin` globs (`nc`, `ncat`,
  `socat`, `telnet`, `curl`, `wget`, `ssh`, `scp`, `base64`, `xxd`,
  `pkexec`, `gcc`, `cc`, `python*`, `perl`, `gs-netcat`, `mkfifo`) on the
  `file_exec` hook bit:
  an exec of one by `WEB_SPAWN`, or by the runtime itself (`WEB_RUNTIME`:
  a tool run with no shell, `proc_open` with an argument array), is
  recorded by `exec.web-deny.spawn`. A runtime that re-execs `python*`
  (gunicorn, uwsgi) or runs `curl` or `base64` as part of the app is
  recorded too. A
  tool installed after apply, or outside `/usr/bin` (`/usr/local/bin`,
  `/opt`), is not in the class until the next apply. On NixOS the class
  is empty (no `/usr/bin`). Not covered: a multicall binary (busybox,
  coreutils-single) runs `base64` or `mkfifo` as itself; a payload
  that carries its own copy of the tool. `ld.so /tmp/payload` (the
  loader maps the payload with no exec open of it) is the next entry's.
- **The ELF loader run as a program is recorded by inode at the listed
  ABI paths only** (issue #86). `exec.web-loader` holds
  `/lib64/ld-linux*.so.*`, `/lib/ld-linux*.so.*` and
  `/lib/ld-musl-*.so.1` on the `exec_target` hook bit: the program an
  exec round runs, read from `bprm->file` at `bprm_check_security`.
  The kernel opens a program's ELF interpreter (`PT_INTERP`) after that
  check, so the loader serving an ordinary dynamically linked exec is not
  matched; a `file_exec` class holding the loader matched every one
  (slice 5b on debian12: nine records for one `ld.so` run, and in
  enforce the runtime could not start `sh`). `exec.web-loader.spawn`
  records `WEB_SPAWN` or `WEB_RUNTIME` running the loader (`ld.so
  <program>`), in audit like `exec.web-deny.spawn`. Recorded too: `ldd`
  run by a web app (glibc's `ldd` runs the loader) and any other direct
  loader run in the web lineage. Not covered: a copy of the loader at
  another path (a different inode; a copy in `/tmp`, `/var/tmp` or
  `/dev/shm` is `web.staged`'s, for `WEB_SPAWN` only); a loader outside
  the listed paths (NixOS keeps it in the store, so the class is empty
  there); a payload mapped with `dlopen` or `mmap` by a process already
  running. The hook is its own BPF-LSM program on `bprm_check_security`
  (`trueroot_xtgt`, with an fentry twin), so a kernel that rejects it
  clamps no other class. That program also notes which file an exec starts
  with (see "Skipped runs of the exec, fork and exit programs").
- **On Ubuntu 26.04 `exec.web-deny` matches almost every coreutils
  command.** Its coreutils (uutils) is one binary, and the commands in
  `/usr/bin` resolve to hard links of it, so they share one inode; `cp`,
  `df`, `mv`, `rm` and `true` are separate GNU binaries. The class lists
  `base64` and `mkfifo` and is compared by inode, so a `cat`, `ls` or
  `head` run by a web runtime or its shell matches too. In the shipped
  audit mode that is false `exec.web-deny.spawn` records; with the rule in
  enforce those commands would be refused. Read from the packages and the
  policy compiler, not observed on a host.
- **`web.staged` matches execs from `/tmp`, `/var/tmp` and `/dev/shm`**
  (slice 5): `web.staged.spawn` records `WEB_SPAWN` execing a file there.
  No content filter (ELF or `#!`) is built, so a legitimate helper a web
  app drops and runs from `/tmp` is recorded too.
- **The runtime's own direct exec is not `WEB_SPAWN`.** A runtime that
  runs a program without a shell (`proc_open` with an argument array)
  execs it while it holds only `WEB_RUNTIME`. `exec.web-deny.spawn`
  matches `WEB_RUNTIME` too (slice 5b), so a listed tool is recorded;
  `web.staged.spawn` does not, so the runtime execing a file in `/tmp`
  directly is missed. What the program then runs is `WEB_SPAWN`.
- **Docroot scripts are matched by name suffix, case-sensitively** (slice
  5). `web.docroot` (`@web/**`) and `web.uploads` (`uploads/`,
  `wp-content/uploads/`, `sites/default/files/`, `pub/media/` under each
  root) record `WEB_SPAWN` writing anything there (`.spawn`), and the
  runtime itself writing a name ending in `.php`, `.php3`..`.php8`,
  `.phtml`, `.phar`, `.pht`, `.phps`, `.jsp`, `.jspx`, `.war`,
  `.htaccess` or `.user.ini` (`.runtime`). `.PHP`, `.pHp` and a
  `.php9` are not matched; nor is a name whose suffix the server is
  configured to run as PHP (an `AddHandler` for `.html`). The `.runtime`
  rule takes every hook of its class (write, namespace, exec), not
  only the create. What the runtime runs holds `WEB_RUNTIME` too, so a
  script a web shell's `cp` writes matches both rules; with both audit
  the record names `.runtime` (the first by id), and a record's rule id
  alone does not tell the runtime from its child: read `lineage.tags`. The directory walk reaches a file whose parent is at
  most 3 levels below a tree's root (`DIR_WALK_DEPTH`), so a script
  deeper in the root (`a/b/c/d/x.php`) is not matched; the upload trees
  are roots of their own for that reason, so `uploads/2026/12/x.php` is.
  They are fixed, not a `[web]` setting (no `[web] uploads` key), and
  like every tree they are guarded only if they exist at apply. The
  suffix check is a few `NAMED` lookups per tagged write in the root.
- **Deploys must run outside the web server's process tree** (owner
  ruling Q3, 2026-12-04). The `.web` rules except no opener but
  `unix_chkpwd`: a `git pull`, `composer install` or cache clear the web
  server runs (a deploy webhook, a WordPress auto-update) is recorded
  like an attacker when it touches a guarded class. Run deploys from a
  systemd unit, cron or CI.
- **App config is guarded under `[web] roots` only.** `web.appcfg` covers
  `.env`, `wp-config.php` (and one level up), Laravel, Magento, Drupal and
  Joomla config, `db.inc`, `credentials.php` and Spring
  `WEB-INF/classes/application*.properties` under each root. The default
  root is `/var/www/html` (kept by owner ruling, 2026-12-09); a host
  serving from elsewhere
  (`/srv/www`, `/var/www/vhosts/*/httpdocs`) must set its roots or has no
  app-config records. A file at another depth or name (a framework's
  other `config/*.yml`, a backup `wp-config.php.bak`) is not covered.
- **Some app config is guarded only if it exists at apply.** Slice 4
  (owner ruling, 2026-12-09) adds globs to `web.appcfg`: `.env.*` (Symfony
  `.env.local`, Node `.env.production` and the like, and also
  `.env.example`), Rails `config/database*.yml` and `config/master*.key`
  in the root's parent (the Rails app root), and Spring
  `WEB-INF/classes/application*.yml`. A glob guards only the files that
  match it when the policy is applied, so it costs no `NAMED` row and no
  name slot. A file created later (a deploy that adds `.env.local`, a
  `rails credentials:edit` that makes `master.key`) is not guarded until
  the next apply (`policy apply`, or a daemon restart). The plain names
  above are guarded before they exist, but a class can guard at most 8
  such names in places that only root can write, and the `NAMED` table
  bounds the homes (G-26).
- **App config still not covered:** WebLogic's
  `security/SerializedSystemIni.dat`, which lives in the WebLogic domain
  directory, not under a document root (a glob there would need a
  configured domain root, which `[web]` does not have), and Django's
  `<project>/settings.py` (a glob would match any top-level directory of
  the root). Java runtimes are tagged from slice 4 (by unit), so the
  WebLogic gap matters too. A second class (`web.appcfg2`) was ruled out
  (owner, 2026-12-09).
- **Only what the runtime runs is matched on app config.** The runtime
  itself reads its config on every request, so a web shell that reads
  `.env` with PHP's `file_get_contents` (no exec) is not recorded; one that
  runs `cat` is. Foreign credentials (`cred.ssh`, `cred.system`,
  `cred.dev-tokens`, `cred.history`, `cred.aws-sso`, `cred.cloud`) are
  matched for the runtime too; `cred.tokens` is not (next item).
- **`cred.tokens` is matched for what the runtime runs, not the runtime.**
  `www-data`, `apache`, `nginx`, `http`, `wwwrun` and `lighttpd` homes
  count as homes, so `~/` classes reach `/var/www/.ssh`,
  `/var/www/.bash_history` and so on. An app that keeps its database
  password in its service home's `.pgpass` or `.my.cnf` reads it from the
  runtime, so `cred.tokens.web` matches `WEB_SPAWN` only (owner ruling,
  2026-12-09): the runtime's read is not recorded, `cat ~/.pgpass` from a
  web shell is. The cost: a web shell that reads any `cred.tokens` file
  (`.npmrc`, `.pypirc`, `.pgpass`, `.my.cnf`, another user's included)
  from inside the runtime, with no exec, is not recorded.
- **A service home's `~/.ssh` made after apply is not covered.** `cred.ssh`
  is a directory class: `/var/www/.ssh` that does not exist at apply has
  no entry, so a web shell that makes it and plants `authorized_keys` is
  seen only from the next apply (and `authorized_keys` is excluded from
  `cred.ssh` anyway). Its exec of `ssh-keygen` or the login is what to
  look for.
- **PHP configuration: tagged edits only.** `persist.php` records an
  agent, an install or a web lineage writing `/etc/php/**`,
  `/opt/plesk/php/**` or `/usr/lib/php/`. A root shell from SSH is
  untagged; the FIM set `php` is the witness for its edit. RHEL's
  `/etc/php.ini`, `/etc/php.d` and `/etc/php-fpm.d` are in the FIM set but
  not in `persist.php`.
- **An agent's use of its own token and settings files is not recorded.**
  `cred.agent-tokens` has an install rule, without ORPHAN_OF, and a
  `HANDOFF` rule, which matches nothing yet: an agent whose parent has
  exited carries ORPHAN_OF, and agents read and rewrite
  these files all the time. So one agent reading another's token leaves no
  record in this class. Two more kinds of reader leave none, which the rule
  recorded while it matched ORPHAN_OF: a detached child of an agent, and a
  detached payload started from a web shell (WEB_SPAWN with ORPHAN_OF). An
  install that was orphaned keeps PKG_INSTALL and is recorded. An install
  that legitimately writes there (an agent's own installer) is recorded too,
  and would be refused if this rule were set to enforce.
- **An install that reads `~/.claude/settings.json`, `~/.mcp.json` or a file
  in `~/.cursor/` is not recorded**, although their `env` blocks and MCP
  headers can hold keys (`~/.cursor/credentials.json` is the exception).
  They are in `persist.agent-config`, which has the `write` and `namespace`
  hooks only. Hooks belong to a class, not to a rule, and a file has one
  class: with `file_open` there, the class's agent rule would record every
  read by the agent itself.
- **`cred.agent-tokens` guards directories that exist at the apply.** An
  agent first run later is guarded from the next `policy apply` or daemon
  start. `~/.claude.json` is a file entry in the home itself, guarded only
  if it exists at the apply: Claude Code replaces it by rename, after which
  it is not guarded until the next apply. A directory entry would cover
  every file in the home, and an entry by name costs one `NAMED` row for
  each home without the file. Tokens an agent keeps in a desktop keyring are
  not in this class, and the login stores of Cursor and Kiro CLI are not
  listed: no vendor page or published attack we found names their paths.
- **A linked file in an agent's directory is guarded only for three names.**
  The kernel looks at where the file is, so a link in `~/.kiro/` to a file
  elsewhere is not covered by the directory entry. `~/.codex/auth.json`,
  `~/.claude/.credentials.json` and `~/.gemini/oauth_creds.json` are also
  named themselves, which follows the link to a target inside the home; one
  that leaves the home is dropped with a warning. An agent directory that is
  itself a link out of the home is not guarded, and a warning says so only
  if it holds one of those three files.
- **There is no egress rule for the AGENT tag.** `pkg-install-egress` has
  no counterpart for agents. An `egress_match` is an alert, one per connect
  that the allow list does not name, with no deduplication and outside the
  telemetry rate limit; destination names match exactly, at most 16 per
  set. An agent fetches documentation, clones and calls APIs on hosts
  nobody can list, so such a rule would alert on ordinary work. It would
  also weaken the install rule: the allow sets of every rule that applies
  to a process are joined, so an install run by an agent could reach
  whatever the agent rule allows. An agent's connects are still in the
  event stream as `connect` events with their lineage, for a detection
  rule to select from.
- **Not yet guarded for the web tags:** `cred.agent-tokens`, `cred.gpg`,
  `cred.browser`, `persist.login`, `persist.user-units`,
  `persist.agent-config` and `persist.logs` have no `.web` rule (owner
  ruling, 2026-12-09: only `cred.aws-sso` and `cred.cloud` were added
  beyond design §7 item 2).

## Web burst detector (slice 3, audit only)

A `web_burst` alert (rule `trueroot.web.burst`) means one web session ran
≥ 20 distinct normalised command lines in 60 s, or ≥ 5 marker batches
(`trueroot.web.marker_batch` matches) in 15 minutes. It carries the
session, the count, the first and last command line and up to 32 sampled
lines (`lineage.burst`). It never denies.

- **It runs only with detection on.** The detector sits on the Sigma
  thread, so it needs `sigma_rules_dir`; the marker half also needs the
  `web` pack's marker rule loaded. A full detection queue skips execs for
  the burst count as it does for the rules (`dropped_input`).
- **The session is the kernel's `web_session`** (slice 4): the process
  that first became a runtime, carried in every record of its tree, so a
  dropped fork or exec record (`drops.fork`, `drops.exec`) or an entity
  cache eviction no longer loses it. The entity id carries the start time,
  so pid reuse cannot merge two sessions, and the session is inherited at
  fork, so a reparented spawn keeps it. A record without one falls back to
  the `WEB_RUNTIME` `tag_origin` (slice 3's key, the same process when
  both are known), then to one host-wide bucket
  (`web_burst_unattributed`) whose alerts have no `session`. This kernel
  sets the session wherever it sets `WEB_RUNTIME`, so the fallbacks are
  for a gap, not a known path. A runtime that started before the daemon
  is seeded from `/proc`: its session's start time is at clock-tick
  precision.
- **A daemonising server's session outlives its root.** A session ends
  when its root exits. apache2 and nginx exit their first process at
  start, so their session is not ended by an exit; it is dropped only when
  1,024 sessions are tracked and it is the least recently active
  (`web_burst_sessions_evicted`).
- **Normalisation folds look-alike commands.** Digit runs become `0` and
  every word with a `/` becomes `<path>` (the first word its basename)
  before hashing. `convert img1.jpg` … `convert img99.jpg` count once, and
  so do `cat /etc/passwd` and `cat /etc/shadow`. Words with neither, and
  shell builtins, are kept as typed.
- **It is a rate rule.** An operator who runs fewer than 20 distinct lines
  a minute and fewer than 5 marker batches in 15 minutes stays under it.
  After an alert a session is quiet for one window per trigger, then
  alerts again if the rate holds.
- **Command lines are in the alert.** It holds the first and last command
  line and up to 32 samples, each cut at 128 bytes. The store and `ecs_dir`
  keep them as typed. In the forward feed known secrets are masked, best
  effort: see "Secrets in the forward feed".
- **Memory is bounded.** At most 1,024 sessions, each with 64 (hash,
  time, line ≤ 128 bytes) entries and 5 marker times: about 10 MiB in the
  worst case, a few KiB per active session in practice.

## Policy

- **A home directory whose path is not UTF-8 is not covered.** Classes with
  `~/` and the sweeps of the home directories look for it under another
  name, so they find nothing there, and nothing reports it. Only root can
  give an account such a path. The other accounts of the host are covered.
- **Policy-object inode keys can collide on btrfs and bcachefs.** The same
  (device, inode) weakness as the catalogue entry above applies to the
  inode keys of policy objects: files in different subvolumes can share a
  key, so a protected object can also cover an unrelated file. The real fix
  changes the kernel contract and is deferred by the owner to after Phase 0.
- **Rename-replace drops a file entry's protection until the next apply.**
  Closed for a class written as a directory (`dir/`, `dir/**`): the kernel
  looks the name's parent directories up on every hook, so whatever file is
  at a name under the directory is covered, whenever it got there.
  Unchanged for a class entry that names a file: its inode is resolved only
  when a policy is applied, so after a rename over that path (an editor's
  save-by-rename, by an untagged process) the key is on the replaced inode
  and the new file has no protection until the next apply. A tagged
  process cannot do the replacing where the class lists `inode_rename` (the
  `namespace` alias): the rename hook also looks up the file being
  replaced.
- **A file that two classes reach goes to the class with the better path,
  and to neither when the paths are equal.** The kernel map holds one class
  per file. When a policy is applied (every `nixos-rebuild switch` reloads
  it), the best path is one that only root can change: every directory on it
  is root's and writable by no one else (or sticky, where the next entry is
  root's own), and so is every place where it passes a symlink. Next is a
  path in a directory that others can write. Last is a path through a symlink
  that others can replace. Directories, and names that do not exist yet, are
  decided in the same way. Each path is judged by itself and the best one
  counts, so another path to a file never makes a class's claim worse.
  - A symlink that others make to a file or directory of root's therefore
    takes nothing out of root's class, also where that class holds the file
    only through a directory entry. The class that listed the link does not get
    the file: `policy check`, the log, `policy.last_error` and the class's
    coverage `reason` name the first such path and their number, and the
    class reads `audit` at best.
  - One kind of symlink does take its file out of the class of the directory
    the file is in: where that class lists no `file_open` and holds the
    symlink's directory too, or where the symlink is by the file's owner and
    the class lists no `inode_link`. So the file that `.env -> shared/env` in
    the document root leads to is in the class for `.env` files. `policy
    check` and the log name both classes and the first such symlink; coverage
    does not change. A symlinked directory is judged by the class that holds
    what is in the directory it leads to. Where that class has the directory
    only by a symlink of the directory's owner, a symlink of someone else
    takes nothing out of it, whatever the class lists.
  - Of two paths through symlinks, one whose symlinks are all by the owner of
    what it leads to is better than one with a symlink of someone else. The
    exception is a path whose symlinks are all root's and that leads to a
    place only root can change: it is no better than another user's. The
    class that listed the other one does not get the file, as above. Neither
    is better where the file belongs to a third user, such as a file of
    root's in a user's directory: two classes that reach it by symlinks only
    then both lose it, as below.
  - Two paths that are equally good cancel out: the file is in neither class.
  - If one of the classes that lost a file has a deny rule, coverage has the
    tamper kind `object_in_two_classes` and `status` is `degraded`. Treat it
    as a finding.
  - A hard link is a name like any other. List `inode_link` (the `namespace`
    alias has it) in a class over a directory, so that the making of one is
    recorded, and keep `fs.protected_hardlinks = 1`, the default of the
    common distributions: users can then hard-link only files they own or can
    write. A symlink that others make to a second name of a file, outside
    the class, can give the file to the symlink's class.
  - `exclude` goes by name. A file with a matching name in a directory of the
    class is taken out, also if someone else made that name or a symlink to
    that directory. It can then be in no class at all, also where a directory
    entry or `names` of another class would cover it. Of a file with more
    than one hard link one name per home is looked at, so the order of the
    paths can decide. List a file that has to stay guarded by its path: such
    an entry goes before any `exclude`.
  - List `file_open` or `inode_link` in a class over directories that users
    can write.
  - A very long symlink is not judged by its owner: the file goes to any
    other class that holds it.
  - Guard an important file by its path as well, not only by a class's
    `names`.
  - If a protected directory in a home, such as `~/.ssh`, is itself a symlink,
    list the directory it leads to as well; `policy check` and the log name
    it. Without that entry the class keeps what is in the directory from the
    symlinks of others only if its own symlink is by the directory's owner,
    and it gives way to a class that has a path there without a symlink.
  - For files below a bind mount, list the mounted directory itself or one
    below it. The kernel goes on from there in the mount's source, not in the
    directories above the mount point.
- **An `except_openers` name that resolves to no executable excepts
  nothing.** Names resolve when a policy is applied, so a program
  installed later is not excepted until the next apply. Each apply logs
  one WARN line for all of them (`except_openers: <n> names resolve to no
  executable, so they except nothing: "gh", "uv", ... (rules ...)`), not a
  line per rule and entry; `policy check` prints the same line. On a host
  without the tools the shipped policy names (`gh`, `docker`, `uv`, ...)
  the line is expected.
- **An opener exception is void only for a changed exe, for files loaded
  that not only root can write, and for a process whose start the sensor
  does not know.** The kernel marks a process with lineage
  when it maps such a file for execution or as a library, and its
  `except_openers` entries then do not count, for it and for what it forks,
  until it execs. Nor do they count while `/proc/<pid>/exe` is another
  program than the one the process, or the parent it was forked from, was
  started as, nor when the sensor has no record of that. The limits:
  - Not marked: code from files only root can write, code that is not mapped
    from a file (what an interpreter reads, for one, or memory without a file
    that is made executable), a file mapped as data, read-only or shared, and
    made executable later (`mprotect`), code a process had mapped before the
    sensor first saw it, and code it maps while no program of the sensor is
    attached. A process from before the sensor first saw it is
    given a record when the daemon starts: the program it runs then stands for
    the one it was started as. If it runs that same program again while no
    program of the sensor is attached, the record still counts. None is
    attached after the link pins were removed (by the watchdog, say) until the
    next start of the daemon. A program whose exec began in that time and ended
    after the start is not marked for what the kernel mapped for it before the
    start (its ELF interpreter).
  - Where the kernel takes neither of the two programs that make the mark, no
    process is marked and exceptions go by the executable only. `trueroot
    status` then has a reason that says so, the hooks are in `hooks_failed`
    and coverage reads `degraded`.
  - A process with lineage can be without a record, or with an old one, for
    reasons of the sensor's. Its exceptions are void until it execs; a later
    start of the daemon does not bring them back:
    - the kernel map for the records, or the one for lineage, was full
      (65,536 processes; `tgid_map_full` counts it);
    - the kernel did not run the sensor's fork program for it, or its parent
      had no record when it was forked and got none from the daemon;
    - the kernel did not run the sensor's exec program for it, and the program
      that makes up for that missed the exec too, so its record is of the
      program before. `drops.exec_skipped` counts these, for the host and not
      by process (see "Skipped runs of the exec, fork and exit programs");
    - it had no record, and the kernel did not run the sensor's program at the
      start of the exec that would have given it one;
    - it ran another program while no program of the sensor was attached;
    - it was forked while no program of the sensor was attached, by a process
      that had lineage. This is known only while that process runs: a child
      whose parent has ended by the time the daemon starts, and that gets
      lineage for a reason of its own, is taken for one from before the sensor;
    - the daemon could not read its lineage, or identify its program, when it
      first saw it. Mounts of the process's own (a container, a unit with
      `PrivateTmp`) are no obstacle to these records (they are one to the web
      tags, see "Web runtimes"), but a program on a mount that was
      detached is, or on one the process left by a change of its mount
      namespace or root. So is a mount table of more than 4 MiB before the
      program's mount, or one that takes longer than 0.1 s to read; for all
      processes of one start it is 64 MiB and 1 s;
    - the first start of the daemon ended before it had gone through the
      processes;
    - the start of the daemon that made the map for the records, which is the
      first one or one after an upgrade, ended before it had pinned its
      programs. They went with it, so the next start uses none of its records.
      The same happens when the daemon could not write `starts-map.json` in its
      state directory, or cannot read it: it names the map whose records count.

    After an upgrade from 0.1.0-rc.3 or 0.1.0-rc.4 no process that was already
    running has a record, so its exceptions are void until it is started again.
    What those versions knew is not used: they marked fewer files (only those
    mapped for execution), and did not record what a process was started as.
    A program whose start (its exec) began before the new version's programs
    were attached and ended after counts as already running.
    An upgrade between versions that keep the same records does not do this;
    nor does a restart of the daemon after a start that ran to its end.

    Going back to one of these versions forgets the marks, also when
    `install.sh` does it. Exceptions that were void count again until the
    process loads such a file again.

    A start that finds processes with lineage and no record, and gives them
    none, logs one WARN line with the number for each reason (`no opener
    exception counts for <n> running processes until they are started again`).
    A process with an old record is not in it.
  - The process's own program is not held against it: an entry that names a
    program a user can write trusts that file.
  - A library is known by an executable segment, by a private writable one,
    or by the flag glibc's loader sets on all of them (`MAP_DENYWRITE`).
    Kernels before 5.15 clear that flag before the hook sees it, and musl's
    loader does not set it. There, a library whose segments are all mapped
    read-only is not marked, although its initializers can run functions of
    other libraries.
  - A file on a FUSE mount (virtiofs too), or on a mount made in a user
    namespace, does not count as root's whatever its owner is: the one who
    runs the server or made the mount decides that. A program that has its
    libraries there loses its exception. Other filesystems are believed: one
    whose content somebody else controls, such as a network share or a disk
    image, can hold files that are root's in name only.
  - A program that loads its own libraries from a home directory (a `pip
    --user` or `nvm` install) is marked too, so an exception for it does not
    hold. One that maps a user's data files private and writable is marked
    as well; reading through a read-only mapping, as git does, is not held
    against a program, and neither is memory (anonymous mappings, huge pages
    among them, and `/dev/zero`).
  - Decoy rules for untagged processes honour their exceptions unmarked, and
    those opens are not recorded.
- **A credential class without `inode_rename` and `inode_link` lets the
  credential be moved or linked out.** A directory class covers a file by
  where its name is. If a credential class lists only `file_open`, a tagged
  process can `mv` or `ln` the key to a directory no class covers and read
  it through the new name. Listing `inode_rename` and `inode_link` on the
  class closes this: moving or linking a file out of the directory is then
  refused in enforce mode and recorded in audit mode (owner ruling,
  2026-12-02). The default policy's credential classes list both
  (W1 Task 16). The gap stays for a config whose credential classes leave
  them out.
- **A record of a name below a tree class's top directory has the basename
  only.** The kernel sends the name; the daemon prefixes the directory only
  when the directory's path is known from the apply, which for `dir/**` is
  the top directory alone. A file created in `/etc/php/8.2/fpm/conf.d/`
  under `persist.php` is recorded with `file.path` `zz.ini` and no
  `file.directory` (seen in `web_app_credentials`, 2026-12-09). The rule,
  class, hook, process and lineage are complete; the FIM set `php` gives
  the full path. The same holds for every `persist.repo-*` record. Where
  such a file is, is in `lineage.fs_directory`:
  - **It is not a path of the host.** `path` runs from the root of the
    filesystem the file is on, without the mountpoint and without a leading
    `/`: a hook in `/home/u/api` with `/home` mounted reads
    `u/api/.git/hooks`. A repository that is itself a mountpoint, as a
    volume in a container often is, reads `.git/hooks`, which does not name
    it. `.` is the root of the filesystem. A container's own path is not in
    it, only the filesystem's. btrfs subvolumes are part of it. Two
    filesystems can give the same path: `file.device` in the same event tells
    them apart, unless it is `0`, for a name that had no file yet.
  - **On overlayfs one operation can leave two records.** One has the path
    in the merged tree. The kernel then does the same on the storage layer,
    which leaves a second one with the path of the storage directory, often
    cut. Seen on 6.18 for a write, a rename and a link.
  - **It can be cut.** `truncated` is true when directories above `path` are
    missing: the kernel sends the nearest 8 names, fewer once they pass 256
    bytes together, and ends at one it cannot read. When it can read none,
    the field is absent. A name shown is whole up to 255 bytes, the limit of
    most Linux filesystems. Of a longer one, which a filesystem that stores
    names as UTF-16 can have, only the first 255 bytes are there, and
    `truncated` does not say so.
  - **It is read without a lock** while the operation runs. A directory
    renamed at that moment can be in it under its old name, its new one or
    parts of both.
  - The names are the writing process's choice. JSON escapes the control
    characters in them and `trueroot explain` prints them escaped; bytes that
    are not UTF-8 read as U+FFFD.
  - **A rename or a link has the directory of one name**, the one the record
    is about (see "One `RawPolicyMatch` per open" below). A hook moved from
    one repository to another is recorded in the one that received it, and
    nothing in the record names the one it came from. A file that is guarded
    for its place and moved onto such a name is recorded where it was, and
    nothing in the record names the repository that received it:
    `~/.mcp.json` moved to `~/api/.mcp.json`, or a key moved to
    `.git/hooks/pre-commit`.
- **The default policy fits `NAMED` on hosts with at most 19 homes (G-26).**
  A file entry that does not exist gets one `NAMED` entry per home whose
  parent directory exists. With the shipped default that is 21 per empty
  home (seven shell rc files, `.mcp.json`, `.npmrc`, `.pypirc`, `.pgpass`,
  `.my.cnf`, six history files, `.netrc`, `.git-credentials`, `.boto`),
  and 24 for a home that has an empty `~/.aws` (adding `~/.aws/config`,
  `~/.aws/credentials` and `~/.aws/terraform-identity`), plus the absent
  system files and the 15 suffix rows of `web.docroot` and `web.uploads`
  (one set, shared), against 512 slots (`NAMED_MAX`, owner ruling
  2026-12-09; `shipped_policy_fits_the_maps_with_many_homes`, on the
  NixOS build host: at most 23 empty homes, or 20 with an empty
  `~/.aws`). The agent directories of `cred.agent-tokens` take
  `DIR_CLASS` rows, not `NAMED` ones; a home that has them empty takes 3
  more names (`~/.claude/settings.json`, `~/.claude/settings.local.json`,
  `~/.cursor/credentials.json`;
  `shipped_policy_fits_the_maps_with_many_agent_homes`). A web server
  account's home is a home (web-runtime slice 2),
  and each `[web] roots` entry adds up to 9 `web.appcfg` names: with
  `/var/www` and a root with every app layout's directory and no config,
  21 empty homes fit besides it, or 19 with an empty `~/.aws`. Homes with
  those files present use fewer. Each `NAMED` map's locked memory went
  from 16 KiB to 28 KiB on debian12 and from 31 KiB to 61 KiB on alma9.
  On a host over the limit the policy still loads, without the names that
  do not fit (see the next entry).
- **A policy that does not fit the kernel maps loads without the rest.**
  Files, directories and names of files that do not exist take a row each
  in `OBJ_CLASS` (4096), `DIR_CLASS` (1024) and `NAMED` (512). When there
  are more, rows go in this order: trueroot's own files; what lies outside
  every home where only root can write; the paths the policy spells out;
  what its wildcards find; and last the files a class excludes. Within
  one of these the homes take turns, so one home cannot use up the rows of
  the others. What more than one home leads to has a turn in each of them,
  and the first counts.
  - That does not hold from one of them to the next: what wildcards find in
    one home can take the rows of files excluded in another, which are then
    guarded.
  - The homes are `/root` and those `/etc/passwd` lists for users with a uid
    of 1000 or more and for the web servers' accounts, wherever they are.
    Everything else shares the turns of one more home, also the homes of
    users that only a directory service (LDAP, SSSD) knows.
  - An excluded file without a row is guarded like the rest of its class,
    so an ordinary read of it can be recorded, or denied by a rule in
    enforce.
  - A file, directory or name without a row is not guarded, unless a
    directory entry of its class covers it. Its class then reads `audit` in
    coverage at best, never `enforce`.
  - Both are reported with one count per class and map: as a warning by
    `policy check` and in the daemon's log, in `policy.last_error` and in
    the class's coverage `reason`. Nothing names the files. The count can
    be too high where a file has more than one name.
  - A policy that needs more rows than there are for what only root can
    write is still refused, by `policy check` as by the daemon. 16 rows of
    each of the three maps are kept for trueroot's own files, so that is
    more than 4080, 1008 or 496 rows, the last less those its `suffixes`
    take. A policy within those 16 rows of the limit may have loaded in
    earlier versions and is refused now.
  - A policy can have at most 1022 classes with rules. `RULES` has 1024 rows,
    and two are for the built-in classes. 0.1.0-rc.3 had room for 1023.
  - `install.sh` does not undo an upgrade when the new version refuses the
    host's own policy for its size. It keeps the new version, logs the policy's
    error and exits 0. The old rules stay in force until the next reboot, and
    after it no policy is in force. `trueroot status` exits 1 until a policy
    that fits is loaded. Test the policy with the new version's `policy check`
    before the upgrade ([Install and use](usage.md#install-and-run-systemd)).
  - A name of more than 31 bytes that does not exist cannot be guarded. In
    a place that only root can write it refuses the policy; elsewhere it is
    reported in the same way and guarded from the first apply after the
    file exists.
  - An `untagged_paths` entry that leads to a file its class does not
    cover, or that another rule already names, audits nothing. It never
    refuses the policy: `policy check` prints a warning and
    `policy.last_error` names the entry.
- **The time to load a policy grows with the files on the host, up to a
  limit.** Every directory that a wildcard or a directory entry of the
  policy leads to is read, and most of what matches is looked up on disk. A
  process of its own does that, and what has not answered in time is left out.
  - The first load of a daemon takes 35 seconds at most: 10 for all that is in
    no home, 4 for each home, and up to 16 for all homes. A later one takes
    minutes at most, beside the policy in force. The daemon keeps its heartbeat
    while it loads, so over a restart the policy already in force stays so.
    After a reboot none is in force until the load ends: nothing is denied or
    recorded by it.
  - **What did not answer in time is not guarded as the policy has it, and
    `status` says so.** A slow disk can be the reason, and so can another user
    of the host. `policy.last_error` and the journal name the class and the
    first such directory, and `trueroot status` exits 1. What the last load of
    the same boot guarded there still is, if the class still names it. A file
    that an entry names without a wildcard is guarded by its name, but only if
    its own directory could be looked up in time (see below). Any other file
    there is not guarded: one that is new, and after a reboot each one that only
    a wildcard finds. An exception (`except_openers`, `parent_allow`) for a
    program there does not hold, so more is refused than the policy says. The
    daemon asks again once something there answers, but not sooner than 10
    seconds after its last try. That grows with each try, up to 10 minutes.
  - What stays guarded in this way is known by its inode. When such a file was
    deleted meanwhile, another one can have its number, and is guarded in its
    place until the directory answers. The daemon reads what was guarded from
    `policy/watched-files.json` in the state directory. When it cannot write
    that file, on a full disk for example, it deletes the old one, logs a
    warning, and the next load guards no more in a directory that does not
    answer than one after a reboot: make room, and apply the policy again.
  - **A file that the policy names in full can be without a guard too, also in a
    directory that does answer.** The directories of a policy share the time of
    a load. Those that do not answer can use it up before the directory of that
    file is looked up. This concerns a file that no load of this boot has
    guarded yet, so above all the first load after a reboot. It lasts until a
    load gets through. `policy.last_error` then names `/` or a home as what did
    not answer. End what keeps the directories from answering; the daemon then
    loads the policy again by itself, or at once with `trueroot policy apply
    <file>`.
  - The 35 seconds are for the load alone. Before it the daemon looks up the
    tag catalogue, for 10 seconds at most, and the processes that run, for
    about 5. systemd and the install script look files up themselves, and can
    wait for a directory longer than that. The daemon reads its configuration,
    the policy file and the users of the host without a limit: a first load
    that has not ended after 90 seconds for that is an error in the log,
    repeated every minute. The id of the host is read without one at the start,
    too. Where the daemon can start no process with a `/proc` of its own, there
    is no limit either, and the journal has a warning.
  - As root, `policy check` and `policy apply` look at the files of the host
    for no longer than a first load does, and name what did not answer in a
    warning. As another user they have no limit, nor has `trueroot plan`. The
    install script gives the `policy check` of the installed version 60
    seconds, and goes on without its answer.
  - The install script waits 60 seconds for a healthy daemon after an
    upgrade. A start that takes longer, for example because directories do not
    answer, makes it put the earlier version back, although nothing is wrong
    with the new one. Run the script again once they answer.
  - The NixOS module waits 30 seconds for the daemon before it applies a
    changed policy. A first load that takes the whole 35 seconds can make the
    module report that the policy was not applied.
  - `trueroot policy apply` waits 15 seconds for the daemon to load the policy.
    A load that takes longer goes on: the command says that the policy is still
    being applied and exits 1, the policy before it stays in force until then,
    and `trueroot status` shows the outcome.
  - The memory does not grow with the files. Of what a wildcard finds in a
    home, and of the files a class excludes there, no more is held than the
    map has rows, for each home and class; the rest is counted. It still
    grows with the number of homes and classes, with what only root can
    write, and with a pattern that has a `**` before its last component,
    which holds the names of all it walks through. The shipped policy has
    no such pattern.
  - A daemon that still reaches its `MemoryMax` while it loads is killed,
    starts again and loads again. With enforcement on, a boot is confirmed
    only by `boot_assess_good_after_s` of heartbeats after the load. After
    `boot_assess_max_failed` boots in a row (3 by default) that were not,
    the daemon only observes until `trueroot enforce rearm`, also once the
    cause is gone.
- **The default AGENT rules stay audit.** K3 (`docs/spikes/k3.md`, outcome
  (b)) found 65 legitimate agent opens of these classes in one day, so
  `<class>.agent` rules ship in audit for the records and are not
  enforce-ready; only `<class>.install` rules are, with three exceptions.
  `cred.agent-tokens.install` covers whole agent directories, and to
  enforce it could break an agent's own installer. The
  `persist.repo-*.install` rules have had no audit period, and those for
  hooks and tool files also match `ORPHAN_OF`, which an agent carries once
  its parent exits. The `kernel.*.install` rules match both tags and have
  had no audit period either.
- **`~/.aws/credentials` is readable by agents.** It is in `cred.aws-sso`
  with the AWS SSO config and cache (spec §2 G3), so `tofu`, boto3 and the
  aws CLI keep working under an agent: an `AGENT` lineage's read is neither
  refused nor recorded; only installs and orphans are denied
  (`cred.aws-sso.install`), and the web tags are recorded
  (`cred.aws-sso.web`). An agent that reads the static keys and sends
  them out is not stopped by this class. `~/.aws/terraform-identity` stays
  in `cred.tokens`, denied to agents, installs, orphans and `WEB_SPAWN`
  (not to `WEB_RUNTIME`: `cred.tokens.web`, under Web runtimes). `~/.aws/credentials` is
  a single-file entry, like `~/.aws/config`: a helper that replaces it by
  rename, or a home with no `~/.aws` when the policy is applied, leaves it
  unprotected until the next apply (see the rename-replace limitation
  above).
- **A write to a kernel setting is recorded as an open, by name.** Two
  classes, audit only, cover settings that change what the kernel runs or
  enforces. `kernel.helper`: `core_pattern`, `modprobe`, `hotplug` and
  `poweroff_cmd` in `/proc/sys/kernel`, `/sys/kernel/uevent_helper`,
  binfmt_misc's `register` and `release_agent` of a version 1 cgroup
  hierarchy. `kernel.mac`: SELinux's `enforce`, `disable` and `load`,
  AppArmor's `.replace`, `.remove` and module parameters. They match by
  name, because the kernel makes these files' inodes as they are asked for
  and differently in every mount. So a write through a second
  `mount -t proc`, or from inside a container, matches as well. A host that
  has its own policy, `/var/lib/trueroot/policy/active.toml`, does not get
  the two classes from an upgrade: that file is used in place of the shipped
  policy. Add the two classes and their rules to a copy of it, which needs
  `version = 2`, and load the copy with `trueroot policy apply`: that
  refuses a policy that does not compile and keeps the old one. A file
  edited in place and not valid leaves no policy in force after a reboot. A
  build from before these classes refuses their `/file` names. What a record
  means:
  - *It says that the file was opened for writing*, by which process and
    under which tags. It does not have the value, and does not say that the
    kernel took it: SELinux refuses `disable` once a policy is loaded.
    `file.path` is the name alone; `lineage.fs_directory` has the rest,
    `sys/kernel` for `core_pattern` and `.` for a file in the root of its
    filesystem, such as `enforce`.
  - *Only a tagged process leaves one.* systemd, a container engine or a
    package manager that no tagged process started leaves none. A package
    that a tagged shell installs can: one that loads an SELinux module or an
    AppArmor profile, or registers a binfmt_misc handler. So can
    `sysctl --system`, and a container engine started from such a shell.
  - *A file with such a name elsewhere can match*: `enforce`, `disable`,
    `load`, `register`, `release_agent`, `.replace` or `.remove` directly in
    the root of any filesystem (`/tmp/load` where `/tmp` is a mount), and the
    others in any directory of the same name, such as `kernel/modprobe` in a
    source tree.
  - *Not recorded:* a release agent given as a mount option
    (`mount -t cgroup -o release_agent=...`), which only the exec of `mount`
    shows; a write through a descriptor that an untagged process opened; the
    helper path of a single driver (drbd's `usermode_helper`); SELinux
    booleans; AppArmor's `.load`, which only adds a profile, and the files
    of an AppArmor policy namespace; other security modules.
  - *Files that set the same things at boot are not in these classes*:
    `sysctl.d`, `modprobe.d`, `binfmt.d` and `apparmor.d` under `/etc`, and
    `/etc/selinux/config`. A tagged process that writes one leaves no
    `kernel.*` record, and neither does the untagged process that applies it
    at the next boot. File integrity monitoring, which is off by default, has
    the first two in its list.
- **A program the kernel starts itself has no lineage.** The program named in
  `core_pattern` or `release_agent` is started by a kernel thread, not by the
  process that wrote the name or the one that crashed. So it carries no tag,
  no rule for a tagged process applies to it, and nothing in its records
  links it to the write. That it ran is on record: its exec event has the
  path, the arguments and the user, and `process.parent.pid` 2 (kthreadd).
  A program that has this parent was started by the kernel, or by such a
  program that passed its own parent on (`CLONE_PARENT`). That event is
  not an alert: kernels start such programs in normal work, for example a
  distribution's core dump handler. A program the kernel waits for, as it does
  for `modprobe`, is the child of a kernel worker instead; its exec event has
  no `process.parent`, like that of any process whose parent is not known.
- **Below T2 a rename exchange is recorded once.** At T1 and T0 the
  `security_inode_rename` fentry twin records the policy matches. It runs
  once per `renameat2(RENAME_EXCHANGE)` call, while the LSM hook runs a
  second time with the two names swapped. Both names are looked up on
  that one call, but the record shows the exchange only as old name to new
  name.
- **One `RawPolicyMatch` per open, from the deciding entry only.** An audit
  rule shadowed by another rule's decision on the same open (for example an
  enforce deny) reports no match. A rename or link is decided on both of
  its names, and only the name with the strictest decision is reported. When
  both are decided alike and the old name is guarded in any directory, as
  those of `persist.repo-*` are, the new name is reported; `file.inode` and
  `file.device` are then those of the file a move replaced, or `0` when
  there was none. An old name that is guarded for its place, by a path or a
  directory in the policy, is reported itself, with the inode of the file
  that was moved or linked: a key moved or hard-linked to `.mcp.json` is
  recorded as the key, and the record does not say where it went. A key
  exchanged with a `.mcp.json` leaves two such records at T2, and both name
  the key.

## Launch guard

- **The guard decides at `bprm_check_security` only on x86_64 with 4-level
  paging, a readable `page_offset_base` and a passing load-time
  self-test.** Elsewhere (5-level paging, memory encryption, a failed
  self-test) it is audit-only from the exec-time argv window, and
  coverage names the reason (`guard_argv_unavailable`).
- **The self-test's page walk is not shown to represent huge-page hosts
  (G-17).** It is not checkable in a VM; a host whose argv pages are
  mapped differently from the self-test's could be misread.
- **The cpuinfo signal for memory encryption is unverified on AMD (G-16).**
  No `sme` or `sev` appeared on the build host or any Lima leg, and no AMD
  machine was available: a host that lists `sme` while the kernel does not
  encrypt memory would disarm the guard to audit-only, reported but not
  needed.
- **5-level paging is seen on real CI hardware, so the Lima legs mask it.**
  `la57` was absent on the build host and on local Lima legs, but a GitHub
  runner's CPU passed it through to the fedora guest (CI run 46824142669):
  the guard fell back to audit with reason "5-level paging", as designed.
  The Lima templates now set `vmOpts.qemu.cpuType.x86_64: "host,-la57"`,
  so every leg tests enforce. The guard scenarios still check the
  fallback (audit, "5-level paging", nothing refused) on any guest whose
  `/proc/cpuinfo` lists `la57`. A 5-level walk itself is not implemented.
  The dogfood box boots with `no5lvl` instead; Debian 12's kernel 6.1 logs
  it as an unknown parameter, which is harmless: the decompressor honours
  it, `la57` is cleared from `/proc/cpuinfo`, and the guard runs at T2.
- **`parent_allow` by unit matches the exec'ing task's cgroup v2 path.**
  An entry `{ unit = "ci.service" }` allows a launch when the task's cgroup,
  or one of up to 6 above it, is named `ci.service` (K2 6(b), owner ruling
  2026-12-02). A path with a `user.slice` component never matches, because
  any user can start a user unit of any name; nor does a path deeper than 7
  names, or a host without the unified (v2) hierarchy. A process that can
  create cgroups under an allowlisted system unit (a delegated subtree) is
  inside that unit and is allowed. A runner that starts jobs in containers
  of their own unit (GitLab's docker executor: `docker-<id>.scope`) is not
  covered by its own unit name.
- **`parent_allow` holds at most 1024 units and 1024 executables.** Each
  is a kernel hash map of that capacity per policy set (it was 64). A
  policy naming more distinct units is refused by `policy check` and
  `policy apply`; exe entries that resolve to more executables are refused
  when the policy is compiled. Nothing is dropped silently.
- **An agent recognised by its arguments, not its executable, is outside
  the guard.** The guard keys on the executable's inode in the catalogue.
- **A launch whose arguments are too long to scan is denied in enforce on
  doubt** (`guard_scan_incomplete`). A legitimate launch with no unsafe flag
  but a very long command line can be refused.
- **The exec-time fallback sees the argv window only**, not the caller's
  image before the exec (Task 10).
- **A terminal nobody sits at counts as a person present**: see "A terminal
  on any of 16 ancestors" under Agent identity.

- **Untagged reads are recorded for listed decoys only** (issue #83,
  option B2). A rule with `untagged_paths` records a `file_open` of each
  listed file by a process with no lineage tag, in audit; it never denies,
  and `check` refuses it in enforce mode. What it does not cover:
  - every other file: an untagged open of anything not listed still ends
    the walk at once, so no general "untagged reader" rule exists;
  - rename, link, unlink and attribute changes of a decoy (owner decision
    3: `file_open` only);
  - a decoy replaced by a new inode (an editor's save-by-rename, `cp`
    over it, remove and re-plant): the entry stays on the old inode and
    the decoy is silent until the next apply or daemon start.
    `status.json`'s `policy.untagged_entries` counts what was loaded; a
    decoy missing at apply is a warning and is not counted;
  - trueroot's own executable, excepted from every untagged rule (owner
    decision 4): an AV or FIM read of a decoy by the daemon is not
    recorded, and neither is anything else running that executable;
  - a read another LSM already refused at T2 (`trueroot_fopen` returns
    before the walk);
  - **Tx** (no BPF program on `file_open` at all): nothing new is
    recorded. Owner decision 8 rules out a fanotify path for now; the
    dogfood box's atime and exec-argument witnesses
    (`deploy/dogfood/README.md` §7) are the only cover there.

  No kernel deduplication: a reader that loops over a decoy gives a record
  per open (owner decision 7).

## Policy reach

- **A bind mount over a guarded directory is not covered.** Classes key on
  inodes; a mount puts other inodes at the guarded names, and a tagged
  root process that can mount can write there.
- **Writes through a descriptor opened before tagging are not decided.**
  The hooks decide opens and name changes; a descriptor opened before the
  process was tagged (or passed to it) writes without a new decision.
- **A file opened by handle can be recorded without its name.** A process
  with `CAP_DAC_READ_SEARCH` can open a file with `open_by_handle_at`. When
  the kernel has no name of that file cached, it does not know which
  directory the file is in, and no class that covers it by directory or by
  name can match. The built-in rule `unplaced.file` on the class
  `trueroot.unplaced` records such an open, or a change made through it, for
  each tag on the hooks where a deny rule covers that tag. `file.path` is
  `unplaced:[<inode>]`; the device and the inode say which file it was. What
  this does not do:
  - It only records. The operation is allowed in enforce mode too, also where
    the rule for the file's own path would refuse it, and also on trueroot's
    own files. A file that a class holds by inode (a path that named an
    existing file when the policy was applied) is found as usual, and so is
    any file whose name is cached.
  - It cannot tell a guarded file from another. A tagged backup tool or file
    server that opens by handle gives one record per such open, and
    `except_openers` does not apply to this rule. The kernel's own NFS server
    has no tag and gives none.
  - An untagged process gives no record, except on a decoy.
  - File integrity hears of a write through such a descriptor only for a file
    it knows by inode; the next rescan finds the others.
  - It is told apart by a kernel flag for entries made from a handle
    (`DCACHE_DISCONNECTED`). An entry whose name the kernel finds later is
    walked as usual.
- **A POSIX ACL change is recorded as an attribute change.** Its record says
  `inode_setxattr` or `inode_removexattr`, on kernels that ask `inode_set_acl`
  and `inode_remove_acl` for it as well, and a class covers it with those
  names or with `write`. On a kernel without the ACL hooks the xattr hooks
  see the change, and the ACL hooks are in neither `hooks_attached` nor
  `hooks_failed`. File integrity does not track ACLs: a change that leaves the
  file's mode as it was is not reported by it. On XFS the ioctl
  `XFS_IOC_ATTRMULTI_BY_HANDLE` (needs `CAP_SYS_ADMIN`) changes an ACL without
  asking any LSM hook, so such a change is neither recorded nor refused.
- **No hook was listed as failed on any leg in the recorded runs**
  (`docs/spikes/w1-hooks.md`): no leg-specific hook gaps to state. The two ACL
  hooks are newer than those runs.

## Plan (replay)

`trueroot plan` re-evaluates stored `policy_match` events against a
candidate policy with the reference evaluator. It answers "what would this
policy have denied of what was recorded", which is less than "what would it
have denied".

- **Only matches are recorded.** An open that no rule of the policy then in
  force matched left no record. A class, a path, a tag, a hook or a decoy
  that the candidate adds has nothing to replay, and a rule that lists
  nothing may simply never have been recorded. Each coverage report
  carries one signature per file rule of the policy then in force
  (`lineage.coverage.watched`): a digest of the rule's tags or decoy
  paths, `suffix_only` and `except_openers`, of its class's hooks and
  suffixes, and of the id, paths, names and exclusions of every class of the
  policy (with `@web/` expanded by `[web] roots`, read as policy version 1
  or 2), without the rule's id, action or mode.
  `plan` prints, per deny rule of the candidate (untagged rules included),
  in how many of the window's reports its signature appears. A rule that
  is missing from any report is marked "NOT RECORDED", and the exit code
  is 1.
- **That check is all or nothing per rule.** A candidate rule whose tags
  are a subset of a recorded rule's, or whose class lists fewer paths, was
  in fact recorded and still reads as not recorded: the signatures are
  compared for equality. There is no archive of past policy texts to
  compare in more detail.
- **Any change to any class makes every rule read as not recorded.** Which
  files a class holds depends on the other classes: a file or directory
  that two classes reach is in one of them or in neither, the nearest
  directory entry of any class takes a file, an exclusion yields to another
  class's file, and classes claim in id order. A policy that had such an
  overlap recorded nothing for those files, and a candidate without it would
  watch them.
  The signatures cannot tell which classes overlapped, so every rule's
  signature covers every class: a candidate that adds, drops or renames a
  class, changes a path or an exclusion of one, or changes `[web] roots`
  that a class is expanded with, exits 1 with all its rules "NOT
  RECORDED", including a change that in fact took nothing from anyone.
  What `plan` can confirm is a change of mode, action or rule id, and of
  another class's hooks or suffixes.
- **The daemon's own files are not in a signature.** No class can take a
  file of the built-in `trueroot.self` class, and every untagged rule
  excepts the daemon's executable. Both come from the daemon's
  configuration, not the policy, and `plan` compiles the candidate
  without them. Records of the built-in `trueroot.unplaced` class (files
  opened by handle) name no path, so they are skipped and counted, not
  replayed. A file that was the daemon's own during the window and is
  not any more (after a change of `state_dir`) was not recorded for the
  class that names it today, and `plan` does not notice.
- **A store from before the signatures always reads as incomplete.**
  Coverage reports written by an older daemon list no signatures, so every
  rule counts as not recorded in them, and `plan` exits 1 until the window
  holds only newer reports.
- **A signature is of the policy text, not of the files.** A policy is
  resolved to inodes when it is applied (a daemon start, or `trueroot
  policy apply <file>`) and not again until the next apply. A file that an
  editor, a package update or a shell replaces meanwhile, or that first
  exists after it, is not watched until then, and what opens it leaves no
  record.
  Three kinds of files need no new apply: one written in place, one below a
  directory that the class names, with at most three directories between
  the two (for `dir/**`, `dir/a/b/c/file` but not `dir/a/b/c/d/file`), and one
  named without a wildcard that did not exist at the apply. A `dir/**` made
  inside another `dir/**` reaches further down than the outer one, so it
  needs an apply, and `plan` names the directory.
  Each apply writes the files it found to `policy/watched-files.json` in
  the state directory (mode 0600). `plan` compares that list with the files
  of today, for the classes of the candidate's deny rules. It names each
  file that is not watched now, or was not for a part of the window (all of
  them under `unwatched` with `--json`), and the exit code is 1. The list
  keeps the 256 files changed last. Files that do not fit the kernel map
  (`OBJ_CLASS`, 4096 for all classes) are not watched either: `plan` gives
  their number, not their names, and exits 1.
- **Where the list is missing, `plan` says that it does not know.** That is
  so until the first apply by a version that writes it, after an apply of a
  policy with other classes (for the time before it), and when the list
  could not be written; the exit code is 1. It ends when the whole window is
  later than the first list.
- **A file keeps the class it had at the apply when it is renamed.** One that
  an exclusion left out, or that is in another class, is not watched under a
  guarded name in a `dir/` either (`mv ~/.ssh/config.key ~/.ssh/id_work`),
  until the next apply. `plan` names it and exits 1. After that apply the name
  is lost: the daemon does not search the directories for it, so when it finds
  that a file it had keyed is gone or replaced, it writes down that it does not
  know what the classes with directories watched before. `plan` says so and
  exits 1 while that time is in its window.
- **What is in a guarded directory and lives elsewhere is not watched.** That
  holds for a file system mounted below a `dir/` or `dir/**`, since the kernel
  looks no further up than the root of the file's own file system, and for the
  file or directory outside that a link in it leads to. `plan` does not say so
  and can exit 0: list the mount point or the target in the class as well.
- **A directory that a wildcard searches and that cannot be read** (root is
  kept out of some FUSE and NFS mounts) is left out of the class. The daemon
  does not report it, other than one that does not answer in time; `plan` names
  it and exits 1. One case it does not see: a directory that `**` finds, that can
  be listed but not searched, and whose files the pattern names without a
  wildcard (`**/sub/key`).
- **The list does not show everything.** Not detected: a file that came and
  went between two applies; one that did not fit the kernel map and is gone
  since; one that was replaced twice, the second time by
  a file with the first one's inode number (which is watched again, but not
  what came between); one made between a boot and the daemon's start;
  one replaced shortly before a reboot, if the wall clock was behind when
  the daemon started after it; an
  `except_openers` name that resolved to another program.
- **Over a reboot files are compared by inode number only**, as device
  numbers can change. Where two files on two file systems have the same
  number, `plan` can name one that did not change, or miss one that did, also
  when one of the two is excluded.
- **Records from before `lineage.opener` have no opener.** They are
  evaluated as "not one of the rule's exceptions"; where an exception could
  change the answer the row says so, shows what today's file at
  `process.executable` would get, and the exit code is 1.
- **`except_openers` are today's files, the recorded opener is from then.**
  A package update gives an excepted program a new inode, so its opens from
  before the update carry a key the candidate does not except. Where an
  exception could change the answer, `plan` checks the recorded key
  against the file `process.executable` names today. If they differ and
  today's file would get another answer, or the file is gone, the record
  is marked "opener uncertain" and the exit code is 1. A gone program's
  name does not clear it: `except_openers = ["python3"]` excepts the file
  `python3` resolves to, so a removed `/usr/bin/python3.11` may have been
  the exception. The price is that every record of a since-removed
  program under a rule with exceptions (a deleted build output, a path
  inside a container the host cannot see) is uncertain too. Not detected:
  a program that still exists unchanged and is no longer what an
  `except_openers` name resolves to (`python3` now links to
  `python3.12`, `python3.11` is still installed): its old opens were
  excepted then and are replayed as today's policy would decide them,
  which is a deny. The same holds when the program was replaced in place
  as well: the old `python3.11` inode is gone, a new file is at the same
  path, and `python3` now names `python3.12`. The recorded key does not
  fit today's file, today's file gets the same answer (not excepted), and
  the record reads as decided on its recorded opener. Also not detected:
  a program replaced by a file that got the old inode number back. An
  `except_openers` entry that names no file at all today makes the exit
  code 1, as that exception is empty in the replay.
- **A file below the top of a tree class is recorded by bare name**, as the
  recording daemon knew no path for it. It is placed by its inode only; if
  the candidate does not key that inode the record is listed as unresolved,
  never as "no match".
- **Inodes and paths are today's.** The candidate is compiled against the
  filesystem as it is when `plan` runs. A file replaced since is found by
  its recorded path; a file removed since, or an inode number reused by
  another file, is not told apart from the original.
- **One hook per record.** A write or exec open that was recorded as
  `file_open` is replayed as a plain open, so a rule on a class that hooks
  only `write` does not see it. The second name of a link or rename is not
  in the record.
- **File rules only.** Egress rules, the launch guard and the response
  actions (kill, freeze, isolate) are not replayed.
- **Promotion skips the host check.** Without `--policy`, deny rules are
  promoted to enforce after the compile, so a rule that `policy check`
  refuses in enforce mode on this host (an opener on btrfs) is still
  replayed.
- **Counted losses are lower bounds.** Dropped match records and refused
  alerts are read from the counters in consecutive coverage reports; what
  was lost before the first report of the window is not known, and the
  daemon's alert counter also counts alerts the forward feed missed.
  `kernel_drops.policy_match` counts every kernel alert but the antivirus
  check's, so a lost egress, launch guard or self-protection alert also
  reads as a lost match.
- **What clears "complete" besides those.** A rise between reports in
  `kernel_drops.seq_gap` (ring records never delivered), `scratch_miss`
  or `argv_truncated` (an exec decided without all its inputs, so a
  process may have gone untagged), `exec_skipped` (an exec no program
  decided), `tgid_map_full`, or
  `userspace_drops.telemetry`; a report with any `tamper` value, or
  whose `last_tamper` is from a tick in the window; a report whose
  `hooks_failed` names a hook that a deny rule's class listens on (an ACL
  hook counts as its attribute hook); and a
  window with fewer than two reports, as a loss is a counter's rise
  between two. Some of these are coarse. `telemetry` is read less
  `detection.unevaluated` (exec events detection did not evaluate, which
  never were on the way to the store). What is left still counts lines
  the ECS file refused and telemetry the store or a full queue refused,
  next to the ring records the decoder could not read. Only the last can
  be a policy match (in reports of a daemon that did not yet have
  `pipeline.queue_dropped_alerts`, what a full queue refused can be one
  too), the event has no field that tells them apart, and
  so a host that drops ECS lines reads as incomplete although no match
  was lost. A failed LSM hook whose fentry twin attached still recorded,
  and reads as incomplete too.
- **`ancestor_walk_truncated` is a note, not a loss.** A walk for a
  terminal that stops at its bound reads as "no terminal", which adds
  `AGENT_UNSAFE_LAUNCH`. A rule on that tag may list more than it should;
  no record is missing. `plan` prints the rise and the exit code is
  unchanged.
- **A restart the counters do not show.** `userspace_drops` and
  `kernel_drops.seq_gap` start at 0 with a new daemon. The other
  `kernel_drops` counters are in a pinned map: they carry on across a
  daemon restart or upgrade and start at 0 after a reboot, or when an
  upgrade replaces the map. `plan` reads a counter that went down as
  started again and counts all of it as new. A restart with every counter
  that starts again at 0 before and after looks like no restart if the
  reports leave no gap. What the old daemon lost after its last
  report is not in any report.
- **A crash makes the window incomplete, when a report has it.** Events still
  in the daemon's queues when it crashed (up to 10 000 alerts) are lost
  without a count. The first report of the next daemon then has `after_crash`,
  and `plan` exits 1, also when nothing was lost. Which crashes no
  report has: "What a daemon loses when it crashes" under
  [Ring-buffer loss detection](#ring-buffer-loss-detection-edr-item-4). A daemon
  from before `after_crash` never writes it, and right after a crash the next one
  has not written its first report yet.
- **A daemon restart or upgrade raises `scratch_miss`.** The old hooks stay
  attached until the new ones are, so for a few seconds two exec programs
  run for each exec and share one map entry. The first one uses it up and
  the second counts a miss, though the first had all the inputs. This is
  read from the code; on a Debian 12 host (kernel 6.1) the counter rose by
  61 at one upgrade, by 18 to 20 at most earlier restarts, and never
  between restarts. A window with such a restart in it therefore reads as
  incomplete. A start after a reboot has no old hooks and added none.
- **`dir_walk_truncated` is not counted.** A file with `DIR_WALK_DEPTH` (4)
  or more directories between it and a class's directory is in no class,
  for the kernel that denies as much as for the one that records, and the
  counter rises on every open that deep on the host. Such a file is never
  in the record and never denied.
- **The two-class flag covers deny classes only.** `tamper` has
  `object_in_two_classes` only while a class that lost a file to the other
  has a deny rule (in any mode) in the recording policy, or, where both lost
  it, while one of the two has. An inode that two classes with only allow
  rules cancelled out left no record and no flag. A
  candidate that adds a deny rule on either class has a signature no
  report lists and exits 1. One that turns the existing allow rule into a
  deny keeps its signature (the action is not in it): if the hard link
  was removed since, `plan` exits 0 and the candidate would watch a file
  the record never held.
- **A catalogue change in the window is not checked.** The catalogue
  decides which programs are tagged. Opens by a program that was untagged
  before the change left no record, and the reports do not say when the
  catalogue changed.
- **Reading leaves SQLite's side files.** The store is opened read-only,
  and SQLite still creates an empty `-wal` and a `-shm` file next to a day
  file no other process has open, as `explain` and `coverage` do.

## Self-protection

A rare gap remains through which an agent with administrator rights could stop
trueroot.

- **What the daemon starts is protected as its child.** A tagged lineage is
  refused signals, resource limits, ptrace and the guarded `/proc` files of a
  scan worker or a helper as it is for the daemon, and everyone the signals the
  kernel sends for a file. The record says `daemon pid` with the pid of that process. Two things
  are not covered:
  - One that an earlier daemon left behind. Its parent is another process now,
    and nobody reads its answers.
  - One more way to stop a scan worker or a helper, or to end it. It is not
    refused, and recorded only when a tagged lineage takes it, not in every
    case. It cannot change an answer. But a scan worker that is stopped for
    `av_scan_timeout_s`, or ended twice on the same file, leaves that file
    without a verdict: it is counted, an `av_skip` event is sent, and the file
    is not tried again until it or the rules change or the daemon starts again.

- **A daemon started by hand from an agent is not a working one while
  enforcement is on.** It has the agent's tags, so at T2 its own programs refuse
  it its own files. It goes on running, but writes no `status.json`, opens no
  event store and starts no canary (one VM run, on fedora). Start the daemon with
  `systemctl start trueroot`: then systemd starts it, and it has no tag.

- **Freezing the daemon is reported and undone, not prevented.** Untagged
  root can SIGSTOP the daemon or freeze its cgroup. Until the watchdog's next
  pass (every 10 s) nothing is written. What happened meanwhile waits in the
  ring buffers, and a part of it can still be lost, telemetry before alerts,
  all of it counted:
  - What the rings have no room for: in the kernel's `drops.*` counters.
  - Telemetry that the rings did hold. When the daemon runs again it empties
    them faster than it can decode, and what the pipeline queue (4096
    records) has no room for is dropped, in `pipeline.queue_drops`. Only at a
    start is [such a backlog held](#records-that-wait-in-the-ring-at-start).
  - Alerts, once more than 1 MiB of them wait behind that queue: in
    `pipeline.queue_dropped_alerts` (see
    [Alerts under load](#alerts-under-load)).

  At T2 the signal itself is one of those records (next item): the daemon
  writes it if it runs again, not if it is killed first.
  Every pass that finds it stopped or frozen says so in the journal, and the
  feeds get an event about once a minute, but the daemon is restarted at most
  once an hour. Each pass is a sample of a few seconds at most: a freeze that falls
  between two passes is not reported. Whoever can stop the daemon can also
  stop the watchdog timer: alert on missing coverage events off the host
  too. The watchdog's event goes to the ECS and forward feeds, not to the
  store, so `trueroot coverage` does not show it; it carries `tier`,
  `tier_reasons` and `tamper`, and its counters are zero because it has none.

- **Work that hangs does not hold up the heartbeat.** The main loop beats.
  What it needs written, started or read from a directory is done by threads
  beside it, one for each kind of work, and it takes the last result it has.
  Five kinds are watched: writing `status.json`, confirming the boot, starting
  the canary, counting tasks in a tracing stop, and reading the scanner's
  state. One that takes more than 10 s is named in the journal, in `stuck` in
  `status.json` and in a coverage event, which is `degraded`, and `trueroot
  status` exits 1. When `status.json` itself is not written for 10 s, `trueroot
  status` begins with `NOT CURRENT` and exits 1 (`"current": false` with
  `--json`). A main loop that hangs still ends the heartbeat. So does a start
  that hangs before it, 90 s after the last step it finished, so enforcement
  ends that much later than `heartbeat_timeout_s`. The first policy load has no
  such limit: it beats however long it takes, normally 35 seconds at most (see
  "The time to load a policy grows with the files on the host"). The decoder and
  the threads for responses, the catalogue, file integrity and hook sites are
  not watched: `stuck` does not name them. A stop waits 10 seconds at most for
  file integrity, which is a process of its own, and then ends it. It waits for
  the decoder until 30 seconds after it began, and 5 seconds at least. Then it
  goes on without it (`stop_while_the_decoder_hangs`): the journal names the
  thread, the event store and the feeds write what they have, and what the
  decoder had not taken is lost. The journal has the number of records and
  alerts that found no room in the decoder's queue, but not of the 4,096 at
  most that were in it. The flow drain and a response that hangs are not waited
  for any longer than that. For the scanner it waits 15 seconds at most. The
  threads for the catalogue and hook sites are waited for without a limit, so
  one of them that hangs holds up the stop (from the code, not tested). No limit
  helps when a thread waits where `SIGKILL` does not end it: the process, and
  its lock, stay until that wait is over. What the thread for the catalogue asks
  of the homes, of the policy's directories and of the resolver file has a limit.
  A stop ends a load of the policy, but not a refresh of the catalogue that has
  begun: that takes 10 seconds at most.
- **A stop can cut off the response to a match.** After 15 s it does not wait for
  the scanner any longer. If the response has not ended by then, there is no
  `av_quarantine` event for it, only an `av_match`, though the file may already
  be in the quarantine and gone from its place (seen in a test). `trueroot
  quarantine list` shows it, and the journal has `does not end; not waiting for
  it`. By the limits in the code the two searches of a response take about 16 s
  at most, and a large file on a slow disk comes on top.

- **Another user of the host can hold up a start of the daemon.**
  - A daemon that runs is not held up. Measured on Fedora and AlmaLinux 9 for
    65 s, once with `av_enabled` and once without, `fim_enabled` off both times:
    no beat was older than 1 s in samples 10 s apart, a protected file was
    refused at 5 s, 45 s and 65 s, the events of programs that a user started at
    those times came, and no tamper was raised. A stop gets through as well:
    0.2 s to 0.3 s in the same measurement. The thread that checks the hook
    sites can be an exception (from the code, not tested).
  - A daemon whose program has begun to run gets through its start. Measured on
    Fedora, AlmaLinux 9 and Ubuntu 26.04 for 70 s, with `av_enabled` and
    `fim_enabled` off, for a daemon started by hand: no beat was older than 1.5 s
    in samples a second apart, a protected file was refused at 5, 15, 25, 35, 45
    and 60 s, and the daemon had attached what the one before it had. With both
    on, on Fedora, AlmaLinux 9 and Debian 12: the old daemon ended, no beat was
    older than 4 s, the file was refused at the same times, and a program that
    was started at the end was scanned.
  - But systemd has to start that program (after a crash, after a stop, with
    `systemctl restart`), and this can wait before the program runs. No change of
    the daemon can repair that. Measured on Fedora, AlmaLinux 9 and Ubuntu 26.04
    for 70 s with the shipped unit: no heartbeat for 69 s, and a protected file
    was refused at 25 s and could be read at 35 s, 45 s and 60 s. Afterwards the
    start went on by itself.
  - `systemctl` can wait there as well. On Fedora it then ended with an error
    and systemd had not been asked: the old daemon went on and enforced.
  - All this needs a kernel that gives the daemon a procfs of its own. Where it
    is refused, the journal has `no procfs of its own` at the start. Then every
    start can wait before its first heartbeat, and a stop can with `av_enabled`
    or `fim_enabled`, whatever `TimeoutStopSec=` says. The heartbeat goes on for
    at most 90 s of a stop, and `heartbeat_timeout_s` (30 s) after its end
    nothing is enforced. The old daemon keeps its lock, so no new one can start.
    A daemon that runs does without some lookups there: the event of a program
    that was started by a relative path keeps that path
    (`lineage.path_relative`), no parent is confirmed
    (`pipeline.parents_unchecked`), and a process whose exit record was lost
    stays in the table until it has to go. A Sigma rule that goes by the
    directory in `Image` or `ParentImage` can miss a program started like that:
    look for events with `lineage.path_relative` on such a host. The tag
    catalogue is not applied
    (`catalogue not applied` in the journal): what an earlier daemon applied
    since the boot stays, and without one nothing is tagged. All of this is from
    the code; only what the events say and that a start waits is tested, and not
    in a VM.
  - What says so: while no daemon runs, and during a start that waits, `trueroot
    status` says `not running` and exits with 3. A watchdog pass logs `daemon
    stalled` when a new daemon is there and the last heartbeat is too old, and
    nothing while that daemon still beats (measured with passes started by
    hand). But systemd starts the passes: while systemd itself waits there are
    none, and nothing is logged (from the code, not tested). During a stop that
    waits, `status.json` is not written, and `trueroot status` says `NOT CURRENT`
    and exits with 1 (from the code, not tested). `trueroot status` itself can
    wait (measured: no answer within 10 s).
  - What to do: end the processes of the user who does it, or reboot. That can
    wait too; then reset the host (not tested). Restart and upgrade while no user
    you do not trust runs anything on the host.

- **Only root can list the daemon's directories**: `/run/trueroot`,
  `/var/lib/trueroot` with `policy`, `av` and `sigs`, `/var/log/trueroot`, and
  those of the feeds wherever they are. The daemon takes the right to list and
  to write from group and others at its start; other users still read
  `status.json`, by its name. After an upgrade from a release before
  0.1.0-rc.5, restart the host once: until then a stop or a restart of the
  daemon can still be held up. The daemon warns when it finds a directory that
  everyone could list.

- **Untagged root is recorded in five places, and refused in one.** At T2, a
  process outside every guarded lineage (no `AGENT`, `PKG_INSTALL`,
  `AGENT_UNSAFE_LAUNCH`, `ORPHAN_OF` or `HANDOFF` tag) that loads a kernel
  module, a kexec image or a BPF program of the types below, sends the
  daemon a signal that stops it, or moves it to another cgroup, leaves a
  `self_protection` record with `record_only: true`, mode audit, severity low, or medium for a signal that
  neither systemd nor the watchdog sent
  (`selfprot_untagged_recorded`). The action goes ahead whatever
  `enforce_enabled` says. The one refusal is a signal the kernel would send
  the daemon, or a process it started, for a file (next item). The limits:
  - It is an indicator, and it says what was asked for, not that it worked:
    the kernel can still refuse the load. Some kernels (6.8 and 7.0, by
    their source) ask the `bpf` hook before they check privileges, so an
    ordinary user's failed attempt leaves a record too. There, any user who
    may call `bpf(2)` can put up to 32 low alerts per 10 s on the alert
    feed, and turn coverage `degraded` by going over that. The record names
    the process, not the module.
  - Routine loads are recorded as well: `modprobe` started by udev or the
    kernel, systemd's and container runtimes' cgroup programs, trueroot's
    own programs as it starts. There is no allow list, since a name proves
    nothing. Repeats by one process are collapsed as for refusals, and each
    hook leaves at most 32 records in 10 s for root and 32 for everyone
    else. What is over that is counted in `drops.record_only_limited`, and
    coverage reads `degraded` when it rises. A burst of module loads at
    boot can do that.
  - Root here is effective uid 0 in the initial user namespace, whatever
    its capabilities. Uid 0 in a container without a user namespace of its
    own shares root's 32: where the kernel asks the hook first (above) and
    seccomp lets the container call `bpf(2)`, its failed loads can use
    them up, and the host's root is then only counted. A `modprobe` the
    kernel starts for a user (autoload) counts as root's too.
  - The record of a SIGKILL that ends the daemon is best effort: the daemon
    may be gone before it reads it. What is still in the pinned ring then
    waits for the next start; what the daemon had read is lost. The record
    of a SIGTERM or SIGINT is delivered before the daemon exits, unless the
    stop runs into a limit (see
    [Records that wait in the ring](#records-that-wait-in-the-ring-at-start)),
    the sender is over the 32 records above, or the host is overloaded: both
    rings are full, or the pipeline queue and the room for alerts behind it
    (see [Alerts under load](#alerts-under-load)) are full when the reader
    takes the record just before it sees the stop. That last loss is
    counted, but `status.json` is not written again after a stop, so the
    count is not seen.
    systemd stopping the unit sends such a signal. A reload (SIGHUP) is not
    recorded.
  - The signals that count as stopping the daemon are all but 0, SIGHUP,
    SIGPIPE, SIGCHLD, SIGCONT, SIGURG and SIGWINCH. A few of them do not
    always: SIGTSTP, SIGTTIN and SIGTTOU freeze a daemon started from a
    shell but not one that systemd started, and SIGBUS and SIGSEGV end it
    only when sent twice. They are medium all the same, since nothing sends
    them to it in normal work.
  - Low for a signal means that the sender was PID 1 of the host (a
    container's PID 1 has another pid there) or the watchdog: the daemon's
    own executable, by inode, run as `trueroot watchdog`. It does not mean
    that nobody asked for it. `systemctl stop`, `restart` or `kill` by an
    admin has systemd send the signal, so it comes from PID 1 and stays
    low; the record does not say who ran it. Root can also make either of
    the two send one. On btrfs and bcachefs another file can have the
    executable's (device, inode) key, a snapshot's copy of it for one, and
    then passes for it. Anything else that kills the daemon, such as
    `systemd-oomd` or `earlyoom`, reads as medium.
  - The watchdog's own SIGKILL reads as medium when the daemon that reads
    the record did not see the watchdog start: its exec record was lost, or
    read by the daemon that was killed. The second is the usual case when the
    daemon's main loop hangs and the rest of it still runs; the watchdog
    kills such a daemon after more than 5 minutes, at most once an hour. It
    also reads as medium when the executable is replaced while that watchdog
    pass runs.
  - Nothing else untagged root does is recorded by these hooks. No such
    record is left by its write to `cgroup.kill` or `cgroup.freeze` of the
    daemon's cgroup, neither of which passes the signal hook (read in the
    kernel source at 5.14, 6.8 and 7.0; not tested), by a ptrace of the
    daemon, by a resource limit set on it, by opening its maps, programs or
    links, or by unmounting the bpffs that holds its pins. The watchdog and the tamper check may still
    report the effect (a daemon that is dead, traced or hung, a missing
    link pin), but not who caused it.

- **Signals the kernel sends for a file are refused to everyone.** A process
  can have the kernel signal another one when a file becomes ready
  (`F_SETOWN`, `F_SETSIG`, `O_ASYNC`). The daemon, its scan workers and its
  helpers use none of that, so at T2 every such signal to one of them is
  refused (`file_send_sigiotask`). The record
  names the process that was running when the file became ready: a kernel
  worker for a terminal, any process at all for a device interrupt. It need
  not be the one that set this up. Processes outside every guarded lineage are
  not told apart when repeats are counted: for each target and signal the first
  is recorded, and within 10 s of its record those of all such processes are
  only counted (`suppressed` in the next record).

- **Resource limits are guarded, speed is not.** At T2 a tagged lineage
  cannot set a resource limit (`prlimit`) on the daemon, a scan worker or a
  helper, whichever limit it is and in either direction (`task_setrlimit`). The
  daemon and its workers still set their own. The limits:
  - The daemon starts with the limits that systemd gives it. The unit names
    none, and trueroot does not watch those of systemd. `Limit...=` lines in a
    drop-in for the unit fix the daemon's own (from the code and systemd's
    manual, not tried).
  - A tagged root can still slow these processes down. That is neither refused
    nor recorded. The watchdog sees a daemon whose heartbeat stops, not one that
    is only slow.
  - Untagged root may set any limit, and that is not recorded (above).
  - A kernel without the hook loses this guard and no other. The hook is then
    listed in `hooks_failed`, and coverage reads `degraded`.

- **The daemon's cgroup is guarded on cgroup v2 only.** At T2 a tagged
  lineage cannot open for writing any control file of the daemon's cgroup or
  of one below it, nor those of the cgroups above it, except the three a container tool
  writes there for its own cgroups (`cgroup.procs`, `cgroup.threads`,
  `cgroup.subtree_control`). The limits:
  - cgroup v1 hierarchies, the freezer among them, are not covered, neither
    by the guard nor by the watchdog's thaw.
  - Eight levels are covered: the daemon's own cgroup and seven above, and
    eight below. A unit started by systemd is two levels deep. The root
    cgroup is left out; it has no freeze or kill file.
  - Cgroups beside the daemon's are not covered: others in `trueroot.slice`,
    which would share what the slice keeps for the daemon, and `system.slice`
    with the watchdog in it. By default only root can write there.
  - In a cgroup namespace the daemon sees its own cgroup as the root, and has
    neither the guard nor the thaw.
  - A mount over the daemon's cgroup directory is not refused. The watchdog
    does not write through one that is not cgroup v2, and reports it when it
    sees it at both ends of its look.
  - The check is made when a file is opened. A descriptor opened before the
    daemon started, or before it was moved into that cgroup, still writes.
  - A move of the daemon is recorded, not refused: the kernel's hook for it
    comes after the fact. To refuse it, trueroot would have to refuse a tagged
    lineage every open of a `cgroup.procs` for writing, which container tools
    need. The guard follows the daemon to the new cgroup. A
    move of a single thread is recorded too.
  - A kernel without `super_block.s_magic` or `kernfs_node.id` in its BTF
    loses this guard and no other. If only the `cgroup_attach_task`
    tracepoint cannot be attached, a move is not recorded and the guard stays
    on the cgroup the daemon started in. Either way the hook is listed in
    `hooks_failed` and coverage reads `degraded`.

- **A hang shows only through the heartbeat.** At tier Tx the daemon has no
  heartbeat, so the watchdog reports it when it is stopped or traced, but not
  when it hangs. The same holds while the pinned links are missing; if only
  the heartbeat map cannot be read, every pass logs a warning.

- **The memory cap and CPU weight are provisional.** `MemoryMax=1G` rests on
  2.5 days on one host, not on a soak of a week or on servers of several
  kinds.

- **The daemon's program stays in memory, about 16 MiB that a host cannot take
  back.** Before the kernel ends a process of a unit at its memory cap it takes
  back the unit's page cache, and the program file is part of that. A daemon
  that has to read its own code again and again stands still, and past
  `heartbeat_timeout_s` nothing is enforced until the next one beats. So the
  daemon locks what the file has in memory and it cannot write, each page from
  its first use on: about 16 MiB when it was ready and a minute later, on
  AlmaLinux 9 and Debian 13, and never more than 37.5
  (`program_stays_in_memory`). The kill then came within 0.5 s of the cap in all
  24 rounds, three on each of eight systems (`kill_at_the_cap_comes_at_once`).
  What the daemon had read last is lost all the same ("What a daemon loses when
  it crashes").
  - So when the daemon reaches the cap, the kernel ends it at once, systemd
    starts the next one, and the policy stays in force. Tried with a policy in
    force, on AlmaLinux 9 and Ubuntu 26.04, with `trueroot-watchdog.timer` on
    and off in turn: in 30 rounds the oldest heartbeat was 1.6 s, and a process
    that the policy refuses could open its file in none of 390 tries. NixOS, and
    a host with less than 1 GiB of memory, were not tried.
  - That is without swap. With swap the kernel first writes the daemon's data
    there: the kill came 1.5 to 1.6 s after the cap on AlmaLinux 9 with a swap
    file of 1.5 GB, and 9.5 to 12.4 s after it on Fedora with its own swap in
    compressed memory. The daemon went on beating every second until then.
  - **A unit with a lower `MemoryMax=` of its own needs more room to start**: in
    test VMs with 4 CPUs and no swap 144 MiB were enough, more CPUs need more.
    With 128 and 136 MiB on Ubuntu 26.04 the daemon started without the lock
    within 4 s; with it the kernel ended all eight starts, so such a unit never
    gets a daemon that runs. On AlmaLinux 9 it ended four of six at 96 to 104
    MiB. The shipped unit allows 1 GiB.
  - Where the kernel refuses the lock (a unit with neither `CAP_IPC_LOCK` nor
    `CAP_SYS_RESOURCE` and too low a `LimitMEMLOCK=`, or a seccomp filter that
    answers with an error) the daemon starts all the same. One line of its
    journal says `the program is not locked in memory`, and `trueroot status`
    does not. The standstill is then possible, as it was in 0.1.0-rc.5, which
    has no lock. With `trueroot-watchdog.timer` stopped, that release stood
    still for 63 to 109 s on AlmaLinux 9, in each of seven rounds, and from
    about 30 s on nothing was enforced until the next daemon was up. A daemon
    with two scan workers and no lock stood still there for more than 140 s.
    With the timer running, as the installer sets it up, it was at most 9.4 s on
    AlmaLinux 9 and 4.7 s on Ubuntu 26.04, and enforcement went on: a pass of
    the watchdog ends the standstill. On Ubuntu 24.04, Fedora, Debian 12 and
    Debian 13 none was seen, but for up to 2.0 s on Fedora with two scan
    workers, and on Amazon Linux 2023 none in the one round that was run.
  - Programs that start and accesses that are refused during such a standstill
    can be missing from the events, and no counter says so. With the timer
    running it was often nearly all of them on AlmaLinux 9, and at most 16 of
    110 programs on Ubuntu 26.04.
  - Leave `trueroot-watchdog.timer` running, with the lock too: `systemctl
    is-active trueroot-watchdog.timer` must say `active`. Its passes are what
    keeps such a standstill short where the lock is refused.
  - A `SystemCallFilter=` of your own that does not allow `mlock2` and sets no
    `SystemCallErrorNumber=` ends the daemon at every start, before it says
    anything. The shipped unit has no filter. An allow list with
    `@system-service` lets `mlock2` through.
  - Nothing else is locked: not the daemon's data, which can go to swap, and
    not its scan workers, which run the same file.

- **A host that runs out of memory** loses other processes first. The unit
  sets `OOMScoreAdjust=-999`, and `MemoryMin=256M` on the unit and on its
  slice, `trueroot.slice`, keeps the kernel from taking that much back from
  it. Measured once each on Ubuntu 26.04 and Fedora, in VMs with 4 GB, with
  the memory full for 180 s: a daemon that was already
  running, with 82 to 123 MB in its unit, was not killed, and its oldest
  heartbeat was 1.0 s and 4.7 s. Measured again on Ubuntu 26.04, alone on a
  quiet machine, it was 4.3 s, and 9.7 s with 360 MB of page cache beside the
  daemon. In those last 180 s the watchdog, which runs every 10 s otherwise,
  finished two passes, and two more ended at its limit of 30 s. Enforcement
  can still stop:
  - **A daemon that dies while the memory is full can stay away for more than 30
    s** (`heartbeat_timeout_s`), above all if systemd has no memory of its own
    (below). From then on nothing is enforced until the next one beats: a
    process that the policy refuses can open its file. If the watchdog has
    removed the links of the dead one, the policy refuses nothing for longer:
    until the next one has attached the programs that refuse, after its first
    beat and the seeding. A crash can end the daemon, and so can the unit
    reaching its own `MemoryMax=` (also while the host has memory left), the
    watchdog after about 5 minutes without a heartbeat, or one of the programs
    and settings named below.
    - **With memory kept for systemd the next daemon was there in time.**
      `install.sh` writes a drop-in for PID 1 with `MemoryMin=64M` ([Memory for
      systemd](usage.md#memory-for-systemd)). With it the next heartbeat came
      1.9 to 7.4 s after the kill on Fedora and 1.3 to 5.0 s on Ubuntu 26.04, in
      eight rounds each, four of them after a reboot with the file, and 1.0 to
      1.4 s on AlmaLinux 9 and Debian 12, in four rounds each. The memory stayed
      full for 90 s after each kill, and the agent could not open the file.
      These were first crashes: from the seventh on, systemd 254 or later waits
      14 s longer ("The restart delay does not shrink again by itself", below).
    - If systemd itself needs much more than 64 MB, that helps less. With about
      8400 loaded units it used 118 to 122 MB, and the next heartbeat came after
      9.4 to 20.9 s on Fedora and 1.1 to 6.7 s on Ubuntu 26.04 (four rounds
      each). With a longer restart delay on top that can be more than 30 s.
    - **Without that file enforcement came back on Fedora only when there was
      memory again.** So it is with rc.5, and where the host switched the
      setting off. The memory was full for 130 s, and the daemon was killed 10
      to 16 s after that began. In all ten rounds the next heartbeat came when
      the memory was free again, 115 to 121 s after the kill. That is the length
      of the test and not of the outage: no upper bound was seen.
    - Without it on Ubuntu 26.04 the next heartbeat came within 19 s in eight of
      ten rounds. In one it came after 24 to 38 s, and the file could not be
      opened in any of 328 tries. In one it came after 120 s, when there was
      memory again: the next daemon had been there after 39 s and stood still,
      and the file could be opened in 332 of 483 tries.
    - In an earlier series, also without it, the memory stayed full for 180 s
      after the kill, nine rounds on each system. Enforcement stopped in all
      nine on Fedora and in two of nine on Ubuntu 26.04, and the oldest
      heartbeat was 183 s and 181 s.
    - How it was measured: in VMs with 4 GB, two side by side on a machine that
      did nothing else, with all the memory held by another program. The test
      ended the daemon with SIGKILL; it was not the kernel that chose it. In the
      rounds without the file the daemon was one from before its program was
      locked in memory (above). The test had to wait for memory too, in the
      first of these series for up to 16 s at a time, so a single time can be
      wrong by that much. Without the file no other system was tried, and with
      it none of the other four. More memory and a kill by the kernel were not
      tried.
    - A shorter delay before the restart does not help: with `RestartSec=100ms`
      in place of 1 s the next heartbeat came within 30 s in none of ten rounds
      on Fedora and in nine of ten on Ubuntu 26.04.
  - **Do not count on a warning while the memory stays full.** The watchdog and
    `trueroot status` need memory too. In our tests they mostly answered only
    when it was free again, and in some outages the watchdog said nothing. If
    `trueroot status` does not answer, treat that as an alarm.
    - The watchdog on Fedora, in 17 outages of about 120 s (in eight of them
      with the shorter delay): in 14 the journal had `host UNPROTECTED` 0.2 to
      0.3 s after the memory was free again, and in three it never had, because
      the next daemon was there first.
    - The watchdog on Ubuntu 26.04, in three outages (in one of them with the
      shorter delay): in one it logged `daemon stalled` during the outage, 81 s
      after the kill, and in two nothing. The `last heartbeat` in that line
      counts from the start of the new daemon: it said 42 s.
    - `trueroot status`, asked once on each system during the outage, answered
      after 85 s on Fedora and 83 s on Ubuntu 26.04, about when the memory was
      free again. The answer was right: `not running`, exit code 3.
  - Only the first 256 MB of the unit are kept, and everything in it counts:
    the daemon, its scan workers, the page cache of the files they read, and
    the kernel memory of the BPF programs with their notes of execs ("Skipped
    runs of the exec, fork and exit programs", below). After a start that was
    about 100 MB. After 2.5 days on one host the daemon alone had about
    200 MB, with 360 MB of page cache beside it, and scan workers come on top.
    Nothing is promised above 256 MB. The unit can grow past that under load,
    and a host that then runs out of memory may be without enforcement for a
    time. That was not measured.
  - Other processes cannot get back what the unit uses of the 256 MB: up to
    half of the memory of a host with 512 MB, a quarter with 1 GB. No host of
    that size was tested. Swap is not turned off for the daemon.
  - Nor can they get back up to 64 MB of what systemd (PID 1) uses. After a
    start that was 55 to 60 MB on Fedora and Ubuntu 26.04, 40 to 44 MB on
    AlmaLinux 9 and Amazon Linux 2023, and 4 to 9 MB on Debian and Ubuntu 24.04.
    Most of the large values is page cache, which the kernel would take
    otherwise. In VMs without trueroot and without swap, one program that took
    all the memory got 576 to 582 MB in place of 620 to 624 MB on Fedora with 1
    GB, straight after a start (three each), and 146 to 150 MB in place of 166
    to 168 MB with 512 MB, where the memory had been full before (four each). To
    switch it off see [Memory for systemd](usage.md#memory-for-systemd).
  - `MemoryMin=` has no effect with cgroup v1, without the file
    `trueroot.slice`, or when a drop-in puts the unit in another slice. The one
    for systemd has none with cgroup v1 either.
    `trueroot status` does not show that. With the score alone the oldest
    heartbeat was 113 s on Fedora.
  - systemd-oomd and other programs that end processes or whole cgroups when
    memory is short follow rules of their own. `vm.oom_kill_allocating_task=1`
    makes the kernel end the process that asks for memory, which can be the
    daemon, and `vm.panic_on_oom` stops the host. What they do was not tested;
    systemd-oomd was running in the Fedora VM.

- **A host-wide `/etc/malloc.conf` reaches the daemon.** Its allocator is
  jemalloc, which reads its options from the environment variable
  `MALLOC_CONF` and from the target of the symlink `/etc/malloc.conf`. The
  shipped units unset the variable; nothing in a unit or in the binary turns
  the symlink off. Options set there for another program change the daemon's
  memory use, and with `abort_conf:true` plus an option this build lacks
  (`prof:true`) every `trueroot` process, scan workers included, aborts at
  start. Only root can create the link. A `trueroot` command run by hand
  obeys the variable too.

- **The restart delay does not shrink again by itself.** With systemd 254 or
  later the first restart comes after 1 s and each further one later, up to
  15 s. systemd counts all of them since the unit was last started by hand. So
  from the seventh crash on every restart waits 15 s, also when the daemon has
  run without a fault for a long time before it. Measured on Fedora and Ubuntu
  26.04: 15.0 s, also after 120 s without a fault; a longer time was not tried.
  On AlmaLinux 9 and Debian 12, with systemd 252, every restart waits 1 s.
  - **Half of the 30 s of `heartbeat_timeout_s` is then gone before the next
    daemon starts.** On hosts with free memory that was enough: its first status
    came 17.2 to 18.4 s after the crash (measured), and it beats before that
    (from the code; the time was not recorded). The host fails open if the
    wait and the start together take longer than 30 s, so also if that next
    daemon dies before its first heartbeat: the second wait uses up the rest
    (calculated, not measured). With a `heartbeat_timeout_s` of 15 or less the
    host fails open at every such restart (calculated, not measured).
  - While the memory of the host is full, the 15 s come on top of the times in
    "A host that runs out of memory", above. Those are from first crashes after a
    start by hand; a seventh was not measured there.
  - `systemctl show -p NRestarts -p RestartUSecNext trueroot` says where the
    host is: with 6 or more restarts the next one waits `15s`. `systemctl
    reset-failed trueroot` sets the count back to 0 and leaves the daemon
    running (tried with systemd 262 on another unit). `systemctl restart
    trueroot` sets it back too (measured).

- **`install.sh` can wait for other programs.** Closing the daemon's
  directories to other users, and looking up who has them open, has a limit of
  10 s for each step, and of 2 s more if the host's name service does not
  answer. The script refuses and installs nothing at such a limit, and also if
  a program of another user has one of them open. So another user can hold up
  an upgrade; the message names the process, or the users it can be. If the run
  was to repair an upgrade that was killed, the version from that one, which has
  not passed the check, runs on.
  The script's own writes have no limit: if another program is busy with a
  directory it writes to, the script can stand still there without a message.
  Meanwhile the version that was installed runs on, or, while the script puts
  that one back, the new one that was not accepted. If the script does not end,
  restart the host and run it again.

- **An upgrade to a version that does not get healthy can leave a time without
  enforcement.** From `heartbeat_timeout_s` (30 s) after the last heartbeat on,
  nothing is enforced.
  - A version that crashes at its start gets 10 s, or until its first crash if
    that comes later. Then `install.sh` puts the previous one back, which
    normally beats again before the 30 s are over. It does not if you have set
    `heartbeat_timeout_s` much lower, if the first crash comes late, or on a
    very busy host.
  - One that runs and does not beat gets 60 s, as a busy host can need that
    long to load the programs of a good version. If it never beats, nothing is
    enforced from 30 s after the last heartbeat until the previous one is back,
    about half a minute (from the code, not tested).
  - One that runs but cannot load its programs (tier Tx) removes those of the
    version before. `install.sh` then puts the previous one back at once, but
    nothing is enforced until that one has loaded its own: 6 and 10 s in two
    tests in busy virtual machines.
  - One that runs at a lower tier than the upgrade has to reach, T1 on a host
    that had T2, has removed the blocking programs of the version before as
    well. It gets the whole 60 s, so for about a minute nothing is blocked:
    55 and 59 s in two tests.

- **The sixteen self-protection hooks report nothing below T2.** They are LSM
  programs with no fentry twin, and one tracepoint that is attached only
  beside them; at T1 and T0 `self_protection.state` is
  `off` with the reason, and only the `trueroot.self` file class reports
  (through the inode twins). "Open for the owner" item 4.

- **A tagged lineage cannot load kernel code, with gaps.** The `bpf` hook
  refuses `BPF_PROG_LOAD` of the program types that run as kernel code
  (kprobe, tracepoint, perf_event, raw_tracepoint and its writable form,
  tracing, struct_ops, ext, lsm) and of those that from 6.13 can call
  `bpf_task_from_pid` + `bpf_send_signal_task` (sched_cls, xdp, cgroup_skb,
  syscall): run on demand by `BPF_PROG_TEST_RUN`, that kfunc kills the
  daemon and `task_kill` never sees it. `kernel_read_file` and
  `kernel_load_data` refuse modules (compressed ones too: id 7 from 6.19)
  and kexec images, from a file or from memory (`selfprot_tagged_denied`,
  cases `prog_load_*`, `finit_module`, `finit_module_compressed`,
  `init_module`). `kernel_module_request` refuses every module autoload
  (`request_module`), which the kernel asks for in the requester's context
  and then loads from a `modprobe` outside the lineage, where
  `kernel_read_file` cannot see the tag (`selfprot_module_request`). What
  still passes:
  - Socket filter, the other cgroup types, sk_lookup and netfilter
    programs load, so rootful podman and crun keep their cgroup-device
    programs (case `prog_load_cgroup_device`).
  - Firmware, IMA policy and certificate reads pass (ids 1, 5, 6).
  - Lockdown requests (`locked_down`) are not decided. tracefs probe
    events and the pins' bpffs are, below.
  - Untagged root is never refused (the threat model trusts it); its loads
    are recorded, above.
  False denies: a tagged `bpftrace` or `perf` with BPF, and tagged tc or
  XDP tooling (`tc ... bpf`, `ip link ... xdp`), are refused, which is
  wrong for an agent that legitimately traces or shapes traffic. Tagged
  code can no longer trigger the autoload of a filesystem, protocol family
  or netdev type that is not loaded yet: a tagged `ip link add x type
  dummy` with `dummy` not loaded exits 2 with `Error: Unknown device
  type.` (case `tagged_refused`). A first `mount -t <fs>` of a modular
  filesystem and a first `socket()` of a modular protocol family go
  through the same request and should fail the same way (not run). Once
  the module is loaded (at boot, by an untagged process), the same calls
  work. Every request is refused whatever the module: the name alone does
  not say whether the module could drop events. Tagged container tooling
  whose first run needs `overlay`, `veth`, `bridge` or `nf_tables` and
  finds them unloaded is likely refused too (inferred, not run), and each
  refused request is a record, so a tagged program that retries an
  autoload in a loop floods the log. The
  module and kexec ids were seen to decide on debian12 (6.1); the new
  program types and id 7 on fedora (7.2); the other legs are not yet run.
  Module autoload was seen to decide (enforce and audit) on fedora (7.2),
  debian12 (6.1), alma9 (5.14) and ubuntu2404 (6.8); NixOS is not run.
  These two refusals, tracing program loads and module autoload, get no
  exception, by the owner's decision (2026-12-09): they are the surfaces a
  tagged root would use to blind the sensor. An agent that needs
  `bpftrace` or a module that is not loaded yet goes through a human, in
  an untagged shell. On the dogfood box (debian12 6.1, audit, one
  scripted AGENT-tagged run after the relief below), these were the only
  refusals that would break a tool: a one-shot `bpftrace` tracepoint
  probe left two records (program loads of type kprobe and tracepoint),
  and `ip link add probe0 type dummy` left one (module autoload).

- **Before #93, a tagged lineage could load a module through autoload.** From an
  AGENT-tagged shell, `ip link add probe0 type dummy` loaded `dummy.ko`
  with no refusal and no record, right after an untagged
  `modprobe -r dummy` (exit 0) had unloaded it; a tagged `modprobe dummy`
  in the same run was refused at `kernel_read_file`. The kernel's
  `request_module` starts `modprobe` as a usermode helper, outside the
  tagged lineage, so the module read is by an untagged task. The same path
  serves every autoload the kernel asks for (a filesystem at `mount`, a
  protocol family at `socket`, a netdev type at `ip link add`); only the
  netdev case was run. Verified on fedora 7.2, enforce, one probe run.
  Closed by the `kernel_module_request` guard (#93), which refuses every
  autoload a tagged lineage asks for; see above.

- **Tagged BPF and perf tooling loses more than its own loads.** Seen from
  an AGENT-tagged shell, each beside an untagged control that worked:
  - `bpftool prog list`, `map list` and `link list` exited 255 at the
    first trueroot id (`Error: can't get prog by id (173): Operation not
    permitted`). trueroot's own maps, programs and links now answer a
    tagged get with `ENOENT` instead of `EPERM`, by id or by pin, so a
    walk over every id skips them as if they were gone: a tagged process
    is told they are absent, not that it was refused (the record is
    unchanged). The `pids` column is still gone (bpftool's pid iterator
    is a tracing program, which the `bpf` hook refuses to load). The
    walk is checked in `selfprot_tagged_denied` with a helper that skips
    `ENOENT` and stops at any other error, as bpftool's list does. bpftool
    itself was rerun only in audit mode (dogfood box, debian12 6.1, one
    scripted AGENT-tagged run): `prog list`, `map list` and `link list`
    left 2, 1 and 2 records. In audit mode the gets succeed, so that run
    shows the record count, not the `ENOENT` skip.
  - A read-write `BPF_OBJ_GET` is refused for every pin, not only
    trueroot's: before the path is resolved the `bpf` hook cannot tell a
    link pin (whose fd could detach trueroot's hooks) from any other. A
    read-only or write-only get is allowed, since the kernel opens a link
    or program pin only read-write and `bpf_map` still decides a map pin
    by id. So a tagged process can read its own map pins, but cannot
    reopen its own pin of a program it was allowed to load: `bpftool prog load dev.o /sys/fs/bpf/probe_dev type
    cgroup/dev` (cgroup_device is allowed) exits 255 with `bpf obj get
    (/sys/fs/bpf/probe_dev): Operation not permitted`. Verified on fedora
    7.2, enforce, one probe run.
  - `perf trace` exits 0 but loses its BPF-augmented argument decoding:
    the `augmented_raw_syscalls_bpf` skeleton is refused (`-EPERM`), so
    paths print as pointers (`filename: 0x8df54224`) where the untagged
    run prints the string. Verified on fedora 7.2, enforce, one probe
    run.
  - `perf record -e sched:sched_switch -a sleep 0.1` succeeds but left 170
    denied `self_protection` records: 29 `bpf_prog` on trueroot's program
    ids and 141 `ptrace_access_check` on "daemon pid N, ptrace mode 9"
    (`PTRACE_MODE_READ | FSCREDS`, without the `NOAUDIT` bit that quiets
    `ps`). That perf's system-wide enumeration of processes and BPF
    programs makes them is inferred, not traced. Verified on fedora 7.2,
    enforce, one probe run, before the collapse below. Repeats are now
    collapsed in the kernel: within 10 s of a record, the same refusal by
    the same process (keyed on tgid, hook, target, detail and the
    `probe_shaped` mark; the by-id gets `bpf_prog`, `bpf_map` and the link
    case of `bpf` on tgid and hook only, naming the first id) is counted,
    not recorded, and the first record after the 10 s carries the count in
    `lineage.self_protection.suppressed`. Every repeat is still refused.
    So the 141 ptrace checks should leave one record and the 29 program
    gets one. On the dogfood box (debian12 6.1, audit, one scripted
    AGENT-tagged run) the same `perf record -a` left 3 records: one
    `bpf_prog`, one `ptrace_access_check` and one `proc_file_open` on the
    daemon's `maps`. None carried `suppressed`, because perf exited inside
    the window (the first limit below). Enforce mode was not rerun. The
    collapse is
    checked in `selfprot_tagged_denied` with a helper (50 opens of
    `/proc/<daemon>/mem` from one process, then one more after 11 s: two
    records, the second with `suppressed` 49; and a walk over every id of
    each kind: one record). Limits: a repeat whose record would come after
    the window but never does (the process exits first) leaves its count
    unreported; a process that forks per attempt gets a record per fork,
    as before; a reused pid within 10 s inherits the old process's window
    (the key is the tgid, not its start time); `SELF_SEEN` is an LRU of
    4096 keys, so under more distinct keys an evicted one records again;
    and two CPUs racing on one key can drop a count or emit a duplicate.
    File signals from processes outside every guarded lineage are counted
    together for each target and signal, whichever process sends them; if no
    further one follows after the 10 s, the count is not reported.
  - Every libbpf-based tool adds 1 to 5 denied `bpf` records from libbpf's
    feature probes, whether or not the tool's own work is refused.
    Verified on fedora 7.2, enforce, one probe run. Such a load (at most 8
    instructions, an empty `prog_name`) is now marked `probe_shaped` in
    `lineage.self_protection`, so a feed or rule can rank it down; it is
    still refused and recorded, since a tiny unnamed kprobe program can
    still signal or kill the daemon. Which probes libbpf makes was not
    traced: the marker is checked only with helper loads (2 instructions
    and no name: marked; a name, or 16 instructions: not).

- **The daemon's `/proc` files: a named set, decided at `file_open`, not
  yet run on any leg.** Before this guard, `selfprot_tagged_denied`
  (`w1t11c`) saw fedora (7.2) read `/proc/<daemon>/environ` from a tagged
  shell although `ptrace_access_check` (mode 9, `PTRACE_MODE_READ |
  FSCREDS`) returned `-EPERM` and recorded `denied`; alma9 (5.14), debian12
  (6.1) and ubuntu2404 (6.8) refused it with `EACCES`. The cause, read in
  upstream commit 0c555a3c1bc9 ("mm,procfs: allow read-only remote mm
  access under CAP_PERFMON", said to be in 6.15; the release was not
  checked): `mm_access()` grants read mode to a `perfmon_capable()` caller
  after `ptrace_may_access()` refuses, and nothing in between is an LSM
  hook about the target. `proc_file_open` (on `file_open`, which runs
  before the file's own `open` calls `mm_access()`) now refuses, with
  `EPERM`, a tagged open of `environ`, `maps`, `smaps`, `smaps_rollup`,
  `numa_maps`, `pagemap` or `auxv` of any thread of the daemon
  (`/proc/<tgid>/`, `/proc/<tid>/`, `task/<tid>/`), and a tagged open of
  any of its `/proc` files for writing (`oom_score_adj` would make it the
  OOM killer's first choice). What still passes:
  - Every other read: `stat`, `status`, `cmdline`, `comm` and the rest, so
    a tagged `ps` or `top` still lists the daemon and makes no records.
    `mem` (attach mode, not granted by that commit) stays with
    `ptrace_access_check` and its `EACCES`, as do `fd/`, `ns/` and the
    other ptrace-checked links, which open some other file.
  - `process_madvise(2)` on the daemon, which the same commit opens to
    `CAP_PERFMON` and which is no file open. It changes paging advice; it
    reads nothing.
  - Anything after a clean stop: the daemon's tgid in `CONFIG` is zeroed,
    as for the other process hooks.
  The guard needs the procfs inode's layout (`proc_inode.pid`,
  `proc_inode.vfs_inode`, `pid.tasks`, `task_struct.pid_links`,
  `super_block.s_magic`) from BTF; a kernel without one loses only this
  group. Those resolved on the build host (7.3.7).

- **trueroot's own BPF objects are guarded by id once the daemon has
  written their ids** into `SELF_IDS`: those of its maps before it attaches
  anything, of each link right after it is attached, of the five programs it
  attaches before seeding (the four core ones and the one that notices code
  from files that not only root can write) each with its link, and of its
  other programs once every hook is attached. The links of the daemon before
  it keep their ids there until the kernel has freed them, for at most 2 s;
  its programs do not, since a program's fd detaches nothing. The map has
  room for 256 ids. If one does
  not fit or cannot be read, the log names it, `self_protection.state` is
  `partial` with the reason, and coverage reads `degraded`.
  - At a restart the programs of the daemon before it refuse a tagged
    process by these ids. At a first start nothing does until the
    self-protection hooks are attached, after seeding.
  - An object is not guarded in the moment between its creation and the
    write of its id.
  - After seeding, until every hook is attached (1 to 6 s in our VM runs),
    the new programs attached since are not guarded, nor are old programs
    whose place in the map the new ids took. With the most hooks that
    includes the programs from before seeding at the very end, the core ones
    last. All links and maps are.
  - If the daemon dies in that time, those old programs stay without their
    ids until the next complete start. The links and maps keep theirs.
  - `trueroot status` prints that reason but still exits 0, so `install.sh`
    accepts such a daemon. A script must read
    `status.self_protection.state` from `trueroot status --json`.
  - Going back from 0.1.0-rc.7 or 0.1.0-rc.6 in one step is supported to
    0.1.0-rc.4 at the oldest. These four releases remove old ids before they
    add new ones, so between 0.1.0-rc.7 and any of the others at most 221
    rows are in use in every shipped profile, there and back (computed).
    0.1.0-rc.3 installed over 0.1.0-rc.5 adds its ids first. With the server
    profile on Fedora (measured), Ubuntu and Debian 13 (computed) they need 257
    rows. One of its links then has none, and as it does not get to the removal,
    after the next restart of the daemon none of its 45 programs and 45 links
    has, until a reboot. `self_protection.state` still says `enforce`. The same
    holds if `install.sh` puts rc.3 back after a failed upgrade: reboot, as it
    says.
  - After a rollback from 0.1.0-rc.4 to 0.1.0-rc.3, reboot. rc.3 writes its ids
    before it deletes those of rc.4. With the server profile that takes all 256
    rows on Fedora (measured), Ubuntu and Debian 13 (computed). If rc.4 was
    killed or crashed while it still kept the rows of the old links, there are
    too few on every distro (computed, not run): rc.3 then leaves some or all
    of its programs and links unguarded at every start until the reboot, and
    its state still says `enforce`. The same can happen after a crash while
    rc.4 attached its hooks, if that start had also replaced a map, as after
    a change of `ringbuf_bytes`: with 48 hooks one id too many (computed),
    and one more for a map that rc.3 replaces again. Also, a map of the newer
    version stays pinned until the reboot. Check the policy before that reboot:
    rc.3 refuses some policies that rc.4 loads
    ([how to go back](usage.md#go-back-to-the-previous-version)).

- **The bpffs holding the pins: its own mounts only, not yet run on any
  leg.** `sb_umount`, `move_mount` and `sb_mount` refuse, with `EPERM`, a
  tagged unmount of a mount of that bpffs (lazy too), a `move_mount(2)` of
  it or onto a directory on it, and a `mount(2)` whose target is on it (a
  new mount over `/sys/fs/bpf` or the pin root, a remount, a propagation
  change). The bpffs is named by its superblock's device, which the daemon
  writes into `SELF_IDS` at start (kind `BPFFS`), so another bpffs mounted
  elsewhere is not decided. Gaps:
  - A lazy unmount of, or a mount over, a directory above it (`umount -l
    /sys`, a tmpfs on `/sys/fs`) detaches or hides the pins without naming
    their filesystem.
  - A `mount(2)` with `MS_MOVE` *of* the bpffs (util-linux before 2.39,
    `mount --move /sys/fs/bpf /x`): `sb_mount` sees only the destination
    and a source string. `move_mount(2)`, which newer util-linux uses, is
    decided.
  - A tagged root that unshares its mount namespace is refused an unmount
    of its own copy too, which changes nothing on the host: a false deny.
  The links survive any of these (the daemon holds their fds); what is lost
  is the pins, so a restarted daemon starts with empty maps.

- **tracefs probe events: the definition files only.** `kprobe_events`,
  `uprobe_events` and `dynamic_events` under `/sys/kernel/tracing` are in
  the `trueroot.self` class, so a tagged write open is refused with
  `EACCES` (a `policy_match`). The class keys them by inode when the
  policy compiles; with tracefs not mounted then, only the name under the
  empty `/sys/kernel/tracing` is keyed, until the next compile. Not
  decided: reads of them, enabling an existing event under
  `events/kprobes/`, and `perf_event_open(2)` of a kprobe or uprobe PMU
  event, which needs no tracefs file (a `perf_event_open` LSM hook exists
  from 5.8; not used here). A tagged `perf probe` is refused too, a false
  deny for an agent that legitimately traces.

## Ring-buffer loss detection (EDR item 4)

The kernel writes to two ring buffers: `EVENTS`, and `ALERTS`, which takes
the alerts that `EVENTS` has no room for. Every record it reserves carries a
per-CPU sequence in `EventHeader.seq` (since `RAW_VERSION` 4):
`(cpu << 22) | counter`, from that CPU's slot in `SEQ`, or in `ALERT_SEQ` for
a record in `ALERTS`, taken only after the reserve succeeded. The ring reader
checks each ring on its own. It counts a sequence that never arrives in
`drops.seq_gap`, one count for both rings, and raises `tamper: ring_gap` on
the tick it rises (`ring_gap_detected`). It is
counted when 16384 later records of the same CPU have arrived in that ring,
or when a check (every 2 s, after a drain that emptied both rings) reaches
the `SEQ` or `ALERT_SEQ` reading taken at the check before; what was stamped
since that reading is the in-flight allowance.

- **A reserve refused outright is not seen as tampering.** A hook that
  makes `bpf_ringbuf_reserve` return NULL refuses both rings, and looks like
  an overflow: an
  ordinary `drops.*` count, no sequence consumed, no `ring_gap`. The
  planned check (`ReserveRefused`: `DROPS` rising while the ring is far
  from full) is **not built**: aya 0.16's `RingBuf` exposes only `next()`
  and the fd (`aya-0.16.0/src/maps/ring_buf.rs`: `ConsumerMetadata` and
  `ProducerData`, which hold the positions, are private), and reading the
  positions would need a second raw `mmap` of the map. Sampling occupancy
  from userspace once a tick would also not show the occupancy at the
  moment of refusal. A sounder design asks the kernel at the failed
  reserve (`bpf_ringbuf_query(&EVENTS, BPF_RB_AVAIL_DATA)`) and counts a
  refusal with the ring under half full; it is not built either.
- **The rootkit can rewrite the evidence.** Code that can hook
  `bpf_ringbuf_submit` can also rewrite `seq` in the record, the two
  sequence maps, or the reader's read of them. The check raises the cost of
  a quiet discard; it does not prove the absence of one. A program that never
  runs (detached, or its hook bypassed) stamps nothing and is not seen
  here either.
- **The increment is not atomic.** LLVM at the object's BPF CPU version
  refuses a fetch-add whose result is used, so `stamp_seq` loads and
  stores. A program interrupting another on the same CPU between the two
  (a softirq's cgroup program) can make two records share a sequence;
  that can hide one discard and never makes a false gap.
- **DNS answers are not covered.** `dns.rs` writes them with
  `bpf_ringbuf_output`, which reserves and commits inside the kernel; they
  carry `seq` 0 and the reader skips them.
- **Detection latency is up to about two checks (4 s)** for a discard
  that no later record of the same CPU exposes, and longer while the
  reader never sees both rings empty (a check runs only after a drain).
- **False gaps are possible only past the window.** A record held
  reserved while 16384 later records of its CPU arrive (a program
  preempted that long between reserve and stamp) is counted missing; when
  it then arrives it is ignored. A record still reserved at the check
  after the one whose `SEQ` reading it precedes (over 2 s) is counted the
  same way.
- **Limits of the encoding.** More than 1024 possible CPUs turns the
  check off (logged); a CPU that stamps over 2^21 records between two
  checks makes the counter ambiguous. Records of `RAW_VERSION` 3 (an
  object from before the bump, still attached across an upgrade) decode
  and are not checked.

### What a daemon loses when it crashes

What the daemon has read and not written goes with it when it is killed or
crashes, and the next one starts to count at the number that the kernel is at
then: nothing knows how much it was. The next daemon only says that it can be so.
Its first coverage event has `after_crash` and reads `degraded` (at tier Tx
`none`); its journal says it once, and `trueroot status` until that daemon ends.
The exit code of `trueroot status` does not change; `trueroot plan` calls a window
with such an event incomplete. After an ordinary stop, a restart by systemctl and
an upgrade there is no such line (`crash_is_said_by_the_next_daemon`), unless the
stop took longer than the unit allows (90 s) and systemd killed the daemon.

- **It does not say that something is missing.** An idle daemon that is killed
  gives the same line, and so does one that failed while it started.
- **Not after a reboot or a power cut.** What says it is the pid file, which is
  in `/run`. What the last daemon before the reboot lost, nothing says.
- **Not how many crashes.** A daemon that ends before its first coverage event
  is out, in order or not, leaves it to the next one to say. One event can so
  stand for several crashes, and the journal can have one crash more than once:
  each daemon that finds it writes the line.

## Records that wait in the ring at start

The hooks record from the moment they are attached, and the ring reader
starts only once every program is loaded: seconds later, longer on a busy
host. What is recorded in between waits in `EVENTS` (`ringbuf_bytes`,
8 MiB), and alerts that no longer fit there in `ALERTS` (1 MiB, not
configurable). The reader holds what the pipeline queue has no room for until it
has caught up once, so a backlog that fits in the ring arrives whole
(`start_backlog_reaches_the_pipeline`). Still lost at start:

- **What the ring has no room for.** The kernel refuses the record and
  counts it in `drops.*` by kind; an alert only when `ALERTS` is full too.
  8 MiB is about 65,000 exits or 7,000
  execs. A larger `ringbuf_bytes` raises this, and costs memory: the rings
  count towards the unit's `MemoryMax` (1 GiB), and so do the records held
  from them at start (roughly 1.1 to 1.5 times the ring's size when it was
  full), on top of [the queues](#memory-of-the-queues). By that estimate, not
  measured with a larger ring, 256 MiB comes close to the limit and 512 MiB
  is past it.
- **What arrives while the reader holds a full ring's worth.** At most
  `ringbuf_bytes` of records are held, and 1 MiB more of kernel alerts. Past
  that the newest are dropped, as in an overload at any other time (see
  [Alerts under load](#alerts-under-load)): telemetry is counted in
  `pipeline.queue_drops`, an alert in `pipeline.queue_dropped_alerts`.
- **What the stages after the queue have no room for**, as at any other
  time: a large backlog comes out in seconds, which is a burst to them. The
  ECS file's rate limit counts it in `pipeline.ecs.dropped_rate`, the store
  in `store.dropped_telemetry`, the detection rules in their own counts.
- **What ran before the hooks were attached** is not recorded at all; the
  processes still running are read from `/proc`.

A stop first delivers the records the reader holds: seconds for a full ring,
longer when the disk is slow, and 30 s at most, if the decoder hangs. It then
delivers what is in the rings, the record of the signal that stops the daemon
among it (`stop_delivers_what_the_ring_holds`). That ends when both rings are
empty, after both rings' size of records, or 10 s after the reader saw the
stop, whichever is first, so a host that keeps filling the rings cannot hold
the stop up. It also ends when the decoder has made no room for a record 30 s
after the stop began: that record is lost, and those the reader held before it;
the journal has their number. What is left stays in the pinned rings for the
next start, and is lost if the pins are removed first (a reboot does that). The
next daemon does not know the names of the policy that was in force then: an
alert from that time comes with the numbers of its rule and class (`rule-0`,
`class-1`) and a file name without its directory, and its reason says so. A
stop at any time also waits until the event store has written its queue (at
most 65,536 events), which has no time limit. The shipped units kill a stop
after 90 s (`TimeoutStopSec=`). If the daemon is killed before all that is
done, what it had read and not yet written is lost and not counted.

Enforcement does not end with a stop: the pinned links go on until
`heartbeat_timeout_s` after the last heartbeat, so that a restart leaves no
gap. The heartbeat goes on while a stop writes its queues, for at most 90 s. A
stop that takes longer than both together fails open, and the watchdog reports
a stalled daemon. That takes a stop with no service manager to kill it, or one
that waits where `SIGKILL` does not end it (for example in `/proc`, see above).
The limits that a stop has of its own add up to 110 to 120 s when nearly
everything that the daemon works with hangs at the same time (from the code, not
measured), and systemd ends the stop after 90 s.

If the event pipeline has died, a stop that still has a record to deliver
logs `event pipeline disconnected` and the daemon exits with an error, so
systemd shows the unit as failed. The records it had read are lost and not
counted.

The last records reach the event store and the ECS file, but the
file-integrity worker and the Sigma rules can have stopped before they are
decoded. A file change missed that way is found by the scan at the next
start, without the process that made it. An exec missed that way is not
matched against the rules.

The canary does not raise `canary_missing` for a round issued before the
pipeline has taken this backlog: it is judged `late` instead.

On a host that is overloaded from the start and stays so, the reader may not
catch up until the load falls. Until then events and alerts can arrive tens
of seconds late, `pipeline.queue_drops` does not show it before the reader
holds all it may, and `canary_missing` is not raised. After ten canary rounds
like that `trueroot status` exits 1.

## Alerts under load

The kernel's alerts are policy matches, allowed and excepted ones too, the
records of the launch guard, of self-protection and of the antivirus check,
and connects that the egress rules would deny. Telemetry is dropped before
them in two places:

- When the ring buffer (`EVENTS`) is full, the kernel writes an alert to a
  second ring of 1 MiB, `ALERTS`
  (`policy_alert_survives_full_ring_tags_kept`,
  `egress_alert_survives_full_ring`). The reader merges the two by time.
- When the pipeline queue (4096 records) is full, the ring reader drops
  telemetry and holds alerts until there is room
  (`policy_alert_survives_full_queue`).

What an overload can still do to an alert:

- **More than 1 MiB of them**, about 1,000 policy matches, fits in neither
  place. The newest are dropped and counted. A tagged process can use the
  room up itself, by opening guarded files in a loop during the overload.
  - Behind a full queue, they count in `pipeline.queue_dropped_alerts` and in
    the coverage event's `userspace_drops.alerts`
    (`alerts_past_the_queue_room_are_counted`).
  - With both rings full, they count in `drops.policy_match`
    (`alert_overflow_is_counted`); a connect counts in
    `net.kernel.would_deny_lost` instead
    (`egress_alert_overflow_is_counted`), an antivirus record in
    `scanner.unscanned.kernel_record_drops`. The coverage event's
    `kernel_drops.policy_match` is the sum of the first two.
- **A flood of alerts shuts telemetry out.** Records leave in the order they
  came, so while the reader holds an alert it drops all telemetry, from every
  process, and held alerts take each slot that comes free. A process that
  raises alerts faster than they are decoded keeps it so for as long as it
  runs: no exec (and so no Sigma alert), file change or allowed connect is
  recorded. `pipeline.queue_drops` counts them, and coverage is degraded.
- **It can name the wrong program.** An alert is named after the last exec
  record read for its process. If the ring or the queue refused that record,
  a policy match names the program the process ran before, or its parent's if none is
  known; its rule, tags and pid are right. An
  egress alert is looked up by pid alone, so its program is empty, or that of
  a former owner of the pid. The same can happen, rarely, to an alert that
  went through `ALERTS`. The two rings are merged by timestamp, so an alert
  can overtake the exec record it follows when a hook, on any CPU, was
  interrupted between its reserve and its timestamp, or for more than 10 ms
  before its commit. It then names the program before. The reverse happens
  too: an alert behind one that is not committed yet can be read after the
  process's next exec record, and then names the program that came next.
- **Its loss changes no verdict.** A denial holds with both rings full
  (`policy_deny_holds_in_full_ring`), and the process keeps its tags: the
  egress rules still match it by them (`egress_alert_overflow_is_counted`).
- **A Sigma alert may never exist.** Sigma rules are matched in userspace, on
  exec records, which are telemetry. An exec record dropped at the ring or at
  the queue is matched against no rule. Only the lost record is counted.

Once the queue has dropped anything, the last line of `trueroot status` begins
with `LOST` and has the number of records and of alerts since the daemon
started. It does not say whether the loss goes on, and it does not change the
exit code. The journal has the times: a line when a loss begins, then at most
one a minute with what was lost since the line before, and one at a stop if
something is left to say. A daemon that is killed (SIGKILL, out of memory) or
crashes does not log what was lost since its last such line, which can be up to
a minute of losses, and the next daemon counts from 0. What a full ring dropped
is not in the `LOST` line of the status, but in the counters above it.

## Exec canary (EDR item 8 D)

Every `canary_interval_s` (30 s) the daemon starts its own program as `canary
<96-bit nonce>`. The decoder matches the child's exec record (the daemon's
own inode, the round's pid, the nonce) and its exit record, and drops both
before the entity cache and the sinks. A round with neither back after
`canary_deadline_ms` (5 s), while no exec, exit, ring-gap, queue or
decode loss moved, the consumer was not paused and the backlog from the
start was taken, is `missing` and raises `tamper: canary_missing` until a
round is `ok`; one that is `late` does not take it back. If the pipeline has
not yet taken every record from before the deadline (a slow feed can hold it
for 10 s), the round first waits for that, for at most 20 s: it is `late` if
its records come, and `missing` if they do not. An exec without its exit is
`exit_missing`; two in a row are `missing`. The round state is in
`status.json` `canary`.

The daemon looks at the round about once a second. If it first looks more than
2 s after the deadline (a suspended host, a starved daemon) and a record is
still missing, the round gets its deadline once more, from that look; if it is
missed in the same way, the look that finds it so is the deadline. The deadline
runs from when the child does: a start that hangs is `stuck` (see
[Self-protection](#self-protection)) and says nothing of the sensor, and a
round whose exec came and whose child has not ended is `late`. There is no
other child until that one has ended. Of the time
between two looks at most 2 s count towards the 20 s. A round whose exec never
comes is therefore `missing` at most 27 s after its start with looks up to 2 s
apart, 42.5 s with looks up to 2.5 s apart, and at the 16th look if all are
further apart than 2 s, unless a loss or a pause makes it `late`.

- **Gated per process, it sees nothing.** A rootkit that hides chosen
  pids (Singularity's model) or passes trueroot's children, or any argv
  with `canary` in it, lets the canary through and blinds everything
  else. The nonce stops a forged canary, not a passed one.
- **A loss in the window makes a miss inconclusive.** A round is judged
  `late`, not `missing`, when any of those counters moved, so an attacker
  that also floods the ring hides one miss per round, for as long as the
  flood goes on. `trueroot status` shows how many rounds in a row did not get
  both records back, whatever the reason, and exits 1 from the 10th on (five
  minutes by default); the log has a warning then. It is no tamper, because
  a host that is overloaded for that long looks the same. The loss itself is
  still reported (`drops.*`, and `ring_gap` for records reserved and never
  delivered). Runs of the exec or exit program that the kernel skipped
  (`drops.exec_skipped`, `drops.exit_skipped`) are not among those
  counters: an exit skipped for two canaries in a row, or one exec that its
  recovery misses too, raises `canary_missing` on a healthy host. A
  round can be `late` with no loss reported in two cases: a feed held the
  pipeline back for longer than the deadline (see [ECS feed](#ecs-feed)),
  or the pipeline had not yet taken the backlog from the start (see
  [Records that wait in the ring](#records-that-wait-in-the-ring-at-start)).
- **Only exec and exit are exercised**: not fork, file, net or FIM
  records.
- **The VM leg blinds in userspace.** A detached exec link cannot be
  staged: `BPF_LINK_DETACH` on the pinned `sched_process_exec` link
  returns EOPNOTSUPP (fedora 7.2.11, 2026-12-09; `tp_btf` links have no
  detach). `canary_missing_when_exec_blinded` swallows exec and exit
  records in the decoder instead (`--test-blind-exec`), so it proves the
  verdict and the tamper, not a kernel-side blind.
- **Off at Tx** (no exec program) and when the ring reader did not start.

## Cross-hook exec count (EDR item 8 C)

The kernel counts every exec twice in the shared `XCOUNT` map: an fexit
program on `bprm_execve` counts each one that ran a program (`EXEC_OK`, run
by a BPF trampoline; a caller that only asks whether a file would run,
Linux 6.14 on, is not counted), and the `sched_process_exec` program counts each
time it runs (`EXEC_TP`, run by `bpf_trace_run3`). The daemon reads both
once a second and keeps the last ten gaps (`EXEC_OK - EXEC_TP`), and
every minute it keeps where the gap was, for an hour. When all ten gaps are
at least 3 above the lowest of those references it raises
`tamper: hook_starved` (execs succeeded that the tracepoint program never
ran for) and counts them in `status.json` `cross_hook.lost_execs`; when
all ten are at least 3 below the highest, `tamper: trampoline_starved`. A
verdict moves the references of its own direction, so one loss is raised
once (it stays in `last_tamper`) and the gap coming back is not the
opposite verdict.

- **A hook on both paths is not seen.** A rootkit that also suppresses
  the fexit, clears trueroot's whole `bpf_prog_array` and trampoline
  together, or rewrites `XCOUNT` (it is a pinned map, writable by root)
  keeps the counts level. So does one in place before the daemon's first
  ten readings: the gap it found is the baseline.
- **A loss slower than 3 execs an hour is not tamper, and is reported only
  when a week adds up to 6.** The threshold for tamper is a rate, as a
  healthy kernel loses a count now and then (below). What stays under it
  (at most 2 execs in any hour, 4 on `begin_new_exec`) is counted over the
  last 7 days, less the runs the kernel says it skipped, from one reference
  an hour. At 6 execs (10 on `begin_new_exec`), and one more for each
  million execs of that week, `cross_hook.slow_loss` shows the number,
  coverage reads `degraded` and `tier_reasons` says how many. It stays so
  until the execs are a week old. It is not tamper because a program whose
  loader fails on `begin_new_exec` looks the same as a hidden exec.
  - The slowest steady loss that is found on a host with less than a million
    execs a week is one exec in 33 hours (one in 18 on `begin_new_exec`),
    after the sixth (tenth): about 8 days. Two an hour are found after
    three hours. A loss slower than that is never reported, and more execs
    can be hidden on a busy host: 15 a week among ten million.
  - A daemon restart begins the week again, so on a host whose daemon
    restarts every day only 6 (10) in a day are found.
  - A loss that was a tamper verdict is not counted a second time.
  - Only execs hidden from the exec program are counted so. Trampoline runs
    lost at under 3 (5) an hour are still not reported.
  - False alarms: the test VMs ran 7.6 million execs with no loss that the
    kernel did not account for, so there are fewer than 0.4 in a million
    (95 % confidence; almost all of them on `bprm_execve`). At that rate a
    host gets a false report about once in 3,700 weeks at worst, which is at
    5 million execs a week (simulated: every reading looks at the 7 days
    before it, not at one fixed week). On `begin_new_exec` ten programs a
    week that fail to load after that point raise one; how often that
    happens on real hosts is not measured.

  `cross_hook.lost_execs` still shows the total since start, reported or
  not. A loss of 3 or more
  inside an hour is raised about ten seconds after the third, not at
  once: every reading in the window has to agree, because an exec in
  flight between the two count points moves one reading.
- **Each verdict and each daemon restart re-arms the full threshold.** A
  verdict moves the references to the gap it was raised at, and a
  restarted daemon takes the gap it finds (with no task in a tracing
  stop) as its baseline, so 2 more
  execs (4 on `begin_new_exec`) can be hidden right after either without
  a second verdict. The first one stays in `last_tamper` until the
  restart.
- **A skipped trampoline run is forgiven, and is slack for an attacker.**
  The kernel does not run a trampoline program that is already running on
  that CPU (a task preempted inside it while another execs), and counts
  the skip in the program's `recursion_misses` (Linux 5.12;
  `cross_hook.recursion_misses`). A fall of the gap is weighed against
  the skips of the last hour, so they never raise `trampoline_starved`;
  on an older kernel they are only covered by the rate.
- **A skipped run of the exec program is forgiven too.** A kernel that
  runs tracepoint programs preemptibly (seen on 7.2) skips the
  `sched_process_exec` program the same way and counts it in that
  program's `recursion_misses` (`cross_hook.tp_recursion_misses`). A
  rise of the gap is weighed against the skips of the last hour, so they
  are not `hook_starved`. What becomes of such an exec is in the next
  section. A window explained by skips may become a reference, and
  carries its skip count with it.
  The allowance is larger than what the skips explain: the rise is net
  (from the lowest point the gap reached in the hour) and the skips are
  gross (all of the hour's), so whatever pulled the gap down in that
  hour, by skipped trampoline runs or execs lost on the other side,
  leaves that much of the allowance unused, up to the hour's tracepoint
  skips, for execs hidden on top.
- **Execs held by a tracer are forgiven, by a count that is only an upper
  bound.** A traced exec stops (`PTRACE_EVENT_EXEC`) after the tracepoint
  and before `bprm_execve` returns, for as long as the tracer leaves it
  (`strace -f` behind on a parallel build, `gdb` with `catch exec`), so
  the gap is low by one for each. When a fall reaches the threshold the
  daemon counts the tasks in a tracing stop (`/proc/<pid>/stat` state
  `t`) and raises `trampoline_starved` only for what they do not explain.
  A window that may be held execs is never a reference, so the resume is
  not `hook_starved`: the first reference is not taken while any task
  is in a tracing stop (below), and after that, while the gap is below
  the newest reference and any task is in a tracing stop, no reference
  is taken and none is dropped. The hour does not run in that state: the
  references stop ageing, so for as long as it lasts the threshold is a
  budget again, in both directions, and a stopped tracee that is not in
  an exec keeps it so for as long as the gap stays below that
  reference. Any tracing stop counts, not only an exec stop, so each
  stopped tracee on the host hides one starved trampoline run. The count
  is taken a moment after the reading, so a tracer that releases its
  tracees in between can still raise a false `trampoline_starved`.
  `/proc` is read once a minute until the first reference is taken, once
  a second while the gap is down by the threshold, and once a minute
  while it is below the newest reference at all.
- **The count is not armed while any task is in a tracing stop at
  start.** Execs parked in an exec stop across a daemon start hold the
  gap down, other stops (a debugger's, `strace` in a syscall stop) do
  not, and the daemon cannot tell which, so it takes no first reference
  and raises neither verdict until a look at `/proc`, once a minute,
  finds none. Until then `cross_hook.baseline` is null,
  `cross_hook.arming_deferred` is the number of stopped tasks, the log
  says `cross-hook exec count not armed`, and coverage reads `degraded`
  with that count in `tier_reasons` (never a tamper verdict); the look
  that arms clears it. Any user can keep it so
  across a restart with one self-traced task, for as long as the task
  lives: the cost is the whole check, not a part of it, and it shows as
  degraded coverage rather than in a quietly looser threshold. A host that always
  has a stopped tracee (a debugger left attached) never arms. A count that
  takes longer than 5 s is too old to use and is taken again. On a host where
  each takes 5 to 10 s the check never arms, and one that is armed never raises
  `trampoline_starved`. Nothing reports that: `cross_hook.arming_deferred` stays
  0, coverage is not `degraded`, and only a count of more than 10 s is in
  `stuck`. `cross_hook.baseline` stays null when it never armed (from the code,
  not tested). Once
  armed, a later tracing stop does not disarm it. One race is
  left: 3 or more execs parked through all ten readings of the window
  and released after the tenth, before the look at `/proc` has seen
  them (milliseconds), arm the check low, and their release is a false
  `hook_starved` ten readings on. A stop that begins inside the window
  is harmless: one high sample keeps the reference up.
- **Noise in the first ten readings costs sensitivity in one direction**
  for the first hour. The reference keeps that window's highest and
  lowest gap, so execs in flight then make `trampoline_starved` (on
  `bprm_execve`) or `hook_starved` (on `begin_new_exec`) need that many
  more.
- **On `begin_new_exec` the count is looser.** Where `bprm_execve` cannot
  be attached, its prototype has a parameter count no program reads
  the return value after, or the kernel's BTF lacks the field that tells an
  exec from a question about a file, the fexit goes on `begin_new_exec` and
  the threshold is 5. An exec whose binary loader fails after that point is
  counted with no tracepoint, so five such failures inside an hour raise
  a false `hook_starved`; ten in a week read as a slow loss.
  `cross_hook.variant` names the function in use, and nothing is reported
  as failed while either is attached. The design's last fallback (the
  first-round branch of the `security_bprm_check` program) is not built:
  its residual is every `#!` round and every failed exec, which cannot be
  told from a blinded one.
- **With neither fexit attached the check is off and coverage reads
  `degraded`.** The two functions are alternatives for one tamper
  check and no event class listens on them, so they are not listed in
  `hooks_failed` and the tier is unchanged: `status.json` has no
  `cross_hook` block and `reasons` has one line, "the cross-hook exec
  count is off (tier unchanged): ...", with why each was passed over.
  That line is what makes the coverage event `degraded` (never a tamper
  verdict), for as long as the daemon runs. A count that attached and
  whose counters cannot be read is only logged: no `cross_hook` block,
  no reason, and the status does not say degraded.
- **Only exec is counted.** The fork and exit pairs (`XCOUNT` slots 2 to
  7) are not built.
- **BPF run by the interpreter is not checked for here.** The `XCOUNT`
  lookup is inlined only in JITed programs; with `bpf_jit_enable = 0` both
  increments call a helper a rootkit can filter. The `interpreter` check
  of [hook-site integrity](#hook-site-integrity-edr-item-8-e) reports that
  setting as a finding.
- **`EXEC_TP` is not compared with the records received.** A program that
  runs and whose records are then discarded is the ring sequence's to find
  (`ring_gap`), not this check's.
- **The VM legs move the counter, not the kernel.** No rootkit is loaded
  in CI and a `tp_btf` link cannot be detached (see the canary above), so
  `cross_hook_starved_detected` and
  `cross_hook_trampoline_starved_detected` add 20 to one pinned `XCOUNT`
  slot. They prove the verdict, the tamper and the count, not a
  kernel-side blind. `cross_hook_balanced` proves the two counts stay
  level under real execs.
- **Off at Tx** (nothing is loaded).

## Skipped runs of the exec, fork and exit programs

A kernel that runs tracepoint programs preemptibly does not run one on a
CPU where the same program is already running. The kernel counts each
skip, and trueroot reads those counts once a second.

- **A skipped exec is recorded by a second program.** An fexit program on
  `bprm_execve` (`bprm_execve_recover` in `hooks_attached`) finds that the
  exec program did not run for this exec and does its work before the
  process returns to user space: the event, the tags, the lineage. It
  exists only where `bprm_execve` has one parameter. Kernels with the
  older prototype run tracepoint programs with preemption off.
- **What that program misses is counted in `drops.exec_skipped`**, in
  `trueroot status` and in coverage (`kernel_drops.exec_skipped`), about
  three seconds later, and a rise reads `degraded`. These execs have no
  event. The process has its tags all the same where the next point
  applies. Elsewhere it keeps the tags from before the exec: a tag it
  would have gained there is missing from it and its descendants, so rules
  for that tag do not apply to them. The launch guard still judges them
  while it is armed: it is an LSM program and runs before. While it is not
  armed its audit record is lost too. Counted this way are:
  - an exec whose recovery was skipped as well;
  - an exec by a thread that is not the leader of its process, and any
    other exec whose start the recovery program has no record of;
  - on a first start, an exec between the attach of the exec program and
    that of the recovery program, which comes last. Seeding is in between
    and can take seconds;
  - every skipped exec where the recovery program is not attached although
    `bprm_execve` has one parameter: the kernel refused it, or the exec
    count is not on `bprm_execve`. A line in `reasons` says which.
- **At T2 the tags do not depend on either program.** A BPF-LSM program
  (`bprm_committed_creds` in `hooks_attached`) gives the process the tags of
  its new program before that runs its first instruction, by the same rules:
  file, name, arguments, script, systemd unit, and what the parent passed on.
  The kernel does not skip it (Linux 6.1.54 on). The program that records the
  exec comes to the same tags again and reports them once. What stays open:
  - T1 and T0 have no such program. There a tag can still be missing after an
    exec that `drops.exec_skipped` counts. Hosts that need the guarantee must
    run at T2;
  - at T2 the tag is missing where a line in `reasons` names
    `bprm_committed_creds`: the kernel refused the program, or the one it
    works with (`exec_target`), or its BTF lacks a field that the program
    reads (`linux_binprm.p`, `task_struct.self_exec_id`; every supported
    kernel has both). The tier stays T2, `hooks_failed` names the hook, and
    coverage is degraded;
  - the program also tells the daemon which program gave the tags. So the later
    events of that process and of its descendants have the `tag_origin`,
    although the exec has no event. That message does not wake the daemon. The
    exec's own record, close behind it, does, or, if the exec failed, the record
    of the process's end. Where neither comes at once, the daemon can learn of
    this exec, and of any event or alert of the host behind it, up to 100 ms
    later than usual. That is so after an exec that the kernel skipped, while an
    exec takes long, for example because its file is on a slow disk, and while a
    process whose exec failed takes long to end. The virus scan of a program
    that was just started can then begin that much later, and with it the kill
    and the quarantine. What a rule refuses, the kernel refuses at once all the
    same. For an exec that gave `ORPHAN_OF` alone the program sends no message:
    that tag has no origin, and the daemon has those of the other tags since the
    fork. It has none for a process that is older than the daemon, whose fork
    record was lost, or that fell out of its cache. If the record of the exec is
    missing too, the later events of that process still have the tags, but an
    empty `tag_origin` and `orphan_of`, until an exec of it has a record. In the
    last two cases the same can be true of its descendants;
  - an origin can still be missing on T1 and T0, after an exec whose record was
    lost (`drops.exec`, or `pipeline.queue_drops` if the daemon's queue was
    full), and where the program could not tell the tags (below). Such events
    do not say which gave the tag. Rules go by the tag, not by the origin.
    `orphan_of` goes by the origin, so it can lack the process, and
    `lineage.chain` of a descendant can begin after the process;
  - with `fim_enabled` a missing origin matters when that exec started a
    package manager. What it writes itself is judged when it ends, or after
    `fim_txn_max_s`, as for any other. What a descendant writes is judged when
    that descendant ends, and the package database may not have the file by
    then. So a file of an upgrade can be reported as `fim.truth_mismatch`, or
    be accepted without a comparison. If `drops.exec_skipped` or `drops.exec`
    rose during an upgrade, look at the changes with the tag `PKG_MANAGER` and
    no `tag_origin`; their `lineage.fim.txn` names the process that wrote.
    Check a finding with `dpkg --verify <package>` before you accept it, and
    look at each file with the verdict `accepted_generated` or
    `accepted_writer_only` yourself: no package database confirmed its content;
  - where the program cannot tell the tags, because the kernel had no memory
    for the notes of the exec or no room to work was left, it takes the
    process for an agent, and `drops.scratch_miss` rises. The program that
    records the exec takes that back, before the process runs. If the kernel
    skips that one too, the process and its descendants stay agents, and
    rules for agents can refuse them something;
  - the notes are kernel memory for each thread that has made an exec, until
    that thread ends, and on some kernels for seconds after: 448 bytes by
    calculation. The room to work is a table of 2.2 MB. In the shipped unit
    both count against `MemoryMax` (1 GiB). A login user under systemd's
    default limit (a third of the tasks of the host) cannot fill that on a
    host of any size (by calculation). After a restart of the daemon the
    kernel counts the notes against `trueroot.slice`, and `MemoryMax` no
    longer covers them;
  - in a rare race during an exec, the early tags of one process can be
    written over those of another;
  - an argument cannot always be read at that moment, and a tag that hangs on
    it is then missing if nothing records the exec;
  - while a daemon starts over an older one, or an older one is put back, the
    events of execs in that moment can lack `tags_added`. The tags are right.
- **The start of an exec is noted by two programs.** Which `#!` script an
  exec started with can only be read before the exec succeeds. Two programs
  note it on the same kernel function (`security_bprm_check` and
  `exec_target` in `hooks_attached`), so a script keeps the tags of its catalogue entry when
  the kernel skips the first. The kernel does not skip the second where it
  is a BPF-LSM program (T2, Linux 6.1.54 on). At T1 and T0, and at T2 where
  the kernel refused that program, it is an fentry program
  (`security_exec_target` in `hooks_attached`) and can be skipped like the
  first. If both are, the script is taken for its interpreter: it and its descendants
  lack the script's tags, AGENT among them, so rules for those tags do not
  apply to them. `drops.scratch_miss` counts most of these execs, not all.
- **Skips are not only bad luck on some kernels.** Fedora (7.2) and Ubuntu
  26.04 (7.0) as shipped preempt BPF programs, and there a user without root
  can raise the number of skips, for processes of root too. At T2 a skipped
  exec no longer costs a process its tags: none of 5200 starts did on Fedora
  under such a load, and none of 5200 on Ubuntu 26.04. What a skipped fork or
  exit costs is said below. Kernels that run with `preempt=voluntary` or
  `none`, as the older ones we support do, do not preempt BPF programs, and no
  skip was seen on Ubuntu 24.04; one set to `full` does. The BPF-LSM programs
  and the network programs, which are the ones that refuse, are not skipped
  from Linux 6.1.54 on. On an older kernel set to `preempt=full` a skipped
  BPF-LSM program allows the operation.
- **Some skipped execs are not counted.** Those while no daemon runs: the
  pinned programs go on, but a daemon counts only the skips of the programs
  it loaded itself. And those in about the last three seconds before a
  daemon stops.
- **The count can hide a later loss.** An exec that a tracer holds for more
  than three seconds after the skip is counted as lost and then recovered.
  The count does not go down again, so the next exec that is really lost
  does not raise it.
- **A recovered exec of a thread can carry the wrong script.** If the
  leader's own exec of the same file failed before, its record is still
  there and is taken for the thread's: the script, and the tag that comes
  from it, are then the leader's.
- **An exec hidden without a skip can lower the count.** The recovery
  program records such an exec too, and trueroot subtracts what it
  recorded from what was skipped. `tamper: hook_starved` reports that
  case.
- **`drops.fork_skipped` and `drops.exit_skipped` are upper bounds, and do
  not degrade coverage.** Both programs run for every thread, and only a
  new process of a tagged parent and the last thread of a process have a
  record to lose; the count does not say which were skipped.
- **`drops.fork_skipped` is not `response.fork_skipped`.** The first counts
  every skip since the daemon attached the fork program, the second only
  those while a kill without fork closure ran.
- **After a skipped fork the child can lose its tags for good.** It has no
  fork event. Where `response.inheritance` lists a program besides the fork
  program, that one gives the child its lineage, and the rules for its tags
  apply to it. The network programs can read that lineage from Linux 7.0 on;
  on an older kernel set to preempt BPF programs, the child's connections
  have no tags until it execs. Until then, too:
  - it is missing from a session that the response path lists from the
    lineage table, as it does where it cannot use the task iterator;
  - no `except_openers` entry applies to it, because it has no record of its
    start: an excepted program can be refused what the entry allows.

  Where `response.inheritance` lists none, or lists the fentry twin
  (`security_task_alloc`) and the kernel skipped that as well, the child has
  no lineage at all: its next exec starts from an empty one, and it and its
  descendants stay without every tag they should have inherited. Only
  `drops.fork_skipped` hints at it.
- **After a skipped exit of a last thread there is no exit event**, and the
  process's row stays in the kernel's lineage table (65,536 rows, none is
  evicted) until a new process gets its pid: the fork program removes or
  overwrites it then. If that fork is skipped as well, the new process can
  take the dead one's tags. A restart clears such rows only when no
  program stayed attached in between. The daemon's own table finds such a
  process in `/proc` (see [Process details](#process-details)); that does not
  touch the kernel's row.

## Hook-site integrity (EDR item 8 E)

At start and every `integrity_interval_s` (300 s) the daemon reads the
kernel's own views of its hook sites and reports five checks in
`status.json` `integrity` and in coverage events, each `clean`, `finding`
or `unknown` (the view could not be read; never counted as clean):
`watch_list` (a tracer in `enabled_functions`, `kprobes/list` or the
livepatch tree on a function of the BPF path), `self_sentinel` (the
daemon's own trampoline sites must be listed in `enabled_functions`),
`kallsyms_sentinel` (every BTF function whose name contains `hook`,
`taint` or `kallsyms_lookup_name` must be in `/proc/kallsyms`), `kprobes`
(whether `kprobes/list` could be read; what it lists is judged under
`watch_list`) and `interpreter` (a finding while `bpf_jit_enable` is 0).
A failed sentinel raises `tamper: trace_view_filtered` or
`symbol_view_filtered`.

- **It reads views a kernel rootkit controls.** Both sentinels catch a
  filter that hides too much (Singularity's keyword filters hide the
  kernel's own `hook` symbols and every `enabled_functions` line). A
  filter that hides only the rootkit's own entries, or a keyword list
  edited to miss the sentinel names, reads clean.
- **Patched code is not checked.** The checks compare lists, not bytes: an
  inline patch that registers with neither ftrace nor kprobes (a direct
  text write, a hook below the watch list such as on `bpf_ringbuf_submit`
  made without ftrace) is not seen here. The in-kernel byte check (E-bpf,
  `hook_site_patched`) is not built. Records such a hook discards are still
  caught as `ring_gap`, and a blinded exec path as `canary_missing`.
- **A watch-list finding is not tamper.** bpftrace, perf, a livepatch and
  other BPF tools legitimately trace these functions. The finding names
  the function and its owner and does not degrade coverage; there is no
  allow list, so a host that always runs such a tool always shows it.
- **Unreadable views are `unknown`.** Kernel lockdown in confidentiality
  mode, or a tracefs or debugfs that is not mounted, makes
  `enabled_functions` or `kprobes/list` unreadable: the checks that need
  the missing view read `unknown`, and `trace_view_filtered` cannot be
  raised without `enabled_functions`.
- **The self-sentinel assumes every attached fentry and LSM site is
  listed in `enabled_functions`.** That held on the four x86_64 legs
  measured (alma9, debian12, fedora, ubuntu2404). It is not measured on
  aarch64 or NixOS; a kernel that attaches a trampoline without listing
  it would read as `trace_view_filtered`. At Tx (nothing attached) the
  check has no sites and reads `unknown`.
- **Up to one interval late.** A tracer or filter that comes and goes
  between two runs is not seen. Each run reads all of `/proc/kallsyms`.
- **The VM leg filters in userspace.** No rootkit is loaded:
  `integrity_filtered_views_tamper` points the daemon at a copy of the
  views with the lines removed (`--test-integrity-root`), so it proves the
  verdict and the tamper, not a kernel-side filter.

## Package installs

- **Proc-macros are never tagged PKG_INSTALL.** They are shared objects
  loaded inside `rustc`, not executed as build scripts, so the
  `build-script-build` name match never sees them.
- **npm lifecycle scripts run by `npm test` or `npm run` are not tagged.**
  Only install-class subcommands (`install`, `i`, `ci`, `add`; `install`
  for pip and gem; `sync`, `add`, `pip` for uv) tag their children
  PKG_INSTALL, so a developer's own program keeps its credentials. The
  subcommand must be the first non-flag word within the first three
  arguments, so bare `yarn` (which installs) and `python -m pip install` are
  not tagged.
- **Several subcommands that run dependency lifecycle scripts are not
  gated.** These run install or build scripts but do not tag their children
  PKG_INSTALL: npm `rebuild`/`rb`, `update`/`up`/`upgrade`,
  `install-test`/`it`, `install-ci-test`/`cit` and `clean-install`; pnpm
  `update` and `rebuild`; `yarn upgrade`; pip `download` and `wheel` (both
  build sdists, running `setup.py`); and `gem update`. Widening the list is
  an open decision.
- **The gate stops at an option's value.** "First non-flag word" cannot
  tell an option's value from a subcommand, so `pnpm --filter web add zod`,
  `pnpm -C dir install`, `npm --prefix d ci` and `uv --directory d sync`
  compare `web`, `dir`, `d` and `d`, and are not tagged. The reverse
  over-tags: `npm --prefix install test` compares `install` and is tagged.

## Network

- **A name allowlist cannot separate two names behind one address.** The
  kernel allows a connect when the destination address was learned under
  an allowed name. A CDN or shared host that also serves a name outside
  the set is reached through the same address and is allowed. The reverse
  shows in the event: a would-deny whose address was learned only under
  names outside the set carries the reason `never_learned,shared_address`.
- **After a restart of the daemon a learned address has no name for a
  while.** The kernel keeps the pairs it learned, by the hash of the name,
  so a rule allows what it allowed before. The names themselves are in the
  daemon's memory. Until a pair runs out and is learned again,
  `destination.domain` is missing for its address, and a would-deny reads
  `never_learned,shared_address`. The same holds for a pair whose record
  the ring buffer had no room for (`net.kernel.ring_full`), but that one
  reads `literal_ip`.
- **A learned name counts in the network namespace that asked.** A connect
  is judged by what its own namespace learned, then by what the host's
  learned, and the host only by its own
  (`egress_names_stay_in_their_netns`). Three things follow. A process that
  controls the namespace it connects from can teach that namespace any
  name, by running a resolver there at a trusted address. A name resolved
  by a forwarder in a third namespace (a DNS container) is not known to the
  containers that ask it: their query goes to an address that is no
  configured resolver. Their connect to an allowed name reads
  `never_learned`, with no `destination.domain`: the name is that of
  another namespace. And rows
  that a version before 0.1.0-rc.5 learned count for the whole host until
  they run out, one hour at most. A flow row does not say its namespace, so
  its `destination.domain` is the host's name for the address, and when the
  host has none, one that another namespace learned.
- **The names of other namespaces share one table.** It holds 8192 addresses
  and 32,768 names, four for each namespace at an address and 256 for all
  together there. More than 256 drop the oldest, which nothing counts. When
  the table is full, addresses of other namespaces are dropped, counted in
  `net.user.name_table_evicted`. Their connects then have no
  `destination.domain`, and a would-deny there reads `never_learned` without
  `shared_address`. The names of the host have a table of their own, which no
  other namespace writes. No verdict depends on either table.
- **A local flood of DNS queries stops learning while it lasts.** The
  kernel notes the last 3072 sockets that asked a resolver. When very many ask
  within the time an answer takes, some that still wait are dropped, and an
  allowed name then reads `never_learned`. `net.kernel.dns_sock_full` counts
  each lost reply. A local user can bring that about, also for one socket that
  stays open and keeps asking. By calculation, 1000 newer query sockets push out
  a given waiting one in 4 % of cases, and 3000 in 55 %.
- **`dns_sock_full` can count more than lost replies.** Once some thousand
  sockets have asked, every place is taken for good. From then on a reply to a
  socket that asked before the daemon started, or a packet from a resolver that
  nobody asked for, counts there and no longer in `dns_no_query`.
- **After a rollback to 0.1.0-rc.4, a busy host loses DNS replies for a
  minute.** The earlier version finds up to 3072 of its 4096 rows taken and
  notes no socket once the rest are full. It deletes the old rows one flow
  window (`net_flow_window_s`, 60 s) after its start. Up to 1024 new query
  sockets in a window, 17 a second, nothing is lost. Above that, replies until
  then are not learned, and it counts each in `dns_sock_full`. Measured on
  alma9 and fedora with a window of 10 s, a sixth of the default: at 80 a
  second none of 3600 lost, at 120 a second 161 and 171 of 5400, all before
  the first sweep. Above about 22 new query sockets a second (by calculation)
  it loses replies without any upgrade too.
- **DoH, DoT and DNS over TCP are never learned.** Learning reads UDP
  replies from port 53 of a configured resolver and nothing else. A
  process that resolves another way connects to an address the map does
  not hold: the connect reads `never_learned` (`literal_ip` when no name
  was ever learned for the address). A reply cut short by the parser's
  step budget or by the packet's end teaches the records before the cut;
  `dns_budget` and `dns_truncated` count those.
- **Under systemd-resolved the grade is host-wide.** With nss-resolve or
  the stub listener the query that teaches the map is sent by
  `systemd-resolved`, not by the process that connects, so any process on
  the host can cause a name to be learned for every lineage.
  `net.resolver_grade` reads `host-wide` or `mixed` on such a host. Both
  grades allow; the grade is recorded, not acted on.
- **A resolver file that does not answer is left out, and `status` says so.**
  The daemon gives the lookup of `/etc/resolv.conf` up after 2 seconds, and
  tries again every 30 seconds once the lookup before has ended. Until then the
  kernel keeps the resolvers that it had, also over a restart of the daemon and
  when they are no longer the right ones; `trueroot status` says `NOT READ`,
  names the file and exits 1. After a boot there are none to keep: until the
  file answers, `dns_learning` is `off`, network events name no domain, and
  what no egress rule allows is recorded but not denied. The rest of the policy
  is in force. With `dns_resolvers` in the configuration the file is not read
  at all. The limit is for the lookup: a file that is found is read without
  one, like the configuration. A daemon leaves one process behind that waits,
  and each start meanwhile can leave one more, as with the tag catalogue.
- **An on-link host can spoof the resolver's address.** The source check
  is the reply's source address against the resolver list, and the
  destination socket having sent to a resolver on port 53. A machine on
  the same link that forges the resolver's address to such a socket
  teaches the map. DNS itself has the same weakness; a local validating
  resolver on loopback removes it.
- **A process missing from the tgid mirror is untagged to the network
  programs.** They read lineage from the mirror, not from task storage. A
  failed mirror insert (counted as `tgid_map_full`) leaves the process
  with no rule and only flow rows. `ORPHAN_OF` is set at an orphan's next
  fork or exec, so a reparented process that only connects is evaluated
  with its earlier tags; it is still tagged.
- **The flow drain loses increments that land between its read and its
  delete.** The daemon reads each `NET_FLOWS` row and then deletes it
  (aya has no lookup-and-delete for hash maps). A connect counted in
  between is in neither this window's row nor the next. It is not counted
  as a loss. Tagged connects are sent one by one and are not affected.
- **Some flow rows name no program.** A row is up to one window old when it
  is drained, and the kernel records only the pid. The daemon compares the
  times of the row's first and last call with the exec and exit records of
  that pid (`net_flow_names_program_before_exec`,
  `net_flow_pid_reuse_not_misnamed`). `process.executable` is empty, and
  `process.entity_id` still right, when one process called from two programs
  in one window, connected before its first recorded exec, has exec'd more
  than once since, or called before the daemon started. When the pid had
  another holder during or since the calls, the row has the pid only, with a
  start time of 0 in `process.entity_id`, and counts in
  `net.user.unattributed`. So does a row drained while the ring reader is more
  than 5 s behind or needs that long to get past records that are still being
  written, or just before a stop. Rows wait for the reader in memory:
  a `SIGKILL` of the daemon loses those of one drain, uncounted. A process
  forked shortly before the daemon started, and not seen by the seeding, has
  no program in its rows until it execs.
- **A lost exec or exit record can still misname a flow row.** The times above
  come from the ring buffer. When an exec record is dropped, the process's
  rows name its program from before that exec, as its other events do. When an
  exit record is dropped and the pid goes to a process that never execs, its
  rows name the old process. This includes the seconds in which the daemon
  loads its programs at start: nothing reads the ring buffer yet.
  `drops.exec`, `drops.exit` and `pipeline.queue_drops` count such losses.
  Alerts that arrive faster than the pipeline takes them cause the last one,
  and a user can cause such alerts.
- **A connected UDP socket counts once.** `connect()` on a UDP socket is
  counted and evaluated; the `send()` calls that follow run no hook.
  Measured in `net_udp_sendmsg_counted`: ten sends on a connected socket
  count 1, ten `sendto()` calls count 10. A rule is therefore applied to a
  connected UDP socket at connect time only. A `send` on a connected
  socket that carries a control message (`IP_PKTINFO`, for one) does run
  the sendmsg hook, with no address (all zero, port 0); it gets no row and
  no verdict and counts in `net.kernel.udp_send_unspec` instead (#47;
  `net_udp_connected_cmsg_no_unspec_row`).
- **A UDP connect that sends nothing is still a flow row, except to the
  unspecified address; it is marked, not told apart.** glibc `getaddrinfo`
  sorts several results by `connect()`ing a UDP socket to each and sending
  nothing (RFC 6724). To `0.0.0.0` or `::` (sshd re-resolving its listen
  addresses on every login) the connect gets no row and counts in
  `net.kernel.udp_connect_unspec` instead (#36;
  `net_udp_connect_unspec_no_flow`). To a real address it is a `udp` row
  to the service's TCP port (#42). A `udp` row whose calls were all
  connects says `network.direction: "unknown"` and
  `lineage.net.connect_only: true` instead of `egress`; a row with at least
  one unconnected send, and every TCP row, stays `egress`
  (`net_udp_connect_only_marked`). The mark cannot separate a probe from a
  connected socket that did send (a resolver, an NTP client): no hook sees
  connected sends, so both are marked alike. Telling them apart needs a
  per-packet egress hook; the K-NET-3 bench measured one at 48 to 58 ns
  per UDP skb, so it was not built. A connect and an unconnected send to
  one destination in one window share a row, which is then `egress`.
  `count` and the connect tally are plain adds: two threads of one process
  on two CPUs can lose an increment of either and so flip the mark. A
  tagged process's connect is evaluated and sent as an event either way.
- **A second ingress program on the root cgroup was tested once, in one
  arrangement.** `net_ingress_coexists_with_second_program` attaches a
  second `cgroup_skb` ingress program that drops the reply; on all five
  legs the DNS program still ran (`DNS_SEEN` rose). The assertion is "rose
  by at least 1", and any other port-53 reply on the VM also raises it, so
  the result is five agreeing legs, not a proof of order. A program
  attached with different flags, or by W5's isolation lease, is untested.
- **Egress rules are as live as the policy that carries them.** The
  policy apply writes `EGRESS_RULES_*` and `EGRESS_SETS_*` with the rest
  of the policy, in the rule's own mode, and flips them with the same
  selector. A policy with no `[[egress]]` table clears them, and
  `net.egress` then reads `off`. A policy applied while the DNS name hash
  key is unset (the key map could not be read or written at start)
  carries its file rules and no egress rules, and `policy.last_error`
  says `egress rules not applied: the DNS name hash key is not set`
  (`load_without_a_hash_key_applies_file_rules_and_reports_egress_off`).
- **Destination-set names are matched exactly.** `pypi.org` matches
  `pypi.org` and nothing under it; there is no wildcard or suffix form, and
  `check` refuses `*`, an empty label and a trailing dot.
- **A replay through `evaluate_egress` is coarser than the live event.**
  The kernel says only that no allowed name was learned for the address;
  `literal_ip` and the `shared_address` marker come from the daemon's name
  table. The userspace evaluator has no such table, so where the live
  event read `literal_ip` or `never_learned,shared_address` a replay reads
  `never_learned` (`egress_policy_file_drives_kernel` checks the two
  agree on everything else).
- **An enforce-mode egress rule denies only while DNS learning is live.**
  `policy check` rejects such a rule for now, so only the tests reach this.
  With the ingress program refused, or no resolver configured, a would-deny
  reads `dns_unavailable` and the call proceeds, including a CIDR match on
  the wrong port, which reads `dns_unavailable` and not `port`.
- **The shipped rule lets a package install reach any loopback port.**
  `pkg-install-egress` allows `127.0.0.0/8` and `::1` on every port, so a
  local proxy or relay on loopback is outside what the egress audit sees.
  So are `0.0.0.0` and `::`, which the kernel turns into loopback. A policy
  file written before 0.1.0-rc.5 does not list those two, and a connect to
  them is an `egress_match` until they are added to its `loopback` set.
  The rule is audit-only: a package install's connect anywhere else is
  reported as an `egress_match` and goes ahead
  (`egress_shipped_rule_audits_pkg_install`).

## Event store

- **At `store_max_bytes` (2 GiB) events are lost, telemetry first.** The
  limit covers all day files, today's included. An eighth of it (at most
  256 MiB) is kept for alerts: when the rest is full, the oldest day files are
  deleted. When only today's file is left, telemetry stops: new telemetry is
  dropped and counted (`store.dropped_telemetry`, coverage `store_degraded`).
  Alerts and coverage use the rest. After that, today's telemetry is deleted
  to make room for them, newest first and counted; with none left, new alerts
  are dropped and counted (`store.dropped_alerts`; for coverage events
  `store.dropped_coverage`, in `status.json` only). An alert's ancestors can
  then read `(process not in store)` in `explain`, which adds a note if the
  first coverage report after the alert or the last one before it says that the
  store was full. Reports further away than two `coverage_interval_s` do not
  count, so an ancestor that started while the store was full earlier has no
  note. The store may also have filled up only after the alert.
- **Alerts of earlier days are deleted to make room for today's telemetry.**
  "Telemetry first" holds only within one day. A day file is deleted whole,
  with its alerts, so a flood of process starts today can remove the alerts of
  all earlier days.
- **A day that reaches the limit can lose its own alerts just after
  midnight UTC.** It is then the oldest file, and the first events of the new
  day delete it, although its alerts were kept all day.
- **Alerts lost in these two ways are counted in `store.evicted_alerts`**, in
  `status.json` only: the coverage state does not change, and `dropped_alerts`
  does not rise. The log has a line for each day (`store: making room:
  deleting ...`). Not counted are alerts older than `retention_days`, which
  were due to go, and those in a day file that cannot be read; the log line
  says so. Like the other counters it starts at 0 with the daemon. The copy
  that survives is the forward feed, once it has been shipped off the host.
  The count is wider than that feed: an alert here is what `dropped_alerts`
  counts, so it includes skipped antivirus scans, file-integrity findings in
  audit mode and policy matches that a rule allowed, which the feed leaves
  out. Those have no surviving copy.
- **Counting a day file from a version without `store.evicted_alerts` reads
  the whole file**, once, when it is deleted: seconds to tens of seconds for
  1 GB or more. The store writes nothing meanwhile, so an alert flood at that
  moment can overflow its queue. What is lost is counted in `dropped_alerts`.
  Day files made since have an index and take about a millisecond.
- **On a full disk, older days are deleted too**, down to three quarters of
  `store_max_bytes`, or 512 MiB below it when it is over 2 GiB, whatever
  filled the disk. Their alerts are counted in the same way.
- **While the store is full, rising drop counters are reported once per
  `coverage_interval_s`** (60 s), not at once: one event a second would use up
  the space kept for alerts. The start and the end of that state, the first
  lost alert, and a change of anything but a loss counter are still reported
  at once.
- **While the store cannot open, nothing is stored.** The daemon runs on and
  tries again when an event arrives, at most every 30 s; at the latest a
  coverage event does that, so up to `coverage_interval_s` (60 s) can pass
  after the cause is gone. Events until then are not kept in memory; they
  are counted as dropped, and `trueroot status` says why (its exit code
  does not change). Once events are stored again, `store.gap` in
  `status.json` and the line `store: gap:` of `trueroot status` give the last
  such time, its cause and the number of events lost, until the daemon
  restarts.
- **A corrupt day file is kept, and is not read again.** When SQLite calls
  the open file corrupt, as it is opened or at a later write, it is renamed to
  `events-YYYY-MM-DD.db.corrupt-1` (the next one `-2`) with its `-wal`, and
  a new file is started. The log and `store.set_aside` in `status.json` name
  it. Nothing repairs it: its events are missing from `explain`, and
  `sqlite3 <file> .recover` may get back some of them. A busy, full or
  read-only store, or a failed read, never causes a rename.
- **A corrupt file is the first to be deleted: copy it away soon if you want to
  examine it.** Corrupt files count toward `store_max_bytes`. When room is
  needed they go before any readable day, also those of today, the oldest first;
  when a large file is damaged, that can be within the day. Of one day only the
  last nine are kept, however much room there is. The log names each one
  deleted, and `store.days_deleted` counts it. Until the daemon restarts,
  `store.corrupt_deleted` in `status.json` and the line `store: events lost with
  deleted corrupt files of` of `trueroot status` give the day and the number of
  files; the alerts in them are not in `store.evicted_alerts`. `retention_days`
  does not apply to them: otherwise they stay until deleted by hand. Files with
  other names in the store's folder, such as the output of a repair, are
  neither counted nor deleted.
- **Damage that comes back stops the store for 30 s at a time.** The events at
  hand go into the new file when damage is found. When that one is damaged as
  well within 30 s, nothing is stored until 30 s have passed; what arrives is
  counted as dropped.
- **A deleted store is noticed at the next write.** When the open day file is
  deleted or replaced, alone or with its folder, the next event starts a new
  one; at the latest that is a coverage event (`coverage_interval_s`, 60 s).
  The events in the deleted file are gone, and `store.gap` says how many they
  were. Counting them reads an index of that file, which takes a moment when
  it is large. The deletion of an earlier day's file is not noticed.
- **Damage is found only where SQLite looks.** Opening a file reads little of
  it, so after a start `trueroot status` says that the store is open until
  the first write meets the damage. Changed bytes that still make a valid
  page are not noticed at all, and rows in them are wrong or missing without
  a word. Damage in the file of an earlier day usually shows only in the
  command that reads it. `trueroot explain` answers from the other days; when
  it does not find a process of the chain, a note names each day it could not
  read. An event that is in none of the other days ends with 70, since it may be
  in that one.
- **The files can be larger than the limit for a moment.** Without a long
  read, by a write-ahead log of 16 MiB and one batch of at most 1,024 events
  (13 MB in all in a test with 1 KiB command lines). While a reader such as
  `trueroot plan` or a backup holds the current file open, that log cannot be
  emptied and grows inside the limit. When the reader closes, SQLite copies
  the log into the database before it can be emptied, so the store can
  briefly take almost twice the limit (115 MB with a limit of 67 MB in a
  test). The next stored event ends that, normally within a minute. Keep that
  much disk free.
- **A long read during a flood costs events sooner.** The log counts, so older
  days can be deleted, or telemetry stopped, for content that would fit
  without it. If the log reaches 16 MiB at the limit itself, alerts are dropped
  and counted until the reader closes.
- **A file that is already over the limit**, because the limit was lowered,
  does not grow but does not shrink either; it goes when its day is over.
  Until then the older days are kept as far as they fit in three quarters of
  the limit without it, or in seven eighths until telemetry has stopped (an
  eighth counts as 256 MiB at most); the oldest go first. So the store never
  takes more than that file's size and the limit together. With less than an
  eighth of the limit (at most 256 MiB) free on the disk they are deleted, the
  oldest first, until that much is free, to leave room for new alerts. A file
  that the lowered limit leaves within it, but in its last eighth, costs every
  older day, also where they fit under the limit beside it, because that eighth
  is for alerts; telemetry stays off all the same until the day ends. A limit
  of a few MiB holds only some hundred events, and with 0 no telemetry is
  stored at all.
- **Telemetry resumes at the first sweep that finds room:** after the size
  limit usually just after midnight UTC, when the full day's file is deleted.
  After a full disk it needs an eighth of the limit (at most 256 MiB) free on
  the disk. A disk that stays full below the limit keeps telemetry off, past
  midnight too.
- **Old files stay for an hour after a start or a clock step.** Day files,
  ECS chunks and quarantined files are dated by the wall clock, so a wrong
  clock makes all of them look old. Nothing is deleted for its age until the
  wall clock has run evenly with the boot clock for an hour
  (`clock_step_keeps_alerts`). A suspend of a day or more starts the hour
  again, because the kernel can take its length from a hardware clock that is
  wrong; a shorter one does not. The size limits still apply. A daemon that
  never runs for an hour at a time deletes by size only, and nothing from
  quarantine, which refuses new files at `quarantine_max_bytes`.
- **A clock that stays wrong for longer than an hour is believed.** If it is
  ahead by more than the retention, the files from before the daemon started
  are deleted. What was stored since the start is kept for at least the full
  retention, whatever its date; a restart forgets that. Quarantined files are
  deleted by the same rule, and there is no other copy of them.
- **What is dated in the future stays longer.** A file stored while the clock
  was ahead is kept until that date plus the retention. The size limits can
  take day files and ECS chunks earlier.
- **Each file deleted has a log line and is counted** since the daemon
  started: `store.days_deleted` and `pipeline.ecs.chunks_deleted` in
  `status.json`, for age and for size alike. A day file that cannot be deleted
  has an error line, `store.delete_errors` counts each try, and the next oldest
  one goes in its place.
- **Files that cannot be deleted and leave no room stop telemetry, and the other
  days stay.** New alerts then go only where today's file has free pages or
  telemetry to delete; those that find neither are lost, and counted as dropped.
  With today's file they are over the size limit, so nothing is
  gained by deleting the rest. That is known once their deletion was tried. A
  file that is over the limit by itself is tried first. Several that are over
  it only together are tried in their order, so days older than the last of
  them are deleted before. 0.1.0-rc.5 does not keep the other days: if you go
  back to it with an older file that is over the limit by itself and cannot be
  deleted, it deletes all others before today's as soon as it runs (from the
  code, not tested). Copy `/var/lib/trueroot/store` first if you need them.

## Memory of the queues

An event takes 4.4 kB, one with the most arguments and ancestors the kernel
records 23 kB (`tests/event_size.rs` measures both, with the allocator's
rounding). The large queues are therefore bounded by memory as well as by
number. The most that each can take:

| What | Bound | Memory |
|---|---|---|
| Event store queue | 65,536 telemetry events and 10,000 alerts | 320 MiB |
| ECS file and forward feed queues | 8192 telemetry events and 1024 alerts each | 128 MiB together |
| Events between the stages, detection queue, a store batch | 6144 events | 138 MiB |
| File changes for the integrity worker | 16,384 | 163 MiB |
| Process table | 65,536 processes | 116 MiB |

That is 865 MiB of the unit's `MemoryMax` (1 GiB) if all of them are full of
the largest records at once, which takes a stopped disk, a stopped integrity
worker and a host that runs nothing but such commands. It is a sum of measured
sizes, not a measurement of a daemon in that state. The rings add 9 MiB and
the records held at start up to 1.5 times that; the rules and the database
caches need the rest. When only the disk stops, on ordinary events, the store
queue takes some 290 MB and each feed queue some 36 MB.

An event that does not fit is dropped and counted as for a queue full by
number. Alerts come first: the oldest queued telemetry makes room for them.

## Process details

- **The daemon remembers 65,536 processes.** Executable, ancestor chain and
  tag origins of an event come from that table. Processes that ended make
  room first, so a long-running one stays however many come and go. One
  whose exit record was lost is found in `/proc` before a running one has to
  go: at most once a second the table is compared with the processes that
  run. When more than that are running, or came within that second, the
  untagged one seen first goes, and tagged ones last.
  Later events of such a process, and of its children, can lack those
  fields. Tags and verdicts are the kernel's and stay right. Each eviction
  of this kind is counted in `pipeline.live_evicted` and in the coverage
  event's `userspace_drops.processes_forgotten` (`degraded`). No event is lost,
  so `plan` does not count it as a loss. A process that ended and
  made room is not counted, although a child that is still running then lacks
  its ancestors: the table does not know whether an ended process has a child
  that runs.
- **A parent is confirmed before it is believed.** When the exit record of a
  process was lost and its pid is in use again, the start time in `/proc`
  tells the two apart. Two cases are left, and both need that lost record:
  - At most 1000 parents a second are looked up. Past that rate, and when the
    look fails, the parent on record is taken as it is, and counted in
    `pipeline.parents_unchecked` (in `trueroot status` too; no coverage event,
    since nearly all of them are right). One process that forked without an
    exec can use the rate up with file changes or policy matches of its own.
  - When the later owner of the pid has ended too (a double fork), `/proc`
    has nobody to compare with, and the former owner is named as the parent.
    It cannot be told from a parent that has just ended.

## ECS feed

- **The ECS JSON-lines feed is lossy by design.** Process start and exit
  events pass a byte-rate limit (`ecs_rate_bytes_per_s`, default 4 MiB/s,
  `ecs_burst_bytes` 16 MiB). Over the limit they are dropped and counted
  (`pipeline.ecs.dropped_rate`, coverage `degraded`). The feed is also
  bounded in size: when the total passes `ecs_max_bytes` (512 MiB), or the
  filesystem is full, the oldest whole chunk is deleted, so history can be
  shorter than `ecs_retention_days` (3). Alerts and coverage events bypass
  the rate limit, and the SQLite store is not rate limited, so it holds
  what the feed dropped.
- **Files rotate by size; ship them promptly.** A chunk
  (`events-YYYY-MM-DD.N.jsonl`) is closed at `ecs_chunk_bytes` (64 MiB) and
  the next one started, and a forwarder that falls behind loses whole
  chunks to the cap or the age sweep, with only a log line and
  `pipeline.ecs.chunks_deleted` to show it. The rate and cap
  defaults are measured in a VM, not on a real desktop.
- **A closed or full feed reads unhealthy.** While the ECS directory cannot
  be opened, or the last write failed for lack of space, `trueroot status`
  exits 1 and the lines not written count in `dropped_closed` or
  `dropped_full`. Drop counters alone never change the exit code. While
  the feed is closed the store, the hooks and the heartbeat keep running,
  and `status` keeps exiting 1 until a write succeeds again.
- **A feed that does not keep up stops alone.** On a frozen file system, or a
  disk or mount that hangs or crawls, the ECS file and the forward feed each
  wait on a thread of their own, behind a queue of 8192 events and room for
  1024 alerts more ([memory](#memory-of-the-queues)). A full queue holds the
  pipeline back at first, so that a short backlog arrives whole. While it
  does, a busy host can lose telemetry for all outputs, the event store
  included; it is counted in `pipeline.queue_drops`. Once one write has taken
  2 s, or the feed has held the pipeline back for 10 s in all since its queue
  was last empty, events are dropped from that feed instead
  and counted in its `dropped_queue` (coverage `degraded`). Telemetry goes
  first: for an alert the oldest that is queued. Lost coverage events are
  counted in `dropped_coverage`. `status` says `STUCK` and exits 1, until the
  write returns or the queue is half empty; after those 10 s, until it is
  empty. A feed whose queue never runs empty gets the 10 s only once, however
  long ago it used them.
  What is queued is written then. A stop gives each feed 5 s to write its
  queue and close its file. What is left then is given up: it is counted and
  its number logged, with the event being written, which can still arrive. The
  event store has its own queue and limits. With the default paths it shares
  `/var` with the ECS file, so a freeze there stops both. A daemon that starts
  while the file system is frozen waits for it as a whole: it opens the feeds'
  files before the pipeline runs. Its heartbeat ends when that takes more than
  90 s, and `heartbeat_timeout_s` (30 s) later nothing is enforced for as long as
  the wait goes on (from the code, not tested). Keep `ecs_dir` and `forward_dir`
  on a local disk, and do not restart the daemon while a snapshot freezes it.

## Login user (`user.audit`)

An exec event carries the kernel's audit login uid (`user.audit.id`) and
audit session (`user.audit.session_id`), so a command run after `sudo -i`
still names who logged in (`exec_names_login_user`).

- **It can be changed.** PAM sets it at login. After that, root with
  `CAP_AUDIT_CONTROL` can set it to anything, and a process in no login yet
  can set it once without privilege, unless audit rules make it immutable
  (`auditctl --loginuid-immutable`). Read it as attribution, not proof.
- **Absent is normal.** A service, a timer and anything else no login
  started has none, and neither does a login whose PAM stack lacks
  `pam_loginuid`. On a kernel without `CONFIG_AUDIT` it is always absent; the
  daemon logs the unresolved offset once at start and loses nothing else.
- **Numeric, and on exec events only.** The name is not looked up, and exit,
  policy, network and self-protection events do not carry it: join on
  `process.entity_id`. Where the login came from is not recorded.

## Host, agent and severity fields

Every event carries `host.name`, `host.id`, `agent.type` (`trueroot`) and
`agent.version`; a coverage event also carries `host.os.kernel`,
`host.architecture` and, in `lineage.coverage.resources`, what the daemon
itself uses. Events written by an older version lack these fields and still
read.

- **`host.id` is not the machine id.** `/etc/machine-id` is confidential
  (machine-id(5)), so the field is derived from it the way
  sd_id128_get_machine_app_specific(3) does. On the host,
  `systemd-id128 machine-id --app-specific=21e8766ce13844d2a64c2c3f665079c1`
  prints the same value.
- **Cloned machines share a `host.id`** when they share `/etc/machine-id`.
  Empty that file in the image before it is cloned (`: > /etc/machine-id`,
  so systemd writes a new one at first boot), and delete
  `/var/lib/dbus/machine-id` if it is a copy and not a link, since systemd
  would take the id from there. To repair a clone, do the same on it, run
  `systemd-machine-id-setup`, and reboot; its `host.id` then changes.
- **A host without a valid machine id** gets a random `host.id`, kept in
  `host-id` in the state directory, and the daemon logs a warning. Deleting
  the state directory changes it, and a clone that includes the file shares
  it. A valid machine id that appears later takes over at the next start.
- **`host.name` is the kernel's host name when the event is written**, as it
  was set on the host: often a short name, and fully qualified only where the
  host name was set that way. A change shows from the next event on. A host
  with no name uses its `host.id`.
- **A log shipper may set `host` and `agent` itself** and overwrite these.
  Configure it to keep the fields that are there.
- **`event.severity` is a scale of 1, 21, 47, 73 and 99** (informational,
  low, medium, high, critical). A Sigma match takes it from the rule's
  `level`, and has none when the level is missing or unknown. For the rest it
  is a default: an allow match is 1; an audit match 47; a denied one, or one
  let through on a stale heartbeat, 73; a self-protection record 73 (21 when
  it has the shape of a feature probe or is `record_only`, but 47 for a
  `record_only` signal that stops the daemon and that neither systemd nor the
  watchdog sent); a connection that could not be judged
  because names were unavailable 21; a web burst or an antivirus match 73; a
  file change that alerts 47; a response action 21, or 47 when it failed.
- **`threat.technique.id` comes only from a Sigma rule's `attack.t...` tags.**
  A tag that is not a technique id gives no field. The rules shipped today
  have no such tags, so their alerts have no `threat`.
- **`resources` counts the daemon process only**, not the antivirus workers
  it starts. `cpu_time_ms` is the total since the daemon started.

## Detection and forward feed

Four configuration keys, all off by default:

| Key | Default | Meaning |
|---|---|---|
| `sigma_rules_dir` | unset (no detection) | Directory of Sigma rules. Files at the top are the rule set `local`; each subdirectory is a rule set named after it, with an optional `ruleset.toml` (`license = "..."`). |
| `forward_dir` | unset (no feed) | Directory of the alerts-and-coverage feed for a log shipper (`events-*.jsonl`). |
| `forward_max_bytes` | 64 MiB | Cap on the forward feed's chunks. A chunk is an eighth of it; retention follows `ecs_retention_days`. |
| `forward_rate_bytes_per_s` | 64 KiB/s | Rate of alert lines; the burst is 16 × the rate, at least 64 KiB. |

Give `forward_dir`, and `ecs_dir`, a directory that nothing else uses. At T2
each is part of the `trueroot.self` class with everything below it, so with
`/var/log` there, enforcing would refuse a tagged lineage every write to a log
in it.

`packaging/profiles/server.toml` is a config for a small server that turns
on Sigma detection, the forward feed, file integrity and the antivirus, all
without blocking anything; its comments explain each value. In a release
archive, `install.sh --config profiles/server.toml` installs it and the rule
packs. By hand, copy it to `/etc/trueroot/config.toml`, and the rule packs from
`crates/trueroot/assets/sigma/` (`share/trueroot/sigma/` in the Nix package)
to `/etc/trueroot/sigma/<pack>/`: real files, root-owned, 0644 in 0755
directories.

**Expect some alerts from normal work.** With this profile a file change that
the package manager did not make is an alert. snapd is not known as a package
manager, and each snap refresh writes and removes unit files and links below
`/etc/systemd/system`, so a server with snaps gives several file alerts per
refresh, which can be every week. Configuration management and certificate
tools that write watched files do the same. Log rotation gives none: `/var/log`
is not watched, and `security_tool_stop` leaves out the reload signal that
rotation sends. Stopping or restarting a security service, also during its
package upgrade, does match that rule. This is read from the rules and the
code, not measured on a server.

| Pack | Rules | What it looks for |
|---|---|---|
| `linpeas` | 8 | Local enumeration and credential search |
| `web` | 1 | A command batch run by a web server's child |
| `agent` | 6 | An AI agent (`AGENT`) asking systemd, D-Bus, a container runtime, `at` or `cron` to act for it |
| `ransomware` | 4 | Snapshots deleted, the firewall flushed, many services stopped at once, rescue mode masked |
| `linux` | 9 | Reverse shells, a download piped to a shell, programs in shared memory, security tools stopped, logs wiped, a second uid 0, setuid shells, miners |

On every host, a Sigma rule that goes by the directory in `Image` or
`ParentImage` can miss a program that was started by a relative path. The daemon
completes such a path with the working directory of the process. If the process
has ended before the daemon looks, or that directory is deleted, the path stays
relative. The event then has `lineage.path_relative: true`: look for those as
well (from the code, not tested).

`trueroot sigma check <dir> [--json]` loads a directory the way the daemon
does, with the caller in place of root as the required owner, and reports
each file's class and how many rules the kernel hook could express.

A Wazuh agent can ship the forward feed with this block in its `ossec.conf`,
inside `<ossec_config>`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/trueroot/forward/events-*.jsonl</location>
  <only-future-events>no</only-future-events>
</localfile>
```

Restart the agent after this change. Lines already in the feed files at that
moment are not sent, only what is added later.

`deploy/wazuh/test-delivery.sh` tests it against a Wazuh **5.0.0** agent,
manager and indexer in containers, with events written by the daemon's own
sink. No test ran on a server. What it shows for 5.0.0:

- **Lines arrive once and unchanged**, also across chunks, at the change of
  day, and after trueroot restarts. 300 lines written while the manager was
  stopped for some minutes arrived later.
- **A longer outage of the manager loses lines.** This is read from Wazuh's
  source and documentation, not tested. The agent goes on reading the feed and
  keeps the lines in memory: 1024 in the log collector's queue
  (`logcollector.queue_size`), and up to 4 MB, by default, in the agent's send
  buffer. A line that does not fit is dropped, with a warning in the agent's
  `ossec.log`. A reboot or a restart of the agent loses what is still in
  memory. The agent does not read those lines again; they stay in the feed
  files until trueroot removes the old chunks. The same queue can overflow without an
  outage, when many lines are read at once, such as the backlog after the agent
  was stopped. To raise the limit, set for example
  `logcollector.queue_size=20000` (128 to 220000) in the agent's
  `/var/ossec/etc/local_internal_options.conf` and restart the agent. A larger
  queue takes more memory and moves the limit; it does not remove it.
- **Wazuh 5.0 needs our decoders and rule.** Without them it receives the
  lines and keeps none of them as an event or a finding. The files are in
  `deploy/wazuh/`, and the script shows the API calls that load them: two
  integrations, a decoder in each, the rule, the root decoder in the space's
  policy, promotion from draft to test to custom, and a detector on
  `wazuh-events-v5-security`. Then each alert raises one finding, all at level
  `high`; trueroot's own severity is in `event.severity`. A coverage report
  becomes an event only. Do not run these calls as they are on a server with
  custom content: they promote everything that is in draft, not only our files,
  and replace the root decoder of the custom policy.
- **Most of `lineage` is not searchable there.** The Wazuh schema has no such
  field. The decoder keeps the reason in `event.reason` and the tags in
  `tags`; the rest is only in `event.original`.
- **Each event names its host twice**: Wazuh's agent name in
  `wazuh.agent.name`, and trueroot's `host.name` and `host.id`.
- **The agent can read the feed.** Its files are 0600 and owned by root, and
  the agent's log collector runs as root.
- **Lines are skipped when a chunk begins while the agent is stopped.** The
  agent starts at the end of a file it has not seen before, so what that chunk
  holds by then stays on the host only. A chunk begins at 00:00 UTC, when the
  last one is full, and at the first event after a boot on a new day. Without
  `<only-future-events>no</only-future-events>` the agent also skips what was
  added to a chunk it knows.
- **A line over 65279 bytes is dropped**, with an error in the agent's log for
  the first one. From the code, an ordinary alert stays below that. The report
  of a `kill-lineage` with many long program paths can pass it, and so can a
  coverage report with very long lists. trueroot does not cap the line.

**Wazuh 4.x loses lines at every new chunk.** Checked by hand on **4.14.12**,
manager and agent only, with the same block:

- The agent looks for new files every 64 seconds and starts at the end of each
  one it finds, whatever `<only-future-events>` says. Of 300 lines written
  within a minute over six small chunks, 70 arrived. With
  `logcollector.vcheck_files=1` in the agent's `local_internal_options.conf`,
  and the agent restarted, it was 257 of 300, and 11 of 12 at the change of
  day. So the first alerts of a day can be missing in Wazuh; they stay in the
  feed and the store on the host.
- Within a chunk the agent knows, lines arrive once and unchanged, also after
  the agent or the manager was away for some minutes. The 65279 byte limit and
  `logcollector.queue_size`, with its default and range, are the same. The
  agent warns only once, at the first line it drops from a full queue.
- 4.x decodes the JSON by itself, `lineage` included, but raises no alert until
  `deploy/wazuh/rule-trueroot-4.x.xml` is in the manager's `local_rules.xml`
  and the manager is restarted.
- **Alerts about a file probably do not reach the indexer or the dashboard.**
  Verified in the 4.14.12 source: its index template maps `data.file` as a
  plain `keyword`, while `file_change`, `av_match`, `policy_match` and the
  antivirus action alerts carry `file` as an object. Inferred and not tested,
  since no 4.x indexer ran: the indexer rejects such an alert as a whole. It is
  in the manager's `alerts.json` either way.

- **Detection observes; it never denies.** A `sigma_match` is an audit
  alert. The kernel verdicts do not wait for it.
- **The shipped rules see commands, not actions.** They match names and
  arguments, so a renamed tool, a syscall made directly, a shell builtin or
  a redirection is missed, and so is a loop in a script file that stops one
  service per command. They were tested on written samples, not on recorded
  attacks.
- **`Image` is the execve path.** A script started through its shebang shows
  the script as `Image`, not the interpreter. A rule written for
  `Image|endswith: /python3` only sees direct interpreter calls.
- **Command lines are cut at 512 bytes** (the kernel argv buffer), so a
  value past that point never matches. `cmdline_maybe_truncated` counts the
  evaluations that may have been cut.
- **Users from a directory stay numeric.** The static musl binary has no
  NSS, so `User` is a name only for accounts in `/etc/passwd`.
- **Matching is case-sensitive** (Wazuh 5.0 semantics; open item 1).
  SigmaHQ rules assume case-insensitive matching; `trueroot sigma check`
  counts the rules with an upper-case letter in a value (`has_upper`).
- **Parent fields can be absent.** `ParentImage` and `ParentCommandLine`
  are missing for a parent that started before the daemon, or that the
  detection thread's table evicted (`parent_miss`).
- **A slow rule set loses detections, not events.** Detection runs on one
  thread behind a 1024-event queue. When the queue is full an exec is not
  evaluated: it is counted in `pipeline.sigma.dropped_input` (and in
  coverage `detection.unevaluated`, which reads `degraded`), while the
  store, the ECS feed and the verdicts keep every event. The test-only
  `--test-sigma-delay-ms` slows every evaluation to force this; like every
  daemon `--test-*` switch it exists only in the VM test build (the
  `vm-tests` feature), not in a release binary.
- **The forward feed is lossy over its rate.** Alert lines past
  `forward_rate_bytes_per_s` are dropped and counted
  (`pipeline.forward.dropped_rate`, coverage `userspace_drops.alerts`,
  `degraded`); the store still holds them. Coverage lines are never rate
  limited and never counted as drops. Exec and exit events never go to the
  forward feed.
- **A local user can crowd alerts out of the forward feed.** All alerts share
  the one rate, and there is no limit per rule or per user. A user who sets
  off any rule in a loop uses up the rate, and other alerts are dropped from
  the feed meanwhile. If the shipper is down, the same loop also pushes older
  alerts out of `forward_max_bytes`. The drops are counted as above, so treat
  `degraded` with `userspace_drops.alerts` as a reason to look at the store on
  the host. The same number also counts alerts that never reached the store:
  see `pipeline.queue_dropped_alerts` and `store.dropped_alerts` in
  `status.json`. A higher rate only makes the loop work harder.
- **A skipped scan is not an alert.** `av_skip` (a file due a scan got no
  verdict) is `event.kind = "event"`, so it stays in the store and the ECS
  feed but not the forward feed. There a skip shows as the coverage event:
  `skipped_by_size`, or `degraded` for an unexpected skip (not `size`, `fs`
  or `vanished`).
- **`sigma_rules_dir` must be a real directory of regular files.** A
  symlink at either level is refused, so a `/nix/store` link farm
  (`linkFarm`, `symlinkJoin`) does not load: copy the rules into one store
  path and name that path. A top-level subdirectory named `local` is
  refused, since `local` names the files at the top. The directory, its
  ancestors and every file must be root-owned and not writable by group or
  other; a refused reload keeps the previous rule set and sets
  `load_error`.
- **Secrets in the forward feed are masked on a best-effort basis.** The
  list is in `crates/trueroot/src/redact.rs`. A value is replaced with
  `[REDACTED]` when its name says it is a secret (`--password x`,
  `--token=x`, `DB_PASS=x`, `"client_secret": "x"`, `X-Api-Key: x`), in an
  `Authorization` header (a scheme that is not known is masked with it), as
  the password of a URL, as the option of some programs (`curl -u`,
  `mysql -p`, `sshpass -p`, `redis-cli -a`, `ldapsearch -w`, `mongodump -p`,
  `docker login -p`), or when it starts like a well-known token (GitHub,
  GitLab, Slack, a JSON Web Token and others). In `name:x`, for `curl -u`
  and in a URL, the name is masked too when it is such a token or when the
  password is empty, because some APIs take the key there. When the password
  is a command in backticks and it is in doubt where the backticks open, or
  the command starts with a space or an operator (``admin:`</run/pw` ``), it
  can count as empty.
  `pipeline.forward.redacted` in `status.json` counts them, in the lines
  that were written. Only process arguments and burst command lines are
  masked, not file paths. **Do not rely on it to keep secrets out of a log
  store.** The next two entries list the known misses; there will be others.
- **Masking misses these wherever they are.**
  - A secret under a name it does not know (`--credentials x`,
    `Cookie: session=x`), a bare positional one, or an option that is not in
    its table (`curl --cert file:x`).
  - A key as the user name with no colon after it (`curl -u x`,
    `https://x@host`), unless it is a well-known token.
  - `mongo -p x` where `mongo` comes right after an option, whose value it
    may be (`--entrypoint mongo`), except an option of `sudo`, `env` and the
    like; and `login -p x` without `docker`, `podman`, `az` or another
    program of the list before it.
  - A name and value written another way: `password = x`, SQL
    (`PASSWORD 'x'`), a JSON array (`["--password","x"]`), and encoded text
    (`%3D`, base64).
  - A value in the next word that starts with `-` (`--password -x`), which
    reads as another option.
  - A URL password with a `/`, `?`, `#`, space or quote that is not
    percent-encoded, and `user:x@host` without `scheme://`.
  - The next argument after a header name on its own (`X-Api-Key:` `x`),
    except for `Authorization:`; and after `Authorization:` on its own, a
    word that starts with `-` or is a URL, and what follows it.
  - In a list of fields (`a=1,password=x,b=2`, a connection string, a URL
    query), what follows a separator that is part of the secret.
  - A well-known token without such a name, when it was cut short by the
    512-byte argument buffer or the 128-byte burst sample.
- **Masking depends on where an argument ends.** In `process.args` that is
  known, and a value goes to the end of its argument, spaces and quotes
  included. It is less certain in two places:
  - A script (`sh -c '...'`) is read with the shell's quoting rules, but not
    parsed: a secret inside `$(...)`, a here-document, after an escaped
    quote in `$'...'`, or after quotes or backticks that do not pair up (an
    apostrophe in a comment) can pass.
  - Burst command lines were joined with spaces, so
    `PGPASSWORD=two words` forwards `words`. Only quotes that are still in
    the text keep such a value together. After quotes that do not pair up a
    secret can pass, as in a script, and so can one that follows a `;`
    without a space after the user name of `curl -u` (`curl -u me;TOKEN=x`).
  - After `curl`, the `-u` of a quoted command later in the text counts as
    curl's, and the rest of the quotes as its user name. So the password in
    `curl h; ssh h "mysql -u b -px c"` passes in a burst command line, and
    in a script when a single `&` stands in place of the `;`.
- **Masking can hide too much.** When the end of a value is in doubt the
  rest of the argument goes, so `watch 'TOKEN=x cmd'` hides `cmd`, and text
  such as `password: reset` is masked. After `Authorization:` on its own
  every word goes up to an option or a URL, so
  `grep -r Authorization: /home /root` hides both paths. `-p` after a host or
  file named `mongo` hides a port (`ssh mongo -p 2222`), and `curl -u me:`
  hides `me`. The store has the original.
- **The store and `ecs_dir` are not masked.** They are root-only and stay on
  the host, and `trueroot explain` shows the command line as typed. If you
  ship `ecs_dir` off the host, secrets go with it: ship `forward_dir`.
- **`forward_dir` must not be `ecs_dir`.** The daemon refuses to start
  when they name the same directory, by path or through a symlink.

## Antivirus

trueroot ships no malware signatures. Until an operator imports a rule set
(`trueroot sigs add`), the only rule is the scanner's self-check, so an
enabled scanner that finds nothing says nothing about malware.

**A rule file that is gone or damaged is reported, not repaired.** When a file
that the rule store's manifest names has been deleted, or its sha256 is not the
one in the manifest, the scanner goes on with the other rules. `trueroot
status` names the rule sets and exits 1, the journal has an error line and the
coverage event is `degraded`; `install.sh` says it too, and does not undo an
upgrade for it. Until each is [put right](usage.md#antivirus-rule-files), a
clean scan lifts no deny entry, and `trueroot quarantine restore` needs
`--force`. The daemon notices when a scan worker starts, not when the file
changes. The sha256 finds damage, not an attacker: root can change the manifest
too. A rule file that is as imported and does not compile still keeps the
scanner from starting (`down`).

**An ordinary user can keep files from the scanner, and hold it up.** With
`av_enabled` a helper process asks the file systems, not the daemon, and the
scanner gives up after a while: 2 s for the name of a file, 5 s for the next part
of a directory or for taking a name away, 5 s and more, by its size, for reading
a file that matched. A stop, a restart and an upgrade wait for the scanner for
15 s at most.

- What it gave up is not scanned. It counts in `scanner.unscanned.timeout`, with
  an `av_skip` event for the path; a directory counts once, not each file in it.
  A directory is listed again by the next sweep (`av_sweep_interval_s`), a file
  is opened again the next time it runs or a sweep finds it. Once a sweep has
  waited 30 s for one user's directories, each further one of that user has
  100 ms to answer, so one on a slow disk can be given up too.
- A match in a file that could not be read again for its hash is an `av_match`
  without a hash. The response waits until it can be read, which is tried again
  after 2 s to 64 s. If the file cannot be looked up at such a try, or too many
  readers are left behind (below: 4 for its owner, or 32 in all), there are no
  more tries: the next start of the file or the next sweep that finds it leads to
  the response.
- A name that could not be taken away counts in `scanner.quarantine.failed`. The
  helper still removes it once the directory answers. That moves the change time
  of the file, and the deny entry no longer fits: a file that still has another
  name can be mapped until it is scanned again, which its next start leads to.
- A helper that does not come back is left behind until its call returns. With 4
  left behind for the same work on one user's files, or 32 in all, nothing more
  is asked and the rest is given up at once. One user can bring it to the 32
  (from the code, not tested). Then nothing is listed, and a file is scanned
  only if the kernel has its name in memory, as it has for one that was just
  started (tested with 32 left behind); a match gets its alert, and its response
  once some of the 32 have ended, unless a try before that cannot look up the
  file. Scans have a limit of their own: once 32 processes that read files are
  left behind, nothing is scanned (from the code). So there can be 64 in all.
  What is given up counts in `scanner.unscanned.timeout`, so coverage says so.
- While the scanner looks for the processes that use a file it matched, a user
  can still hold it up for longer. `trueroot status` may say `running` meanwhile;
  the backlog grows, and files count as unscanned only once the queue is full. A
  stop goes on after 15 s.

What the policy refuses and what is recorded of programs, files and connections
does not wait for the scanner.

**A program that only its own mount namespace has is not scanned**, for example
one in a container or in the private `/tmp` of a service. It counts in
`scanner.unscanned.unresolved`. So does a program that was started by a relative
name (`./p`) and has ended before the scanner looks, for example in a
`./configure`; coverage can then read `degraded` for a short time.

**In some cases the scanner can miss a program or a script without a report and
without a count**, if a user of the host sets out to do so (from the code, not
tested). No file system is free of such cases; btrfs, bcachefs, overlay and
tmpfs, among others, have more of them. This is so in all versions.

**A script that is given to an interpreter** (`sh x.sh`) **is not scanned at its
start and is not counted.** A sweep can still find it if it lies below a
directory of `av_watch_dirs`. This is so in all versions (from the code, not
tested).

**A script that is started by a relative name** (`./x.sh`) **is not scanned at
its start.** It counts in `scanner.unscanned.vanished`, and coverage does not
become `degraded` by it.

**A rule store that was lost whole before v0.1.0-rc.5 looks like one that never
had rules.** Older versions keep no copy of the manifest. From v0.1.0-rc.5 on
the sets are named as missing, unless `/var/lib/trueroot/sigs.json` is gone as
well. If both `sigs/` and `sigs.json` are lost, nothing is reported and clean
scans lift deny entries.

The scanner runs in the daemon (`av_enabled`, off by default; `av_mode`
is `audit` by default). One kernel hook reads its verdicts: `mmap_file`,
on executable mappings of a file.

- **The default refuses nothing.** In audit mode a match is an alert and
  no deny entry is written, so the hook finds nothing and reports nothing.
  A mapping is refused only with `av_mode = "enforce"`, `enforce_enabled`
  and a fresh daemon heartbeat; with a stale heartbeat the hit is reported
  (`audit_stale_heartbeat`) and the mapping proceeds.
- **Only executable file mappings are checked.** `mmap` with `PROT_EXEC`
  of a file in the deny table is refused, which covers a shared object
  loaded by the dynamic linker or `dlopen`. Not covered: a file mapped
  without `PROT_EXEC` and made executable later (`mprotect`), a file read
  into anonymous executable memory, and a script given to an interpreter.
- **`execve` and `open` of a denied file are not refused.** The `av`
  hooks on `bprm_check_security` and `file_open` are not built. An exec of
  a denied file is expected to fail when the kernel maps its text, after
  the point where `execve` can return an error, so the process dies
  instead of seeing `EACCES` (**not measured**; no VM scenario runs it).
- **A deny entry rarely outlives the response.** In enforce mode the
  entry is written first, then the holders are killed and the file is
  quarantined, and the entry is removed with the file's last name. It
  remains only while the file does: holders that would not die or could not
  be decided (see "Which processes a quarantine kills"), a failed
  quarantine, or other hard links (the link count read from the file
  after the removal, not the one a stored copy recorded). Removing the quarantined name changes
  the inode's change time, which the entry is matched on, so an entry
  that stays is written again with the change time the inode has after
  the removal; the file's other names pass the hook in between. If that
  second write fails, the outcome is a failure with a `deny entry:` error.
- **The deny table holds 4096 entries, and a full table costs the entry,
  not the response.** When there is no room for a match's entry the
  holders are still killed and the file is still quarantined; the
  `av_quarantine` event then has outcome `failure` and a
  `quarantine_error` that starts with `deny entry:`, and
  `scanner.quarantine.failed` counts it. What is lost is the refusal at
  map time: a holder that restarts before the name is gone is not refused,
  and neither are the file's other hard links. A user who can make 4096
  matching files that each keep a second hard link outside a watched
  directory can bring the table to that state for as long as those files
  exist.
- **Entries of files that are gone are collected, where the file system
  allows it.** With each entry the daemon saves the file's kernel file
  handle (`state_dir/av/deny-handles`). When an insert finds the table
  full, and once after each daemon start (the table is pinned and outlives the
  daemon), every entry's handle is opened: an entry goes when the handle is stale
  (the inode was freed, even if its number was given to a new file) or
  when the file no longer has the change time and size the entry holds
  (such an entry can never match). It is not run on a timer: a dead entry
  costs nothing until the table is full. After a collection that removed
  nothing the next one waits 60 seconds. An entry is kept, and can hold
  its slot for ever, when nothing can be said of its file: a file system
  other than ext2/3/4, XFS, btrfs and tmpfs (on NFS, overlayfs and FUSE a
  stale handle can also mean a server did not answer, so there is no
  sound test and none is guessed), a file system that is not mounted in
  the daemon's mount namespace at that moment, a daemon without
  `CAP_DAC_READ_SEARCH`, or an entry written before its handle could be
  saved. On the listed file systems an I/O error while the kernel reads
  the inode also reads as stale, and the entry of a file on a failing
  disk can go. Whether a deleted file
  that a process still holds open reads as stale differs by file system
  (**not measured**); where it does, the entry kept for a holder that
  survived the kill can be collected while that holder lives.
- **A second response to a file whose name is already gone is not a
  failure.** The start sweep and the retry of a known-bad path can scan
  one file twice. The second response finds no name and no link left,
  reports the stored copy, and leaves no entry.
- **Any other change of a denied file's change time lapses its entry.**
  Removing or adding a hard link by hand, a rename, `chmod`, `chown` or
  `touch` each move the change time, and the entry then matches nothing
  until the scanner sees the file again (an exec of it, or a sweep of a
  watched directory). Nothing rescans a file that is only mapped.
- **No deny entry is ever written for the daemon's own key.** The daemon
  starts its scan workers from its own executable, so an entry for that
  file's key (device and inode) would stop the workers and the daemon's
  next start. A match on the running binary itself never asks for one: it
  is an alert only (see "A match on the running trueroot binary" below).
  The table also refuses the key on its own, and that refusal covers the
  entry only. A file that has the
  key but is not the running binary by the identity test (other content,
  a change around its scan, or an identity the daemon could not read)
  gets the rest of the normal response without the entry: the outcome is
  `failure` with a `quarantine_error` that starts with `deny entry:`, and
  the file's other hard links are not refused.
- **A changed file is a different file.** The entry matches on the
  change time and size the scan saw. A file changed after its scan passes
  the hook until it is scanned again.
- **Strict mode is not built.** `av_strict` is parsed and has no kernel
  effect: nothing unscanned is refused or reported by the hook.
- **The kernel hit names the file by inode and device.** `av_hit` carries
  `file.inode` and `file.device` and an empty `file.path`; the scanner's
  `av_match` for the same file carries the path. `rule` is absent, and
  the per-entry hit count is kept in the kernel but shown nowhere.
- **At most one `av_hit` per file per second**, however many mappings are
  refused; the rest are counted on the entry only. A hit that
  neither ring buffer had room for is counted in
  `scanner.unscanned.kernel_record_drops`.
- **The hook is attached only while the antivirus is enabled.** With
  `av_enabled = false` (the default) the `av` group is not attached: no
  mapping pays for it, the hook is in neither `hooks_attached` nor
  `hooks_failed`, and `trueroot status` and `trueroot coverage` say the
  antivirus is disabled. Entries a previous run left in the pinned table
  are then read by nothing: they are neither reported nor refused until a
  daemon with the antivirus enabled starts. Turning the antivirus on or
  off takes a daemon restart. With it enabled, each executable file
  mapping costs the inode-key reads and one map lookup; other mappings
  return after two argument reads (**not measured**).
- **Where the hook is not attached with the antivirus enabled** (below
  T2, a kernel without the offsets or the `mmap_file` prototype it reads,
  a verifier rejection), the scanner still alerts and quarantines; nothing
  is refused at map time, and at T2 the hook is listed in `hooks_failed`.
- **`trueroot quarantine add` writes no deny entry.** The CLI does not
  open the kernel table.

### Which processes a quarantine kills

The daemon's own response and `trueroot quarantine add` kill every process
that runs the file or maps it executable. The file is known by its device and
inode, read through `/proc/<pid>/exe` and `/proc/<pid>/map_files`, so the mount
namespace of the process, its path for the file, and a name that was deleted or
swapped do not matter. A process that only may hold the file is never killed.
It is named, `trueroot quarantine add` exits with 70, and the daemon logs it,
puts it in the event's `quarantine_error`, counts it in
`scanner.quarantine.failed` and keeps the deny entry.

If the only reason is that the last search had not enough time (below), all of
that is the same but for the counter: it is `scanner.quarantine.unsettled`. The processes
of any user can bring that about, so it is kept apart from the failures. But a
process that only may hold the file counts as a failure whoever started it, so
`failed` can rise without a fault too: look at the pid, if one is named. A rise of
either makes the coverage report `degraded`.

After a start the `scanner` block of `status.json` stays at `"state":
"starting"`, with 0 workers and 0 in `quarantine.items` and `quarantine.bytes`,
until the daemon has counted the quarantine for the first time. That takes
longer the more files are in it. `trueroot status` exits 1 until then, and
`install.sh` waits only 60 s for a healthy daemon: with a quarantine that takes
about as long to count, an upgrade fails its health check (from the code, not
tested).

With `av_enabled`, the files on the known-bad list are looked up once the daemon
has started, not before, and scanned ahead of all others. Until that scan is
done, such a file is refused only if its deny entry is still in the kernel's
table. The table outlives the daemon, not a reboot: after one, a known-bad file
whose name could not be taken away can run until it is scanned. A file that
gives no answer counts in `scanner.unscanned.timeout`, with an `av_skip` event,
and is looked up again every 5 minutes and at each sweep.

- **Some processes are never killed: pid 1, the running daemon, every other
  process of the trueroot binary, and the one whose pid `status.json` gives for
  the daemon.** After a crash of the daemon that pid can belong to another
  program. One that holds the file is reported and counted as not killed; only
  the running daemon and the command itself are not looked at. Pid 1 is named
  as well, in the event and by the command.
- **The same file through an overlay is reported, not killed.** A container
  that runs the file from a lower layer has a file with another device number,
  and nothing the kernel shows in user space connects the two. Before Linux 6.8
  `/proc/<pid>/maps` names the file below, and the process is killed. From 6.8
  on, a process is reported when its file is on an overlay (or on a mount
  its namespace no longer lists, such as a `memfd`) and has the size of the
  quarantined file, whatever inode number the overlay shows (`xino=on`
  changes it). A chance match of size is reported too: check the pid. Without
  root the size of a mapped file cannot be read, and every process that maps
  a file on another device from an overlay is reported.
- **On an overlay, device and inode number are not enough to be killed.** Two
  files can have the same ones (layers that are btrfs subvolumes, for which the
  overlay shows one device), and after a write through the overlay a process
  that mapped the file earlier goes on with the earlier content, under the same
  numbers. A process is killed there only if a page of the file in its memory
  is the very page that the quarantined file has. The size of the file does not
  matter: nothing is read or hashed. Any other process with these numbers is
  named, left running and counted as a failure. That is also the case:
  - for a library in an image layer that was written to, or whose owner, mode or
    times were changed, after the process mapped it, even when the content is
    the same;
  - for a library whose first 64 mapped pages the process has all changed in
    its own memory, for example by relocating them;
  - for root without `CAP_SYS_ADMIN`, from whom the kernel hides where a page
    is, and for a kernel without `/proc/<pid>/pagemap`.

  A program is compared as a file, not by what it has mapped, so one that
  unpacks itself and unmaps its file is still killed.
- **A copy is another file.** A process that runs a copy under another name is
  not looked for, and not reported unless it is one of the above. A FUSE mount
  that mirrors a directory, or a network file system mounted again from this
  host, gives the file another identity in the same way.
- **A process that has an ELF file open without mapping it is not reported.**
- **A script's interpreter is reported only while it has the script open.**
  Most shells keep it open; an interpreter that reads the script and closes it
  is not found. Any other process that has the script open, such as an editor,
  is reported as well.
- **A mapping that was made executable and then unmapped, and code copied into
  anonymous memory, leave no trace** in `/proc`, and are not found.
- **Another user than root cannot look into every process.** `trueroot
  quarantine add` without root then always ends with 70 and says how many
  processes it could not read. For a file that is itself on an overlay, root in
  a container without `CAP_SYS_ADMIN` gets the same end: every process with the
  file's numbers is named and none is killed.
- **Not every process that uses the file is always killed. The quarantine then
  says so.** Processes start and end while the search goes on. So `/proc` is
  listed again, and what is new is looked at, until two listings in a row have
  no process that ended before the look. After 2 s without that the quarantine
  does not count as done: it says that the search did not settle, and
  `scanner.quarantine.unsettled` counts it. The file is quarantined all the
  same. Many short processes of other programs can have the same result while
  nobody holds the file. A process that does not hold the file when it is looked
  at, and runs it later in the same search, is not found by that search.
- **A search goes on for 2 s**, listing `/proc`, looking at the processes and
  waiting for those it killed to end, however many there are. What there was no
  time for is not taken for an answer: the quarantine is counted in the same way
  and says that the search did not settle, or names the process for which there
  was not enough time. Such a process is looked at in full after all others, or
  in the last second if the search has not settled by then. The time can still
  run out before every process was looked at. A holder that was not reached goes
  on, and is not named.
- **Where one listing of all processes takes more than 2 s**, on a host with
  very many of them, a holder can be neither killed nor named. The quarantine
  counts as not settled, the file is still moved away, and the daemon's deny
  entry stays.
- **Not in the 2 s** are a listing of all processes before each search; the
  second look at each holder that was found, before it is killed; the look at
  those that are left at the end; a last wait of up to 0.2 s for those that were
  signalled; and a read in `/proc` that the kernel holds up. A quarantine makes
  two searches, so all of it can take more than 4 s; by the limits in the code
  about 16 s at most, without the listings, such reads and the copy of the file.
  Other verdicts of the scanner wait meanwhile.
- **A holder that has not ended by the end of that wait**, for example in
  uninterruptible sleep, is counted in `holders_remaining` and the quarantine
  counts as failed. It ends when the kernel lets it, and nothing reports that.
  If the second search settles and does not find it again, it is in the list of
  killed processes instead: the signal was sent, its end was not seen.
- **The search runs twice**, before the name is removed and after, each time for
  up to 2 s, because a
  supervisor can start the program again in between. What the second one finds
  is treated alike. A program started after it is not looked for. The record
  stored with the quarantined file names only the processes the first search
  killed; the event and the command's output name all.
- **On bcachefs two files can share device and inode number**, in different
  subvolumes. A process that runs the other one is killed as well: the
  comparison above is made only for a file on an overlay.

## File integrity

File integrity (W3) is off unless `fim_enabled = true`.

- **While a directory does not answer, file integrity stands still.** Another
  user of the host can bring that about, and one worker looks at everything that
  is watched, one after the other. It waits there, and no finding comes for any
  other file until the directory answers. Then it goes on, and changes that
  found no room meanwhile are counted in `fim.lost` and found by a scan.
  `status.json` keeps its last values for `fim`, and nothing says that the
  worker waits. Enforcement, the other events and a stop do not wait for it. A
  stop ends it after 10 seconds, or 20 when it had only just been started; the
  next start scans everything.
- **The file-integrity worker is started again when it ends by itself**, 10
  seconds later, with an error in the journal. Until its first scan is done
  `fim.state` is `reconciling`. That scan finds what changed meanwhile, and
  names no process. A file changed and changed back is not seen.
- **A file-integrity worker that is stopped or frozen is not noticed.**
  Untagged root can do that. The worker then reports nothing until it goes on,
  and `trueroot status` does not say so; `trueroot fim scan` ends with an error
  after 120 seconds without an answer, and a restart of the daemon starts a new
  worker, which scans everything.
- **Without the kernel hooks, capture is `scan_only`.** When the FIM hooks
  do not attach, no hook reports a change to a watched file. A change is
  found by the scan at daemon start, by
  `trueroot fim scan`, or by the timer (`fim_rescan_interval_s`, a day by
  default). A file changed and changed back between two scans is not seen,
  and a finding names no process. The daemon reports `scan_only` in
  `coverage.fim.capture`, and keeps the timer running, also when the hooks
  are attached and report changes as they happen. `scan_only` does not by
  itself make coverage `degraded`.
- **What the default sets leave out.** `system-bin` is a short list (`sshd`
  and its helpers, `ssh`, `sudo`, `su`, `login`, `passwd`, the shells,
  `systemd`, `unix_chkpwd`, `ps`, `ls`, `ss`, `find`), not every binary: a
  replaced `cat` or shared library is not seen. PAM modules in
  `/usr/lib/security` (Arch, 32-bit RHEL packages) are not watched. An
  `at` or `crontab` job, a user unit and a shell startup file belong to no
  package, so a person's own edit is a finding too, and each `at` job is
  one when it is queued and one when it has run.
- **A package manager's write is trusted when no database knows the file.**
  A writer that carries only PKG_MANAGER is accepted, with no finding, for a
  file that no package database lists. Everything dpkg starts carries the
  tag, maintainer scripts included. So a new module in the PAM directory
  that no package owns is accepted when it is written under dpkg. The same
  holds for a file dpkg records under another path: on Ubuntu 24.04
  `iproute2` lists `/bin/ss`, so the watched `/usr/bin/ss` is not checked
  against its recorded MD5. In each case the change is still in the event
  stream, with its writer, as `accepted_generated`. A file listed at its
  watched path whose content differs is a finding (`fim.truth_mismatch`).
- **A watched directory that does not exist at the scan is found late.** On
  a new server `~/.config/systemd/user` is usually missing. When it is
  created later, no hook reports it; the next scan (a day by default, or
  `trueroot fim scan`) finds the units in it, and names no process. The
  policy class `persist.user-units` has the same limit until the next apply.
- **A dnf, yum or microdnf upgrade is accepted by digest, not by writer.**
  They write files themselves and carry no PKG_MANAGER tag. In a set with
  `judge = "truth"` the new file is accepted because it matches the rpm
  database; a `baseline` set never asks that database.
- **The first run accepts what is there.** With no baseline, every watched
  file is adopted as it is and reported in one summary event. This is the
  one moment file integrity takes the host's word. The same holds for paths
  a new watch file names for the first time, and for a file that appears in
  a watched directory while the daemon is stopped in the same stop in which
  `active.toml` was edited by hand: the changed watch set is adopted as a
  whole. `trueroot fim apply` does not have this gap.
- **dpkg hashes are a weak hint.** `/var/lib/dpkg/info/*.md5sums` is an
  unsigned MD5 list that root can rewrite, and conffiles have no checksum
  there. A match is reported as `truth.strength = weak` and counted in
  `weak_accepts`. rpm digests are stronger but the database is still a
  root-writable file; changes to either database are themselves watched.
- **A file its rpm package says not to verify is not compared.** With
  `%verify(not filedigest)` a package says that the content changes after the
  install, and `rpm -V` skips it. New content there counts as owned with no
  checksum to compare: accepted from a package manager, a finding from anyone
  else.
- **Kernel capture, as measured (K-F1 corpus).** On debian12, alma9 and
  ubuntu2404 each of 20 ways to change a file (write, truncate, mmap,
  rename over, link, symlink, unlink, chmod, chown, setxattr, removexattr,
  fallocate, splice, sendfile, copy_file_range, io_uring, `O_TMPFILE` and
  `linkat`, a write through a passed fd) is reported by a hook, attributed
  to the process that opened the file, with the hash of the content
  written. No operation is reconcile-only on those legs. On alma9 the
  scenario lifts `kernel.io_uring_disabled` to 0 for the io_uring write
  alone and puts the old value back. A stock AlmaLinux 9.8 install (kernel
  5.14.0-687) boots with `kernel.io_uring_disabled = 2`, the kernel's own
  default (no sysctl file sets it), so there `io_uring_setup` gives
  `EPERM` to every process, root included, until an admin lowers it.
- **A slow operation is reported late, and without its process.** The hooks
  report that a name is made, linked, renamed or removed, or that a mode or
  an owner changes, before the filesystem does it, so file integrity waits a
  second for it to be done, for 256 operations at once. One that is not done
  by then, or finds no room to wait, has failed, was undone or still runs,
  and nothing tells which: it is counted in `status.json` as
  `fim.lost.unfinished` (a rename as `fim.lost.rename_unfinished`), coverage
  is `degraded`, and about a minute later a scan reports what changed, or
  nothing when nothing did. A file that was changed and put back before that
  scan is counted but not named. An operation still not done at that scan is
  left to the next one (a day by default, or `trueroot fim scan`). A package
  manager's slow operation is judged with its process when the package
  manager exits, as its other changes are. The exception is a directory, a
  symbolic link, an empty file or a device node it was slow to make: when no
  later record names it, a scan reports it as a finding.
- **A package transaction can still cover another process's slow
  operation.** This needs a running package manager that changes the same
  file. Normally the file a slow rename or link of the other process leaves
  is a finding. When that operation is done only after the scan a minute
  later, or the daemon restarts before that scan, the file can be accepted as
  the package manager's, and later scans do not report it. The same holds for
  a slow removal or change of mode or owner when the package manager changes
  the same file again before it is done, or when it is done while the package
  manager's files are being read at its exit. And when a package manager's
  script moves a file that another process put in a watched directory over a
  watched file, the move can be accepted: the finding is then for the name
  the file had before.
- **Lost or late records during a package upgrade give findings for the
  package's own files.** After a loss everything is scanned at once and again
  about five seconds later, and what a package manager has changed by then is
  a finding without a process. Leaving its files out would let it vouch for
  the change whose record was lost. The same happens without a loss in the
  kernel when a package brings more than 256 watched files and their
  records are read only after the files have been renamed into place: a
  create that finds no room to wait asks for a scan at once.

  After a record that was read but names nothing known
  (`fim.lost.unresolved`), as for a file in a directory that is gone again at
  once, only what is below the watched directory it was in is scanned.
  Everything is still scanned when the record is of a rename or a link, when
  a directory is moved less than a second before it or before that scan is
  over, and when a watched directory is gone or replaced. When a part of one
  watched directory is bind-mounted into another, the scan of the first alone
  does not report its files by their path in the second.
- **Operations that keep failing keep coverage `degraded`.** Each one in a
  watched directory does so for about a minute, also in a user's own
  directory such as `~/.ssh`. So does a change of mode or owner that the
  filesystem ignores. A rising `fim.lost.rename_unfinished` or
  `fim.lost.unfinished` with no other `fim.lost` reason rising says that this
  is the cause.
- **A slow change of an extended attribute can be missed until the next
  scan.** The record of such a change, or of a change of owner that drops
  capabilities, does not say when it is done. So the file is read at once,
  and again when it has been quiet for `fim_settle_ms`. A change that takes
  longer than that is left to the next scan, and one that is done after the
  first read and taken back before the second is not seen. Neither is
  counted.
- **A file that is written all the time is judged now and then, not at every
  write.** One that is never quiet for `fim_settle_ms`, or changes whenever it
  is read, is judged as it is after five times that, at least 10 seconds, and
  once more when it is quiet. While each look reports another state the next
  is twice as far off, up to 5 minutes. What such a file held only between two
  looks is not seen, and not counted. A busy file larger than an eighth of
  `fim_hash_bytes_per_s` (4 MiB by default) is not read: a change is reported
  without a hash, from its size, times and attributes, and with the hash once
  it is quiet. The 10 seconds, the 5 minutes and the eighth are fixed, not
  settings. In an `append_only` set such a file is reported when its old
  content is no longer its beginning. To tell, each look at one that was
  written reads all of the old content, up to `fim_max_hash_bytes`, and other
  files wait for that read. A file that took long to read is not read again
  for three times as long.
- **A large busy file that is rewritten with the same content is reported.**
  Its content is not read while it is busy, so nobody can tell yet, and
  waiting for a quiet moment would let a file that never has one go
  unreported. A second change that leaves the size and attributes as they were
  is reported when the file is quiet.
- **Only `security.*` extended attributes are tracked.** A file's
  `security.*` attributes (capabilities, SELinux label, IMA and EVM) are
  part of its state, so adding, changing or removing one is a change.
  `user.*` and `trusted.*` attributes are not: a change to one alone is not
  reported, by a hook or by a scan. A relabel (`restorecon`) of watched
  files is reported, one change per file.
- **Root can rewrite the whole baseline.** The baseline is a hash chain in
  `state_dir/fim`. A broken or shortened chain is detected. An untagged
  root process that rewrites every segment and the head consistently is
  not: there is no key root cannot read.
- **`/nix/store` content is not hashed.** On NixOS the truth source checks
  that a watched path resolves into the running generation; the store's own
  content is left to `nix store verify`.
- **No pacman or apk truth source.** On other distros every watched path is
  judged against the local baseline only.
- **Findings are accepted one by one.** `trueroot fim accept` takes event
  ids or one package transaction; there is no accept-all.
- **Requests wait for the next heartbeat.** `fim accept`, `apply` and
  `scan` signal the daemon, which picks the request up within about a
  second and answers in `status.json`.
- **Hidden, test-only switches.** `trueroot fim truth-check <path>` prints
  what the truth sources say about one file as it is now. The VM tests use
  it; it is not a supported interface.
- **Not measured.** The memory the dpkg source needs on a host with many
  packages, and the scan's I/O cost on a real desktop. The rpm header
  layout is checked against the databases of the VM legs only.

## Antivirus

- **A match on the running trueroot binary is reported and never acted
  on.** The scanned file counts as the running binary when it has both the
  kernel key (device and inode) and the SHA-256 of the file behind
  `/proc/self/exe`. The path it was reached by (`/proc/self/exe`, a hard
  link, a symlink) does not matter, and the binary stays identified after
  its file was replaced or unlinked on disk. In enforce mode such a match
  writes no deny entry, kills no holder and stores no copy; the daemon
  emits the match alert and logs a warning that names the file as its own
  binary. The alert itself does not say so: it reads like any other match.
  Treat it as serious: either a rule matches trueroot (a false positive to
  allow-list) or the binary was tampered with.
- **The key alone is not trusted, but on bcachefs the holder kill still
  trusts it.** On
  btrfs and bcachefs a user can create a file with the binary's key (see
  Agent identity). A match on such a file is not excepted unless its
  content is byte-identical to the running binary (then it is a copy of
  trueroot) and its change time and size are those from before its scan:
  it gets the quarantine copy and the name removal. Where the kernel deny
  table is in use it gets no deny entry, because the table refuses the
  daemon's key, and the response is reported as a failure for that reason.
  The processes that are never killed (the daemon, its workers and a running
  CLI) are found by the device and inode that `stat` shows for their
  executable. btrfs gives each subvolume a device number of its own, so a
  process that runs a forged-key file is killed there. bcachefs does not: there
  it is spared, for a match on that file and on any other file it maps.
- **The change check does not see every rewrite.** The scan worker reads
  the file, and the daemon hashes it afterwards; the exception is refused
  when the file's change time or size moved in between. That catches a
  `write(2)`, a truncate and a replacement of the file. It does not catch
  a write through a shared writable mapping whose page was already dirtied
  more than 50 ms before the scan: such a write changes the bytes a reader
  sees without moving the change time or the size, until writeback
  (measured on ext4; btrfs and bcachefs are untested). So on btrfs or
  bcachefs a forged-key file that differs from the running binary in such
  a page can match as its own content and then be restored to the binary's
  bytes before the hash, and take the exception. The check that lets a
  clean verdict stand uses the same change time and size and has the same
  gap, on every filesystem and without a forged key: a file can be changed
  through such a mapping while it is scanned and its clean verdict still
  stands. Both are known gaps.
- **A change of the running binary's inode around a scan of it loses the
  exception.** If the binary's file changes (content, mode, owner, link
  count) between 50 ms before a scan of it starts and the end of that
  scan, the match gets the normal response, as for any file: an attempt
  to quarantine it and to remove its name. The deny entry is asked for and
  refused where the kernel table is in use (reported as a failure), and
  the daemon and its workers are on the list of processes never killed.
- **Only the running binary is excepted.** A copy at another inode, or the
  new file an upgrade leaves at the install path while the old daemon still
  runs, gets the normal response, unless it lies under
  `av_alert_only_paths`.
- **`trueroot quarantine add` has its own check**, by key only, against the
  binary the CLI runs from: it refuses that file. After an upgrade on disk
  that is no longer the running daemon's file, and on btrfs or bcachefs a
  file with a forged key is refused too.
- **If the daemon cannot read its own identity** (`/proc/self/exe` or
  `/proc/self/mountinfo` unreadable, or hashing fails) it logs a warning
  and responds without the exception.

## Response (kill-lineage)

- **Fork closure only.** At T2 the `task_alloc` program
  (`resp_task_alloc`) denies every fork, `vfork`, `clone3` and thread
  creation by a member of a session that has a live mark, and SIGKILLs the
  member that tried. `response.closure` then reads `fork_only`. There is no
  exec deny (`resp_bprm` is not built), so `closure` never reads `full`: a
  member can still `exec` between the mark and its SIGKILL. The exec keeps
  the pid and the lineage, so the kill still reaches it.
- **Below T2, or with the hook rejected, there is no closure.**
  `response.closure` reads `none` and the kill uses stop-the-world rounds.
  The inherit-only programs below keep a child in its session; they deny
  nothing.
  A SIGKILL frees a place under the session's task limit, and a member
  that still runs forks into it. So each round SIGSTOPs the members that
  do not read stopped (`T` or `t` in `/proc/<pid>/stat`) and sends no
  SIGKILL until a listing shows every member stopped and none new; a
  member born after that is stopped before the next SIGKILL. At most 10
  rounds are spent on stopping. After that, or at `kill_deadline_s`, the
  round SIGSTOPs the members that still do not read stopped and then
  kills every listed member, stopped or not; the outcome is then
  `partial` at best, and against a fork bomb that kill can lose and
  answer `pending` (see "A session that takes the CPU slows its own
  kill" below). `kill_lineage_fork_bomb_inherit_only` and
  `response_inherit_twin_below_t2` fail on a `pending`, so one that
  happens on a test host is seen.
  A kernel where `task_alloc` does not attach reads the same. Coverage does
  not yet list the missing closure as a permanent gap: that line is held
  back until the freeze probe reports, and the probe is not built. A
  rejected hook still shows in `hooks_failed` with coverage `degraded`.
- **Freeze is not enforced.** With `response_enabled = true`,
  `trueroot freeze` is refused ("not implemented in this build"); in audit
  it lists the members and changes nothing. The kernel program already
  denies forks for a hold mark (without the SIGKILL), but nothing writes a
  hold mark yet. `thaw` and every form of `isolate` (`--renew` and
  `--release` too) are refused the same way.
- **A mark outlives the daemon until its lease, the watchdog, or the next
  start.** The fork deny does not check the heartbeat or the enforce
  switch: a daemon that dies in the middle of a kill leaves the session
  unable to fork until the mark's `until_boot_ns` passes (`kill_lease_s`),
  the watchdog removes the pinned links (it removes all of them, this
  program's included, once it finds the daemon dead), or a daemon starts.
  A starting daemon removes every mark and zeroes `RESP_ACTIVE` before it
  attaches the program, with `response_enabled = false` as well; it does
  not take over an action a previous daemon began. Only that session is
  affected.
- **The deny fails open.** A task with no lineage in its task storage, no
  session, no mark for its session, an expired mark, a mark whose mode the
  program does not know, or a tag filter that matches none of its tags is
  allowed to fork. The tag filter is always 0 (every member) today. The
  program does not read `LINEAGE_BY_TGID`: a member whose task storage
  could not be allocated is not refused, and a row an earlier process left
  under a reused pid refuses nobody.
- **Where no LSM program is on `task_alloc`, a fork can leave the
  session.** Lineage is inherited by a tracing program on
  `sched_process_fork`. The kernel does not run a tracing program on a CPU
  where it is already running, which happens when it was preempted
  mid-run; it counts the skip (`recursion_misses` in the program's fdinfo)
  and the child gets nothing. On a preemptible kernel (Fedora, 7.2,
  `PREEMPT_LAZY`) a 2000-task fork bomb caused thousands of skips in 100
  runs; on Ubuntu 24.04, AlmaLinux 9 and Debian 12 the scenarios saw none
  fail this way. One more program gives the new task its lineage earlier,
  at `task_alloc`, and `status.json` `response.inheritance` lists which is
  attached, before `sched_process_fork`:
  - `resp_task_alloc`, the fork deny, where it attaches
    (`response_child_inherits_without_fork_program`).
  - `inherit_task_alloc`, at T2 where the fork deny was rejected or did
    not attach: an LSM program that only copies the lineage (no deny, no
    signal, no map but the lineage storage). It is optional as the fork
    deny is: a kernel that rejects it keeps its tier and lists it in
    `hooks_failed` (`response_inherit_only_without_fork_deny`,
    `kill_lineage_fork_bomb_inherit_only`,
    `response_inherit_program_rejected`). It is not attempted where the
    fork deny is attached.
  - `security_task_alloc`, an fentry program with the same body, where
    neither LSM program is attached: below T2, or at T2 when both failed
    (`response_inherit_twin_below_t2`,
    `response_inherit_program_rejected`). It is a tracing program and the
    kernel can skip it as it skips the fork program. The two are skipped
    independently (the kernel keeps the "already running" mark per
    program), so a child is lost only when both were skipped for its
    fork. trueroot reads the fork program's skip count only.
  A child that got its lineage at `task_alloc` and not from the fork
  program has no fork event, and no `LINEAGE_BY_TGID` row until the next
  start of the daemon; it is listed, refused (with the fork deny) and
  killed all the same. Where only the fork program is attached, a child
  it was skipped for and everything that child forks are outside the
  session and `kill-lineage` cannot list them. Coverage lists a host with
  no LSM program on `task_alloc` as a permanent gap that names the
  programs attached; like the missing closure, that line is held back
  until the freeze probe reports.
- **A kill without fork closure is `partial` after any skipped fork.**
  It reads the fork program's skip count before and after: if it rose, or
  cannot be read, the outcome is `partial`, not `complete`, and `status`
  adds the number to `response.fork_skipped`. This holds with
  `inherit_task_alloc` or `security_task_alloc` attached as well, although
  the skipped child then most likely has its lineage: the count cannot
  tell. The count is host-wide, so a skipped fork of an unrelated process
  makes the kill `partial` as well. Skips before the kill began are not
  counted: a child that left the session earlier is not listed, and the
  kill of the members that are can still report `complete`.
- **No fentry twin on a kernel older than 6.4.** The twin writes task
  storage for a task whose fork can still fail. Read from the kernel
  sources: from 6.4 the kernel frees a task's storage in `free_task`,
  which a failed fork reaches; before, in `__put_task_struct`, which it
  does not, and only the BPF LSM's `task_free` hook frees it there.
  Without the BPF LSM that hook is absent, so on an older kernel every
  failed fork of a tagged task would leave its storage allocated with a
  freed task as its owner. "bpf: Fix UAF in task local storage"
  (b0fd1852bcc2, first in 6.4; also in stable 5.15.117, 6.1.34 and
  6.3.8) is the kernel change that frees it in `free_task`. The
  twin is therefore attached from Linux 6.4 only, by version number, and
  below that the fork program alone gives a child its lineage. The twin
  is in neither `hooks_attached` nor `hooks_failed`; what says so is one
  line of `status.json` `reasons`, "security_task_alloc is not attached
  (tier unchanged): trueroot attaches it from Linux 6.4 only (this is
  6.1; an older kernel may free a failed fork's task storage only
  through the BPF LSM); only the fork program gives a new task its
  lineage" (with the running kernel's version). The line states
  trueroot's rule, not a finding about the running kernel: it says "may"
  because the rule goes by the number alone. `trueroot status` prints it
  as a `reason:` line and every coverage event carries it in
  `tier_reasons` (`trueroot coverage`: `tier reasons:`). It does not
  change the coverage status: a host that needs the twin already reads
  `degraded`, below T2 for its tier and at T2 for the two failed hooks
  on `task_alloc`. It is written once, at start, like the other reasons, and
  does not depend on the freeze probe as the permanent gap above does. A
  start under `--test-no-inherit-program` has no such line. The version is
  read from `osrelease`: a kernel with an older number that carries the
  change gets no twin either. Read from the stable sources, the 5.15
  series from 5.15.117, 6.1 from 6.1.34 and 6.3 from 6.3.8 carry it;
  distribution kernels were not checked. Also read from the sources, not
  measured: tracepoint programs run with preemption
  off through 6.19 and can be preempted from 7.0, so the skip above is
  not expected on the kernels the twin is withheld from.
- **A lineage write can fail without a count.** On 6.2 to 6.18 (read
  from the sources) a tracing program's task storage write returns
  nothing when the kernel is already inside a task storage operation on
  that CPU. That is not a skipped run and `recursion_misses` does not
  count it. It applies to the fork program and to the fentry twin, not to
  the LSM programs. trueroot does not detect it.
- **Before 6.2 a lineage read can fail in the same way.** When the fork
  program removes the row a dead process left, it reads the new process's
  task storage, in case seeding has just tagged that process and the row
  was its own. If that read fails the row stays removed. Until the process
  execs, its network traffic has no tags, and it is missing from a session
  that the response path lists from that table, as it does where it cannot
  use the task iterator. trueroot does not detect it.
- **A kernel bug can discard a task's lineage storage: run a kernel with
  the fix.** trueroot keeps each task's lineage in task storage. On an
  affected kernel a fork that fails early can discard the forking task's
  task storage. Wherever trueroot reads task storage alone it then no
  longer treats that task as part of its session; the response path
  (`kill-lineage` and its fork deny) reads it that way. The parts that
  can use the process's `LINEAGE_BY_TGID` row keep working where the row
  exists, and the process's next exec restores the storage from it;
  without a row the lineage is not recovered. Do not rely on
  `kill-lineage` or on lineage-based policy on an affected kernel. The
  upstream fix is
  "bpf,fork: wipe ->bpf_storage before bailouts that access it"
  (9b51a6155d14). The upstream commit message also reports kernel hangs
  and use-after-free from the same defect; that is upstream's statement,
  not something measured here. Affected: mainline 6.4 up to the fix.
  First fixed releases: 7.2, 7.1.5, 6.18.40, 6.12.97, 6.6.145, 6.1.184
  (6.1.34 to 6.1.183 are affected) and 5.15.217 (5.15.117 to 5.15.216
  are affected). The fix is per series: a higher number in another
  series does not mean it has it. The end-of-life series did not get it
  as far as read (7.0.14, 6.19.14 and 6.17.13 are affected; 6.5 to 6.16
  outside the long-term series were not all read), and stable 6.3.8 to
  6.3.13 are affected. Not affected: mainline 6.3 and older, 6.1.33 and
  older, 5.15.116 and older, and the RHEL 9 family kernel as read
  (CentOS Stream 9). Distribution changelogs list the fix in Debian 12
  from 6.1.187-1 (bookworm-security; the kernel in the main archive is
  older and affected) and in Ubuntu 24.04 from 6.8.0-147 (the generic
  `linux` package; aws, azure and gcp have their own numbers, listed in
  `crates/trueroot/src/kernel_fix.rs`). All of this is read
  from the kernel sources and changelogs; it has not been measured on a
  trueroot host. The daemon checks for the fix at start and loads
  nothing on a kernel known to lack it, unless `allow_affected_kernel` is
  set ([requirements](requirements.md)). It goes by version strings and
  the distributions' trackers, not by testing the kernel: a kernel it
  does not know loads with a warning, and a fixed kernel newer than its
  table can be refused. The CVE record (CVE-2026-72110) counts every
  kernel from 5.13 as affected, and so does the check, so it also refuses
  kernels that this list, read from the sources, has as not affected.
- **A session that takes the CPU slows its own kill.** The response
  thread and the `kill-lineage` command run at the default scheduling
  priority. A session with thousands of runnable tasks on a host with
  few CPUs leaves them a small share: on a 2-CPU VM a session of 2000
  threads that all create threads held a kill off for tens of seconds.
  The mark that refuses the session's forks is written first, before the
  members are listed, so what the daemon needs the CPU for before the
  session stops growing is small; the request still has to reach the
  daemon, and the rounds that kill the members still wait their turn. A
  kill that has not finished by `kill_deadline_s` answers `pending` and
  goes on.
  Without closure there is no mark that stops the growth: the session is
  stopped first, and a SIGSTOP only takes effect when the member next
  gets the CPU. On a 2-CPU VM a fork bomb of 2000 processes at its task
  limit still had 700 to 1500 members not stopped at the second listing
  after their SIGSTOP (about 300 ms in) in 5 kills of 49; those kills
  were not held back, lost to the forks and answered `pending`. That
  was measured before the kill waited for the members to read stopped.
  It now waits, for at most 10 rounds; whether 10 rounds are enough on
  such a host has not been measured. When they are not, the kill goes
  ahead, and `pending` is still a possible answer. A pending kill is
  retried once a second for about 100 ms: a retry sends no SIGKILL while
  a member still runs, keeps what it stopped, compares its first listing
  with the last one of the run before, and after 10 more stop rounds
  over all retries stops and kills what it lists.
- **A local user can hold up a kill**, above all the first one after a start of
  the daemon; where the kernel gives the daemon no procfs of its own, every one.
  That kill then sends no signal, and requests after it are not answered either.
  `kill_deadline_s` is not looked at during the wait, `trueroot status` does
  not name it, and `trueroot kill-lineage` gives up after 15 minutes without
  an answer.
  What does not wait: the mark is written before the listing, so at T2 the
  session cannot fork and a member that tries is killed. The thread that
  waits is also the one that renews the mark, so this ends after
  `kill_lease_s`. The policy's denies and the heartbeat do not need that
  thread.
  All of this is read from the code. A whole kill that was held up was not
  measured.
- **A kill refused after its mark has already acted.** Everything that
  decides whether the request is allowed runs before the mark is
  written: the requester is root and not itself in a tagged session, the
  target resolves to a session, that session is not the zero session or
  the daemon's own, and no other kill holds it (`Executor::answer`,
  `Executor::doom`). A request can still be refused after the mark:
  the listing fails, the session has no live member, or the signaller
  cannot be opened. While the mark was in place the kernel refused the
  session's forks, and a member that tried to fork was sent SIGKILL
  (`trueroot_rfork`). The mark is then removed and its counters are
  dropped with it: neither the reply nor the `refused` event reports
  the forks denied or the members killed that way.
- **A kernel before 6.1.54 can skip the hook too.** The kernel exempts LSM
  programs from that skip in mainline 6.2 and later, in the 6.1 stable
  series from 6.1.54 (6.1.53 does not have it, nor do 5.14, 5.15.217 and
  6.0.19), and in CentOS Stream 9 (read from the sources; the Debian 12
  and AlmaLinux 9 kernels the scenarios run on have it). On a kernel without the
  exemption a preempted `resp_task_alloc` (or `inherit_task_alloc`) is
  skipped like any tracing program: that fork is allowed, and the child
  gets its lineage from the fork program or not at all. At T2
  before 6.1.54 `trueroot status` says so in a reason, where the kernel's
  strings carry the upstream version (Debian, Amazon Linux, Fedora,
  NixOS, Arch); on other distributions trueroot does not detect such a
  kernel. It does not count these skips.
- **A lineage row can outlive its process.** The lineage programs on fork
  and exec read a task's lineage from its task storage and, when it has
  none, from its `LINEAGE_BY_TGID` row. The row is keyed by pid; when the
  exit program did not run the row stays until a fork gives the pid to a
  new process. If the fork program does not run for that fork either, the
  new process is given the earlier process's tags and session
  at its next fork or exec. The fork deny does not use the row (above);
  the lineage in events and the member list of a session can still be
  wrong for such a process.
- **The counters are a floor.** `denied_forks` and `self_kills` are added
  without a lock, so forks denied at the same instant on two CPUs can count
  once. `self_kills` counts only the signals the kernel accepted. A kill
  that ends before any member tries to fork reports 0 for both.
- **Every fork on the host runs the program.** For a task without lineage
  it is one task storage lookup. For a task with lineage it also reads
  `RESP_ACTIVE` and writes the new task's storage.
  `response_idle_fork_cost_reported` prints the cost; no bound is asserted.
- **Not tested.** A kill whose member will not die (`pending`) has no VM
  scenario: the plan's hidden `--test-resp-spare-comm` switch is not built.
  The 2 s bound of `kill_lineage_fork_bomb_no_survivors` is for a session
  held to 2000 tasks by its unit's `TasksMax`; a larger tree is not
  measured.

## Benchmarks

The numbers and how they are taken are in [`benchmarks.md`](benchmarks.md).

- **Every benchmark runs in an x86_64 VM, and in CI on a shared runner.**
  The noise floor printed next to each overhead is often larger than the
  overhead. A row that says `within noise` is not a measurement of zero
  cost. There is no aarch64 run and no bare-metal run.
- **`nixos_switch` is not a full rebuild.** It times
  `switch-to-configuration test` between two prebuilt specialisations, so
  it leaves out evaluation and build. The `nixos-rebuild switch` number P7
  names is taken by hand.
- **The P7 workloads run on one kernel.** `kernel_build`, `cargo_build`,
  `npm_ci`, `pgbench` and `firefox_cold` run on the fedora leg only. The
  other Lima legs run the two calibration storms, so a cost that shows only
  on another kernel in a P7 workload is not seen.
- **The SQLite size is a lower bound.** `cargo xtask size` sums the sizes of
  SQLite's ELF symbols. Data without a symbol and padding are not counted.
- **Store growth and writer CPU in the benchmark summary are not the
  K-STORE-1 verdict.** They are taken in a VM under benchmark load. The
  verdict needs 14 complete days of `soak sample` on a real host.
