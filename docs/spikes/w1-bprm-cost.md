# W1 Task 9 Step 7: exec cost on `bprm_check_security` (G-15)

Scenario `guard_exec_cost_reported`, one run per arm per leg, tag `w1t9`
(fedora, ubuntu2404) and `w1b1` (debian12, alma9), all Lima guests on one
Intel i5-12600K build host.

**What is measured, end to end:** the vmtest helper forks, execs
`/bin/true` and waits for it, 20,000 times; the figure is wall time divided
by 20,000. It includes fork, exec, exit and wait, and every trueroot program
attached in that arm (exec, fork and exit tracepoints, the fentry on
`security_bprm_check`, the LSM programs), not the guard alone. `/bin/true`
is not in the catalogue, so the guard returns at its catalogue check: this
is the cost of a guard that does not scan, which is the common case.

Arms: (a) no daemon; (b) daemon, guard rejected
(`--test-reject-program bprm_check_security`); (c) daemon with the guard;
(d) as (c) plus `test_bprm_noop` attached before the guard; (e) after it.

| leg (kernel) | a | b | c | d | e |
|---|---:|---:|---:|---:|---:|
| fedora (7.2.11) | 227,348 | 281,801 | 444,132 | 475,213 | 318,100 |
| ubuntu2404 (6.8.0) | 311,705 | 336,713 | 396,774 | 330,550 | 380,062 |
| debian12 (6.1.0) | 222,317 | 280,458 | 301,123 | 293,681 | 261,555 |
| alma9 (5.14.0) | 252,724 | 250,093 | 271,700 | 302,871 | 423,815 |

ns/exec. NixOS was not run (it is not a Lima leg).

**Reading.** The run-to-run noise of a guest is larger than the effects
being measured: on alma9 arm (b), with more programs attached, is cheaper
than arm (a), and arm (e) is the most expensive arm while (d) is close to
(c); on fedora and ubuntu2404 the order of (d) and (e) is reversed. One run
per arm cannot separate a second program before the guard from one after
it, so **whether (d) and (e) differ is not established**: no ordering
effect shows above the noise, and none is ruled out. What the numbers do
bound: on every leg the daemon with the guard (c) stays within about 2x of
no daemon (a) for a fork+exec+wait of `/bin/true` (fedora 1.95x, the
largest).

A figure good enough to order W2's and W5's programs on this hook needs
several runs per arm on a quiet machine (or bare metal), interleaved, with
the spread reported. That is the input the cross-workstream ruling (G-15)
is waiting for; this file does not provide it.
