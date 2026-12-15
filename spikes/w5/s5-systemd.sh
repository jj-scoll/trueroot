#!/bin/sh
# S5 part 5: what systemd and logind make of tasks moved out of their unit
# cgroup into a spike cgroup, frozen, thawed and moved back.
#
# Run as root from a system service, so the script itself is in no login
# session and has the privileges of an unhardened root service:
#   systemd-run --wait --collect --unit=w5s5-driver /usr/local/bin/s5-systemd.sh
# Before it, a login session must be running `sleep 611` (see run-s5.sh).
# Output goes to a file because case C2 freezes the ssh session it would
# otherwise be printed through.
exec >/var/tmp/s5-systemd.out 2>&1
CG=/sys/fs/cgroup
show() { systemctl show -p ActiveState -p SubState -p MainPID -p ControlGroup "$1" | tr '\n' ' '; echo; }
procs() { tr '\n' ' ' <"$1/cgroup.procs" 2>/dev/null || echo "<gone>"; echo; }
alive() { if [ -d "/proc/$1" ]; then echo "alive, state $(cut -d' ' -f3 "/proc/$1/stat")"; else echo gone; fi; }

echo "=== S5 systemd/logind"
echo "kernel: $(uname -r); systemd: $(systemctl --version | head -1)"
echo "cgroup fs: $(stat -fc %T $CG); driver: euid $(id -u), cgroup $(cat /proc/self/cgroup)"
echo "driver CapEff: $(grep CapEff /proc/self/status | cut -f2)"

echo "--- A. a service's main process moved out, frozen, thawed, moved back"
systemd-run --quiet --unit=w5s5svc sleep 600
sleep 1
pid=$(systemctl show -p MainPID --value w5s5svc)
unitcg="$CG$(systemctl show -p ControlGroup --value w5s5svc)"
echo "before:           $(show w5s5svc)"
mkdir $CG/w5s5-sd
echo "$pid" >$CG/w5s5-sd/cgroup.procs && echo "moved pid $pid: $(cat /proc/"$pid"/cgroup)"
echo 1 >$CG/w5s5-sd/cgroup.freeze
sleep 2
echo "frozen ($(grep frozen $CG/w5s5-sd/cgroup.events)): $(show w5s5svc)"
echo "unit cgroup dir exists: $([ -d "$unitcg" ] && echo yes || echo no); pid $pid $(alive "$pid")"
systemctl status w5s5svc --no-pager 2>&1 | head -8
echo 0 >$CG/w5s5-sd/cgroup.freeze
if [ -d "$unitcg" ]; then
  echo "$pid" >"$unitcg/cgroup.procs" && echo "moved back: $(cat /proc/"$pid"/cgroup)"
else
  echo "cannot move back: $unitcg is gone"
fi
sleep 1
echo "after:            $(show w5s5svc)"
systemctl stop w5s5svc
echo "after stop:       $(show w5s5svc); pid $pid $(alive "$pid")"
kill -9 "$pid" 2>/dev/null

echo "--- A2. the same with a child cgroup INSIDE the service's cgroup"
systemd-run --quiet --unit=w5s5svc3 sleep 600
sleep 1
pid=$(systemctl show -p MainPID --value w5s5svc3)
unitcg="$CG$(systemctl show -p ControlGroup --value w5s5svc3)"
mkdir "$unitcg/w5s5-child" && echo "$pid" >"$unitcg/w5s5-child/cgroup.procs" && echo "moved pid $pid: $(cat /proc/"$pid"/cgroup)"
echo 1 >"$unitcg/w5s5-child/cgroup.freeze"
sleep 2
echo "frozen ($(grep frozen "$unitcg/w5s5-child/cgroup.events")): $(show w5s5svc3)"
systemctl status w5s5svc3 --no-pager 2>&1 | sed -n '4,8p'
echo 0 >"$unitcg/w5s5-child/cgroup.freeze"
echo "$pid" >"$unitcg/cgroup.procs" && rmdir "$unitcg/w5s5-child" && echo "moved back, child removed"
echo "after:            $(show w5s5svc3)"
systemctl stop w5s5svc3

echo "--- B. systemctl stop while the main process is away and frozen (TimeoutStopSec=5)"
systemd-run --quiet --unit=w5s5svc2 -p TimeoutStopSec=5 sleep 600
sleep 1
pid=$(systemctl show -p MainPID --value w5s5svc2)
echo "$pid" >$CG/w5s5-sd/cgroup.procs
echo 1 >$CG/w5s5-sd/cgroup.freeze
sleep 1
t0=$(date +%s)
systemctl stop w5s5svc2
echo "stop returned after $(($(date +%s) - t0)) s: $(show w5s5svc2); pid $pid $(alive "$pid"); $(grep frozen $CG/w5s5-sd/cgroup.events)"
echo 0 >$CG/w5s5-sd/cgroup.freeze
sleep 1
echo "after thaw: pid $pid $(alive "$pid")"
kill -9 "$pid" 2>/dev/null
systemctl reset-failed w5s5svc2 2>/dev/null

echo "--- C. a login session (logind scope)"
spid=$(pgrep -x sleep -a | awk '$3 == 611 {print $1}' | tail -1)
if [ -z "$spid" ]; then
  echo "no 'sleep 611' login session found; skipping"
else
  scope=$(sed 's/^0:://' "/proc/$spid/cgroup")
  unit=$(basename "$scope")
  sid=$(echo "$unit" | sed 's/^session-//; s/\.scope$//')
  lshow() { loginctl show-session "$sid" -p State -p Active -p Scope -p Leader 2>&1 | tr '\n' ' '; echo; }
  echo "sleep pid $spid in $scope (logind session $sid)"
  echo "scope procs: $(procs "$CG$scope")"
  echo "before:                 $(show "$unit")"
  echo "before, logind:         $(lshow)"
  echo "- C1. move only the sleep, freeze 2 s, thaw, move back"
  echo "$spid" >$CG/w5s5-sd/cgroup.procs
  echo 1 >$CG/w5s5-sd/cgroup.freeze
  sleep 2
  echo "frozen:                 $(show "$unit")"
  echo "frozen, logind:         $(lshow)"
  echo 0 >$CG/w5s5-sd/cgroup.freeze
  echo "$spid" >"$CG$scope/cgroup.procs" && echo "moved back: $(cat /proc/"$spid"/cgroup)"
  sleep 1
  echo "after:                  $(show "$unit")"
  echo "- C1b. a child cgroup INSIDE the scope: move every process of the scope into it, freeze, daemon-reload, thaw, move back"
  child="$CG$scope/w5s5-child"
  echo "scope cgroup.subtree_control: '$(cat "$CG$scope/cgroup.subtree_control")'"
  mkdir "$child" && echo "mkdir $child: OK"
  all=$(cat "$CG$scope/cgroup.procs")
  for p in $all; do echo "$p" >"$child/cgroup.procs" || echo "  move $p failed"; done
  echo 1 >"$child/cgroup.freeze"
  sleep 2
  echo "frozen ($(grep frozen "$child/cgroup.events")): $(show "$unit")"
  echo "frozen, logind:         $(lshow)"
  systemctl daemon-reload
  sleep 1
  echo "after daemon-reload:    $(show "$unit"); child procs: $(procs "$child"); $(grep frozen "$child/cgroup.events")"
  echo 0 >"$child/cgroup.freeze"
  for p in $(cat "$child/cgroup.procs"); do echo "$p" >"$CG$scope/cgroup.procs"; done
  rmdir "$child" && echo "child removed"
  sleep 1
  echo "after:                  $(show "$unit"); scope procs: $(procs "$CG$scope")"
  echo "after, logind:          $(lshow)"
  echo "- C2. move every process of the scope, freeze 3 s, thaw, move back"
  all=$(cat "$CG$scope/cgroup.procs")
  for p in $all; do echo "$p" >$CG/w5s5-sd/cgroup.procs; done
  echo 1 >$CG/w5s5-sd/cgroup.freeze
  sleep 3
  echo "frozen:                 $(show "$unit")"
  echo "frozen, logind:         $(lshow)"
  echo "scope cgroup dir exists: $([ -d "$CG$scope" ] && echo yes || echo no)"
  loginctl list-sessions --no-legend 2>&1 | sed 's/^/  list-sessions: /'
  echo 0 >$CG/w5s5-sd/cgroup.freeze
  back=0
  for p in $all; do
    [ -d "$CG$scope" ] && echo "$p" >"$CG$scope/cgroup.procs" 2>/dev/null && back=$((back + 1))
  done
  sleep 1
  echo "moved back $back of $(echo "$all" | wc -w) processes"
  echo "after:                  $(show "$unit")"
  echo "after, logind:          $(lshow)"
  for p in $all; do echo "  pid $p $(alive "$p") cgroup $(cat "/proc/$p/cgroup" 2>/dev/null)"; done
fi

echo "--- D. the same mkdir from a service with ProtectControlGroups=yes"
systemd-run --wait --pipe --quiet --collect -p ProtectControlGroups=yes sh -c 'mkdir /sys/fs/cgroup/w5s5-pcg 2>&1 && echo "mkdir OK" && rmdir /sys/fs/cgroup/w5s5-pcg; true'

for p in $(cat $CG/w5s5-sd/cgroup.procs 2>/dev/null); do echo "$p" >$CG/cgroup.procs; done
rmdir $CG/w5s5-sd && echo "cleanup: spike cgroup removed"
