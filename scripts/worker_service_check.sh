#!/usr/bin/env bash
# Opt-in disposable Ubuntu runner only. Never run repository code as root.
set -euo pipefail
test "$(id -u)" -ne 0
test "$(id -u)" -ne "$(id -u nobody)"
test -d /run/systemd/system
test -f /sys/fs/cgroup/cgroup.controllers
work=$(mktemp -d /tmp/vulnscribe-check.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
unit="vulnscribe-check-${work##*.}.service"
leaf="/sys/fs/cgroup/system.slice/$unit"
mkdir -p "$work/scripts" "$work/vulnscribe/security"
cp scripts/worker_admission.py "$work/scripts/"
cp vulnscribe/security/worker_probe.py "$work/vulnscribe/security/"
chmod 755 "$work" "$work"/{scripts,vulnscribe,vulnscribe/security}
chmod 644 "$work/scripts/worker_admission.py" "$work/vulnscribe/security/worker_probe.py"
run=(sudo -n /usr/bin/systemd-run --collect --working-directory="$work"
     -p PrivateNetwork=yes -p ProtectSystem=strict -p NoNewPrivileges=yes
     -p KillMode=control-group -p TasksMax=5 -p MemoryMax=96M
     -p RuntimeMaxSec=20 -p TimeoutStopSec=2)
python=(/usr/bin/python3 -B -E -S -c)
"${run[@]}" --unit="$unit" --uid="$(id -u)" --gid="$(id -g)" "${python[@]}" '
import subprocess, time
from scripts.worker_admission import pilot_slot
with pilot_slot():
    child = subprocess.Popen(["/usr/bin/sleep", "30"], start_new_session=True)
    time.sleep(30)
'
for _ in {1..50}; do
    if [[ -r "$leaf/pids.current" && $(cat "$leaf/pids.current") == 2 ]]; then break; fi
    sleep 0.1
done
test "$(cat "$leaf/pids.current")" = 2
# The second UID must see contention, not a generic socket error.
check_contention() {
"${run[@]}" --wait --pipe --uid=nobody "$@" "${python[@]}" '
import os
from scripts.worker_admission import PilotBusy, pilot_slot
if os.geteuid() == 0:
    raise SystemExit(2)
try:
    with pilot_slot():
        raise SystemExit(3)
except PilotBusy:
    print("Second account denied while holder active")
'
}
check_contention -p "JoinsNamespaceOf=$unit"
# With a fresh private network the installation lock must still reject entry.
check_contention
test "$(cat "$leaf/pids.current")" = 2
sudo -n /usr/bin/systemctl kill --kill-whom=main --signal=SIGKILL "$unit"
for _ in {1..50}; do
    if [[ ! -e "$leaf" ]]; then break; fi
    sleep 0.1
done
test ! -e "$leaf"
"${run[@]}" --unit="$unit" --wait --pipe --uid=nobody "${python[@]}" '
from scripts.worker_admission import pilot_slot
with pilot_slot():
    print("Service name reused after cgroup removal")
'
test ! -e "$leaf"
