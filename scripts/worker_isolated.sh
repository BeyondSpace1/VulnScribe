#!/usr/bin/env bash
# Disposable Ubuntu 24.04 Actions runner only.
set -euo pipefail
test "$(id -u)" -ne 0
work=$(mktemp -d /tmp/vulnscribe-boundary.XXXXXXXX)
lock=$(sudo -n /usr/bin/mktemp /run/vulnscribe-pilot.XXXXXXXX)
trap 'sudo -n /usr/bin/rm -f -- "$lock"; rm -rf -- "$work"' EXIT
sudo -n /usr/bin/chmod 0444 "$lock"
chmod 755 "$work"
mkdir "$work/first" "$work/second"
for tree in "$work/first" "$work/second"; do
    cp -r scripts vulnscribe "$tree/"
    mkdir "$tree/hidden"
    echo synthetic >"$tree/hidden/probe"
done
test ! "$work/first/scripts/worker_admission.py" -ef "$work/second/scripts/worker_admission.py"
grep -E '^(annotated-types|pydantic|pydantic-core|typing-extensions|typing-inspection)==' \
    locks/linux-py3.12-development.txt >"$work/wheels.txt"
test "$(wc -l < "$work/wheels.txt")" = 5
/usr/bin/python3 -m pip install --target "$work/first" --no-deps --require-hashes \
    --only-binary=:all: -r "$work/wheels.txt"
run=(sudo -n /usr/bin/systemd-run --collect --working-directory=/opt/vulnscribe
    -p DynamicUser=yes -p PrivateNetwork=yes -p PrivateTmp=yes -p ProtectSystem=strict
    -p ProtectHome=yes -p NoNewPrivileges=yes -p PrivateDevices=yes
    -p "CapabilityBoundingSet=CAP_SETGID CAP_SETPCAP" -p "AmbientCapabilities=CAP_SETGID CAP_SETPCAP"
    -p RestrictAddressFamilies=AF_UNIX -p RestrictSUIDSGID=yes -p LockPersonality=yes
    -p "BindReadOnlyPaths=$lock:/run/vulnscribe-pilot.lock"
    -p InaccessiblePaths=/opt/vulnscribe/hidden
    -p MemoryMax=256M -p MemorySwapMax=0 -p CPUQuota=50% -p TasksMax=6
    -p RuntimeMaxSec=30 -p TimeoutStopSec=2 -p KillMode=control-group)
first=(-p "BindReadOnlyPaths=$work/first:/opt/vulnscribe")
second=(-p "BindReadOnlyPaths=$work/second:/opt/vulnscribe")
# Only the system privilege dropper receives capabilities. Python must have none.
py=(/usr/bin/setpriv --clear-groups --bounding-set=-all --inh-caps=-all --ambient-caps=-all
    /usr/bin/python3 -B -E -S)
unit="vulnscribe-hold-${work##*.}.service"
leaf="/sys/fs/cgroup/system.slice/$unit"
"${run[@]}" "${second[@]}" --unit="$unit" "${py[@]}" -c '
import subprocess
from scripts.worker_admission import host_slot
with host_slot():
    subprocess.run(["/usr/bin/sleep", "35"], check=True)
'
for _ in {1..60}; do
    if [[ -r "$leaf/pids.current" && $(cat "$leaf/pids.current") == 2 ]]; then break; fi
    sleep 0.1
done
test "$(cat "$leaf/pids.current")" = 2
"${run[@]}" "${first[@]}" --wait --pipe "${py[@]}" -c '
from scripts.worker_admission import PilotBusy, host_slot
try:
    with host_slot():
        raise SystemExit(2)
except PilotBusy:
    print("Separate installation denied by host lock")
'
sudo -n /usr/bin/systemctl stop "$unit"
test ! -e "$leaf"
for index in {0..7}; do
    "${run[@]}" "${first[@]}" --wait --pipe "${py[@]}" -m scripts.worker_isolated "$index"
done
