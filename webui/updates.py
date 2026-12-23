"""Installing updates inside running containers."""

import re

import host

LOG, PID = "/var/log/gateway-update.log", "/run/gateway-update.pid"

# The update runs on its own inside the container, so closing the page or losing the connection cannot stop it halfway.
START = r"""
if [ -s "$2" ] && kill -0 "$(cat "$2")" 2>/dev/null && ! tail -n 1 "$1" | grep -q '^gateway-finished-'; then
  echo "An update is already running here." >&2; exit 1
fi
if command -v apt-get >/dev/null; then
  todo='export DEBIAN_FRONTEND=noninteractive
    apt-get -o DPkg::Lock::Timeout=60 update &&
    apt-get -o DPkg::Lock::Timeout=60 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
      -y --with-new-pkgs upgrade'
elif command -v apk >/dev/null; then todo='apk update && apk upgrade'
else echo "Only containers that use apt or apk can be updated here." >&2; exit 1; fi
setsid sh -c '(eval "$1"); code=$?; echo; echo "gateway-finished-$code"' sh "$todo" > "$1" 2>&1 < /dev/null &
echo $! > "$2"
"""
STATUS = r"""
[ -e "$1" ] || exit 0
end=$(tail -n 1 "$1")
case "$end" in
  gateway-finished-0) state=done ;;
  gateway-finished-*) state=failed ;;
  *) if [ -s "$2" ] && kill -0 "$(cat "$2")" 2>/dev/null; then state=running; else state=stopped; fi ;;
esac
echo "$state $(stat -c %Y "$1")"
tail -c 60000 "$1"
"""


def start(machine, vmid):
    host.change(machine, vmid, START, LOG, PID)


def last(machine, vmid):
    """The running or latest update, or None if there has been none."""
    said = host.run(machine, vmid, STATUS, LOG, PID).decode(errors="replace")
    if not said:
        return None
    first, _, log = said.partition("\n")
    state, changed = first.split()
    log = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\r", "", re.sub(r"\n*gateway-finished-\d+\s*$", "", log))
    return {"state": state, "changed": int(changed), "log": log.strip()}
