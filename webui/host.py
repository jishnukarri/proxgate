"""SSH to the Proxmox machines, used for files, updates and signed-in terminals."""

import fcntl
import os
import pty
import shlex
import socket
import struct
import subprocess
import tempfile
import termios
import threading
import time
from urllib.parse import urlsplit

import config
from pve import PveError

KEY = config.STATE_DIR / "ssh" / "id_ed25519"
CHECK_EVERY = 30

_sockets = tempfile.mkdtemp(prefix="gw-")
_checked = {}  # machine key -> (ready, checked at, what SSH said)
_lock = threading.Lock()


def public_key():
    """This gateway's own key, made on first use. The private half never leaves the server."""
    with _lock:
        if not KEY.exists():
            KEY.parent.mkdir(mode=0o700, exist_ok=True)
            name = f"proxmox-gateway@{socket.gethostname()}"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(KEY)], check=True)
    return KEY.with_suffix(".pub").read_text().strip()


def command(machine, remote, tty=False):
    options = {
        "BatchMode": "yes",
        "ConnectTimeout": "5",
        "IdentitiesOnly": "yes",
        "ServerAliveInterval": "15",
        # The first connection remembers the machine; a different one is refused later.
        "StrictHostKeyChecking": "accept-new",
        "UserKnownHostsFile": str(KEY.parent / "known_hosts"),
        "LogLevel": "ERROR",
    }
    if not tty:
        options |= {"ControlMaster": "auto", "ControlPath": f"{_sockets}/%C", "ControlPersist": "120"}
    flags = [part for k, v in options.items() for part in ("-o", f"{k}={v}")]
    where = f"root@{urlsplit(machine.url).hostname}"
    return ["ssh", "-F", "/dev/null", "-i", str(KEY), *flags, *(["-tt"] if tty else []), where, remote]


def in_guest(vmid, *args):
    """The command that runs args inside a container. Every argument is quoted."""
    return shlex.join(["pct", "exec", str(int(vmid)), "--", *args])


def ready(machine, again=False):
    """Whether this machine has accepted the gateway's key."""
    known = _checked.get(machine.key)
    if known and not again and time.time() - known[1] < CHECK_EVERY:
        return known[0]
    public_key()
    with tempfile.TemporaryFile() as said:
        try:
            ok = (
                subprocess.run(
                    command(
                        machine, "command -v pct >/dev/null || { echo pct is missing on this machine >&2; exit 1; }"
                    ),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=said,
                    timeout=10,
                ).returncode
                == 0
            )
            said.seek(0)
            why = said.read(2000).decode(errors="replace").strip()
        except subprocess.TimeoutExpired:
            ok, why = False, "No answer within 10 seconds."
    _checked[machine.key] = (ok, time.time(), why)
    return ok


def forget(key):
    _checked.pop(key, None)


def why_not(machine):
    """What SSH said at the last check."""
    return _checked.get(machine.key, (False, 0, ""))[2]


def install_command():
    """Adds the key on a Proxmox machine. Safe to run twice, and never joins onto an unfinished last line."""
    key, where = shlex.quote(public_key()), "/root/.ssh/authorized_keys"
    return (
        f"mkdir -p /root/.ssh && touch {where} && {{ grep -qxF {key} {where} || "
        f'{{ [ -z "$(tail -c1 {where})" ] || echo >> {where}; echo {key} >> {where}; }}; }}'
    )


def start(machine, vmid, script, *args, **pipes):
    return subprocess.Popen(command(machine, in_guest(vmid, "sh", "-c", script, "sh", *map(str, args))), **pipes)


def run(machine, vmid, script, *args, data=None, timeout=20):
    """Run a script in the container and return what it printed. data may be bytes or a readable stream."""
    # Errors go to a file: the shared SSH connection would hold a pipe open.
    with tempfile.TemporaryFile() as errors:
        p = start(machine, vmid, script, *args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
        try:
            if hasattr(data, "read"):
                try:
                    while chunk := data.read(256 * 1024):
                        p.stdin.write(chunk)
                except BrokenPipeError:
                    pass
                data = None
            out, _ = p.communicate(data, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise PveError("The container took too long to answer. Try again.") from None
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        errors.seek(0)
        said = errors.read(4000).decode(errors="replace").strip()
    if p.returncode == 255:
        raise PveError("The gateway could not reach the Proxmox machine over SSH.", offline=True)
    if p.returncode:
        raise PveError(_plain(said))
    return out


def _plain(said):
    for hint, text in (
        ("No such file", "That file or folder no longer exists."),
        ("Permission denied", "The container does not allow that."),
        ("Read-only", "That part of the container is read-only."),
        ("No space left", "The container's disk is full."),
        ("not running", "The container is not running. Start it first."),
        ("Not a directory", "That is not a folder."),
    ):
        if hint in said:
            return text
    return said.splitlines()[-1][:300] if said else "The container refused, without saying why."


def change(*args, **kw):
    if config.READ_ONLY:
        raise PveError("This is a read-only test copy, so nothing was changed.")
    return run(*args, **kw)


class Shell:
    """A root shell in a container, or on the machine, that behaves like a Proxmox terminal socket."""

    def __init__(self, machine, vmid=None):
        self.fd, inner = pty.openpty()
        remote = f"pct enter {int(vmid)}" if vmid else "exec $SHELL -l"
        try:
            self.process = subprocess.Popen(
                command(machine, remote, tty=True),
                stdin=inner,
                stdout=inner,
                stderr=inner,
                start_new_session=True,
                env={**os.environ, "TERM": "xterm-256color"},
            )
        except OSError:
            os.close(self.fd)
            raise PveError("The gateway could not start SSH.") from None
        finally:
            os.close(inner)

    def recv(self):
        try:
            return os.read(self.fd, 65536)
        except OSError:
            return b""

    def send(self, message):
        kind, _, rest = message.partition(":")
        if kind == "0":
            data = rest.partition(":")[2].encode()
            while data:
                data = data[os.write(self.fd, data) :]
        elif kind == "1":
            cols, rows = rest.split(":")[:2]
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", int(rows), int(cols), 0, 0))

    def close(self):
        self.process.terminate()
        try:
            self.process.wait(3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
