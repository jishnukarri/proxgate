"""Looking at and changing files inside running containers."""

import posixpath
import subprocess

import host

EDIT_LIMIT = 1024 * 1024
UPLOAD_LIMIT = 2 * 1024**3
MAX_ROWS = 2000

# Plain POSIX shell, so these also work in Alpine. Values arrive as $1, $2 and are never part of the script.
LIST = 'cd -- "$1" || exit 1; find . -maxdepth 1 -mindepth 1 -exec stat -c "/%F/%s/%Y/%A/%U/%n" {} +'
INFO = 'stat -L -c "%F/%s/%Y" -- "$1"'
READ = 'head -c "$2" -- "$1"'
FOLDER = 'mkdir -- "$1"'
MOVE = '[ ! -e "$2" ] || { echo "That name is already used here." >&2; exit 1; }; mv -- "$1" "$2"'
DELETE = 'rm -rf -- "$1"'
# Receives everything into a temporary file first, so a dropped connection cannot damage the original.
# $2 is the expected size. $3 is "new", "replace" or the time the file was last changed.
WRITE = """
fail() { rm -f -- "$tmp"; echo "$1" >&2; exit 1; }
tmp="$1.gateway-$$"
if [ -e "$1" ]; then
  [ "$3" != new ] || fail "A file with this name is already here."
  [ "$3" = replace ] || [ "$3" = "$(stat -L -c %Y -- "$1")" ] ||
    fail "Someone changed this file while you had it open. Copy your changes, then reload it."
fi
(umask 077; cat > "$tmp") || fail "There was a problem writing the file. The disk may be full."
[ "$(wc -c < "$tmp")" -eq "$2" ] || fail "The file did not arrive completely. Nothing was changed."
if [ -e "$1" ]; then cat "$tmp" > "$1" || fail "Could not write to this file."; rm -f -- "$tmp"
else chmod 644 "$tmp" && mv -- "$tmp" "$1"; fi
"""


def clean(path):
    if not path.startswith("/") or "\0" in path or len(path) > 4096:
        raise ValueError("That is not a usable path.")
    return "/" + posixpath.normpath(path).lstrip("/")


def child(folder, name):
    if not name or name in (".", "..") or "/" in name or "\0" in name or len(name.encode()) > 200:
        raise ValueError("That name cannot be used for a file.")
    return posixpath.join(clean(folder), name)


def info(machine, vmid, path):
    kind, size, changed = host.run(machine, vmid, INFO, path).decode().strip().split("/")
    return {
        "folder": kind == "directory",
        "file": kind.startswith("regular"),
        "size": int(size),
        "changed": int(changed),
    }


def listing(machine, vmid, path):
    rows = []
    # A name cannot contain a slash, so a new line followed by one always starts the next entry.
    for record in host.run(machine, vmid, LIST, path).decode(errors="replace").removeprefix("/").split("\n/"):
        parts = record.removesuffix("\n").split("/", 6)
        if len(parts) == 7:
            kind, size, changed, mode, owner, _, name = parts
            rows.append(
                {
                    "name": name,
                    "folder": kind == "directory",
                    "link": kind == "symbolic link",
                    "size": int(size),
                    "changed": int(changed),
                    "mode": mode,
                    "owner": owner,
                    "path": posixpath.join(path, name),
                }
            )
    rows.sort(key=lambda r: (not r["folder"], r["name"].lower()))
    return rows


def read_text(machine, vmid, path):
    """The file as text, or None when it is too big or not text."""
    data = host.run(machine, vmid, READ, path, EDIT_LIMIT + 1)
    if len(data) > EDIT_LIMIT or b"\0" in data:
        return None
    try:
        return data.decode()
    except UnicodeDecodeError:
        return None


def stream(machine, vmid, path, folder=False):
    script, args = 'cat -- "$1"', [path]
    if folder:
        script, args = 'tar -czf - -C "$1" -- "$2"', [posixpath.dirname(path), posixpath.basename(path)]
    p = host.start(
        machine, vmid, script, *args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    try:
        while chunk := p.stdout.read(256 * 1024):
            yield chunk
    finally:
        p.stdout.close()
        if p.poll() is None:
            p.terminate()
        p.wait()


def write(machine, vmid, path, data, size, when):
    host.change(machine, vmid, WRITE, path, size, when, data=data, timeout=60)


def make_folder(machine, vmid, path):
    host.change(machine, vmid, FOLDER, path)


def move(machine, vmid, path, target):
    host.change(machine, vmid, MOVE, path, target)


def delete(machine, vmid, path):
    # /etc, /usr and the like: losing one breaks the whole container.
    if path.count("/") < 2:
        raise ValueError("Folders at the top level belong to the system and cannot be deleted here.")
    host.change(machine, vmid, DELETE, path, timeout=120)
