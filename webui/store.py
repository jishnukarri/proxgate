"""Accounts, permissions and the audit log, in SQLite."""

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager

from werkzeug.security import check_password_hash, generate_password_hash

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, pw TEXT NOT NULL,
  totp TEXT NOT NULL, totp_ok INTEGER NOT NULL DEFAULT 0, totp_last INTEGER NOT NULL DEFAULT 0,
  admin INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
  epoch INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL, last_login INTEGER);
CREATE TABLE IF NOT EXISTS grants(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  machine TEXT NOT NULL, vmid INTEGER NOT NULL, level TEXT NOT NULL CHECK(level IN('view','control')),
  PRIMARY KEY(user_id, machine, vmid));
CREATE TABLE IF NOT EXISTS invites(
  hash TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE, admin INTEGER NOT NULL,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recovery(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fails(ts INTEGER NOT NULL, name TEXT NOT NULL COLLATE NOCASE, ip TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, who TEXT NOT NULL, ip TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, ok INTEGER NOT NULL, detail TEXT NOT NULL);
"""

MIN_PASSWORD = 12
FAIL_WINDOW = 15 * 60
MAX_FAILS = 8
INVITE_LIFE = 48 * 3600

_files = threading.Lock()


@contextmanager
def db():
    con = sqlite3.connect(config.DB_FILE, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        with con:
            yield con
    finally:
        con.close()


def init():
    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    # Create the file private before SQLite writes any secret to it.
    os.close(os.open(config.DB_FILE, os.O_CREAT | os.O_RDWR, 0o600))
    os.chmod(config.DB_FILE, 0o600)
    with db() as c:
        c.executescript(SCHEMA)


def sha(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


# ---- users -------------------------------------------------------------


def user(uid):
    with db() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def user_named(name):
    with db() as c:
        return c.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()


def users():
    with db() as c:
        return c.execute("SELECT * FROM users ORDER BY admin DESC, name").fetchall()


def any_users():
    with db() as c:
        return c.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


def check_new_password(password, name=""):
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Use at least {MIN_PASSWORD} characters for the password.")
    if len(password) > 256:
        raise ValueError("Use at most 256 characters for the password.")
    if len(set(password)) < 5 or (name and name.lower() in password.lower()):
        raise ValueError("That password is too easy to guess. Try a few unrelated words.")


def check_name(name):
    name = name.strip()
    if not (2 <= len(name) <= 32) or not all(ch.isalnum() or ch in "._-" for ch in name):
        raise ValueError("Use 2 to 32 letters, numbers, dots, dashes or underscores for the name.")
    return name


def add_user(name, password, totp, admin, first=False):
    name = check_name(name)
    check_new_password(password, name)
    row = (name, generate_password_hash(password), totp, int(admin), int(time.time()))
    with db() as c:
        # "first" is checked in the same statement, so two set-ups cannot both win.
        cur = c.execute(
            "INSERT INTO users(name,pw,totp,admin,created) SELECT ?,?,?,?,? "
            "WHERE NOT (? AND EXISTS(SELECT 1 FROM users))",
            (*row, int(first)),
        )
        if cur.rowcount != 1:
            raise ValueError("The first account already exists. Sign in instead.")
        return cur.lastrowid


_DUMMY = generate_password_hash(secrets.token_hex(16))


def password_ok(row, password):
    # Hash even when the name is unknown, so timing does not reveal who exists.
    good = check_password_hash(row["pw"] if row else _DUMMY, password[:256])
    return bool(row) and good


def set_password(uid, password, name):
    check_new_password(password, name)
    with db() as c:
        c.execute("UPDATE users SET pw=?, epoch=epoch+1 WHERE id=?", (generate_password_hash(password), uid))


def update(uid, **fields):
    allowed = {"totp", "totp_ok", "totp_last", "admin", "active", "last_login"}
    assert fields and set(fields) <= allowed
    with db() as c:
        c.execute(f"UPDATE users SET {','.join(k + '=?' for k in fields)} WHERE id=?", (*fields.values(), uid))


def claim_totp_step(uid, step):
    """Accept each 30-second code once only."""
    with db() as c:
        return c.execute("UPDATE users SET totp_last=? WHERE id=? AND totp_last<?", (step, uid, step)).rowcount == 1


def end_sessions(uid):
    with db() as c:
        c.execute("UPDATE users SET epoch=epoch+1 WHERE id=?", (uid,))


def _other_admin(c, uid):
    return c.execute("SELECT 1 FROM users WHERE admin=1 AND active=1 AND totp_ok=1 AND id<>?", (uid,)).fetchone()


def set_active(uid, active):
    with db() as c:
        if (
            not active
            and c.execute("SELECT admin FROM users WHERE id=?", (uid,)).fetchone()["admin"]
            and not _other_admin(c, uid)
        ):
            raise ValueError("This is the only admin. Add another admin first.")
        c.execute("UPDATE users SET active=?, epoch=epoch+1 WHERE id=?", (int(active), uid))


def remove_user(uid):
    with db() as c:
        if c.execute("SELECT admin FROM users WHERE id=?", (uid,)).fetchone()["admin"] and not _other_admin(c, uid):
            raise ValueError("This is the only admin. Add another admin first.")
        c.execute("DELETE FROM users WHERE id=?", (uid,))


# ---- recovery codes ----------------------------------------------------


def new_recovery_codes(uid):
    codes = ["-".join(secrets.token_hex(3) for _ in range(2)) for _ in range(8)]
    with db() as c:
        c.execute("DELETE FROM recovery WHERE user_id=?", (uid,))
        c.executemany("INSERT INTO recovery VALUES(?,?)", [(uid, sha(x)) for x in codes])
    return codes


def use_recovery_code(uid, code):
    with db() as c:
        return (
            c.execute("DELETE FROM recovery WHERE user_id=? AND hash=?", (uid, sha(code.strip().lower()))).rowcount > 0
        )


def recovery_left(uid):
    with db() as c:
        return c.execute("SELECT COUNT(*) FROM recovery WHERE user_id=?", (uid,)).fetchone()[0]


# ---- invites -----------------------------------------------------------


def new_invite(name, admin=False, user_id=None):
    name = check_name(name)
    if user_id is None and user_named(name):
        raise ValueError(f"{name} already has an account.")
    token = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("DELETE FROM invites WHERE name=? OR expires<?", (name, int(time.time())))
        c.execute(
            "INSERT INTO invites VALUES(?,?,?,?,?)",
            (sha(token), name, int(admin), user_id, int(time.time()) + INVITE_LIFE),
        )
    return token


def invite(token):
    with db() as c:
        return c.execute("SELECT * FROM invites WHERE hash=? AND expires>?", (sha(token), int(time.time()))).fetchone()


def take_invite(token):
    """Remove an invite and return True only for the one caller that got it."""
    with db() as c:
        return c.execute("DELETE FROM invites WHERE hash=? AND expires>?", (sha(token), int(time.time()))).rowcount == 1


def open_invites():
    with db() as c:
        return c.execute(
            "SELECT name, admin, user_id, expires FROM invites WHERE expires>? ORDER BY name", (int(time.time()),)
        ).fetchall()


def cancel_invite(name):
    with db() as c:
        c.execute("DELETE FROM invites WHERE name=?", (name,))


def reset_login(uid, password, totp):
    row = user(uid)
    check_new_password(password, row["name"])
    with db() as c:
        c.execute(
            "UPDATE users SET pw=?, totp=?, totp_ok=0, totp_last=0, epoch=epoch+1 WHERE id=?",
            (generate_password_hash(password), totp, uid),
        )
        c.execute("DELETE FROM recovery WHERE user_id=?", (uid,))


# ---- permissions -------------------------------------------------------


def grants(uid):
    with db() as c:
        return {
            (r["machine"], r["vmid"]): r["level"] for r in c.execute("SELECT * FROM grants WHERE user_id=?", (uid,))
        }


def set_grants(uid, wanted):
    with db() as c:
        c.execute("DELETE FROM grants WHERE user_id=?", (uid,))
        c.executemany("INSERT INTO grants VALUES(?,?,?,?)", [(uid, m, v, lvl) for (m, v), lvl in wanted.items()])


def drop_machine_grants(machine):
    with db() as c:
        c.execute("DELETE FROM grants WHERE machine=?", (machine,))


def drop_guest_grants(machine, vmid):
    """A new guest may reuse this ID, so old permissions must not carry over."""
    with db() as c:
        c.execute("DELETE FROM grants WHERE machine=? AND vmid=?", (machine, vmid))


# ---- failed logins and audit ------------------------------------------


def note_fail(name, ip):
    with db() as c:
        c.execute("DELETE FROM fails WHERE ts<?", (int(time.time()) - FAIL_WINDOW,))
        c.execute("INSERT INTO fails VALUES(?,?,?)", (int(time.time()), name[:64], ip))


def clear_fails(name, ip):
    with db() as c:
        c.execute("DELETE FROM fails WHERE name=? AND ip=?", (name[:64], ip))


def wait_time(name, ip):
    """Seconds until another attempt is allowed for this name or address."""
    now = int(time.time())
    with db() as c:
        rows = c.execute(
            "SELECT ts,name,ip FROM fails WHERE ts>=? AND (ip=? OR name=?) ORDER BY ts DESC",
            (now - FAIL_WINDOW, ip, name[:64]),
        ).fetchall()
    here = [r["ts"] for r in rows if r["ip"] == ip]
    # Higher limit across all addresses, so a stranger cannot easily lock someone out.
    named = [r["ts"] for r in rows if r["name"].lower() == name[:64].lower()]
    for hits, limit in ((here, MAX_FAILS), (named, MAX_FAILS * 5)):
        if len(hits) >= limit:
            return max(1, hits[limit - 1] + FAIL_WINDOW - now)
    return 0


def audit(who, ip, action, target="", ok=True, detail=""):
    with db() as c:
        c.execute(
            "INSERT INTO audit(ts,who,ip,action,target,ok,detail) VALUES(?,?,?,?,?,?,?)",
            (int(time.time()), who, ip, action, target[:200], int(ok), detail[:500]),
        )
        c.execute("DELETE FROM audit WHERE ts<?", (int(time.time()) - 180 * 86400,))


def audit_rows(limit=100, who=None):
    with db() as c:
        q = "SELECT * FROM audit" + (" WHERE who=?" if who else "") + " ORDER BY id DESC LIMIT ?"
        return c.execute(q, ((who, limit) if who else (limit,))).fetchall()


# ---- JSON files shared with the background services --------------------


def load_json(path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def guest_for(entry, guests):
    """The guest a saved site or port leads to. Older entries only hold its name, not its machine."""
    for guest in guests:
        if guest["name"] == entry.get("guest") and entry.get("machine") in (None, "", guest["machine"]):
            return guest
    return None


def save_json(path, data):
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)


@contextmanager
def edit_json(path):
    """Read, change and save a list without losing a parallel change."""
    with _files:
        data = load_json(path, [])
        yield data
        save_json(path, data)
