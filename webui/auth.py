"""Sign-in, authenticator codes and permission checks."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from functools import wraps
from urllib.parse import quote

from flask import abort, g, jsonify, redirect, request, session, url_for

import store

SESSION_LIFE = 12 * 3600
PENDING_LIFE = 10 * 60
FRESH_LIFE = 10 * 60


# ---- authenticator codes (RFC 6238) -----------------------------------


def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_at(secret, step):
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    pos = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[pos : pos + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def totp_ok(row, code):
    code = "".join(code.split())
    if len(code) != 6 or not (code.isascii() and code.isdigit()):
        return False
    now = int(time.time()) // 30
    for step in (now, now - 1, now + 1):
        if hmac.compare_digest(totp_at(row["totp"], step), code):
            return store.claim_totp_step(row["id"], step)
    return False


def totp_uri(row):
    issuer = "Proxmox Gateway"
    return f"otpauth://totp/{quote(issuer + ':' + row['name'])}?secret={row['totp']}&issuer={quote(issuer)}"


# ---- sessions ----------------------------------------------------------


def client_ip():
    # The app only listens on 127.0.0.1; Nginx sets this header itself.
    return request.headers.get("X-Real-IP") or request.remote_addr or "?"


def begin(row):
    session.clear()
    now = int(time.time())
    session.update(uid=row["id"], epoch=row["epoch"], at=now, fresh=now, csrf=secrets.token_urlsafe(32))
    store.update(row["id"], last_login=now)
    store.clear_fails(row["name"], client_ip())
    store.audit(row["name"], client_ip(), "Signed in")


def begin_pending(row):
    session.clear()
    session.update(pending=row["id"], epoch=row["epoch"], pending_at=int(time.time()), csrf=secrets.token_urlsafe(32))


def pending_user():
    if time.time() - session.get("pending_at", 0) > PENDING_LIFE:
        return None
    row = store.user(session.get("pending", 0))
    return row if row and row["active"] and row["epoch"] == session.get("epoch") else None


def session_user():
    if not session.get("uid") or not 0 <= time.time() - session.get("at", 0) < SESSION_LIFE:
        return None
    row = store.user(session["uid"])
    if not row or not row["active"] or not row["totp_ok"] or row["epoch"] != session.get("epoch"):
        return None
    return row


def is_fresh():
    return time.time() - session.get("fresh", 0) < FRESH_LIFE


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    want = session.get("csrf", "")
    got = request.headers.get("X-CSRF") or request.form.get("csrf", "")
    if not want or not hmac.compare_digest(want.encode(), got.encode("utf-8", "surrogatepass")):
        abort(400, "This page is out of date. Reload it and try again.")


def wants_json():
    return request.path.startswith("/api/")


def signed_in(admin=False, fresh=False):
    """Guard a view. fresh=True also needs an authenticator code from the last few minutes."""

    def wrap(view):
        @wraps(view)
        def inner(*a, **kw):
            g.user = session_user()
            if not g.user:
                if wants_json():
                    return jsonify(error="You have been signed out. Reload the page to sign in."), 401
                return redirect(url_for("signin.login"))
            if request.method != "GET":
                check_csrf()
            if admin and not g.user["admin"]:
                abort(403, "Only an admin can do this.")
            if fresh and request.method != "GET" and not is_fresh():
                return jsonify(error="Enter a new code from your authenticator app to continue.", need_code=True), 403
            return view(*a, **kw)

        inner.guarded = True
        return inner

    return wrap


def may(user, machine, vmid, level="view"):
    if user["admin"]:
        return True
    have = store.grants(user["id"]).get((machine, int(vmid)))
    return have == "control" or (have == "view" and level == "view")
