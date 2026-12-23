"""Proxmox Gateway: one page for every Proxmox machine and the public paths into them."""

import time

from flask import Flask, g, jsonify, render_template, request

import auth
import config
import health
import pve
import store
from health import size
from pages import contents, guests, machines, overview, people, signin, sites, storage, terminals
from pve import PveError

if len(config.SESSION_SECRET) < 32:
    raise SystemExit("WEBUI_SESSION_SECRET is missing or shorter than 32 characters in .env")

app = Flask(__name__)
app.secret_key = config.SESSION_SECRET
app.config.update(
    SESSION_COOKIE_NAME="gateway" if config.DEV_HTTP else "__Host-gateway",
    SESSION_COOKIE_SECURE=not config.DEV_HTTP,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=64 * 1024,
    SEND_FILE_MAX_AGE_DEFAULT=86400,
    SOCK_SERVER_OPTIONS={"ping_interval": 25, "max_message_size": 256 * 1024},
)

terminals.sock.init_app(app)
for page in (signin, people, machines, guests, contents, storage, sites, overview, terminals):
    app.register_blueprint(page.bp)

store.init()
pve.start()

NAV = [
    ("health", "Health"),
    ("machines", "Machines"),
    ("guests", "Containers"),
    ("storage", "Storage"),
    ("sites", "Sites and ports"),
    ("backups", "Backups"),
    ("activity", "Activity"),
    ("people", "People"),
]
MEMBER_PAGES = {"health", "guests", "activity"}
ASSET_VERSION = str(int(time.time()))


@app.context_processor
def helpers():
    user = g.get("user")
    return {
        "size": size,
        "pct": health.pct,
        "ago": health.ago,
        "when": health.when,
        "span": health.span,
        "task_name": health.task_name,
        "task_ok": health.task_ok,
        "plain": health.plain_notes,
        "tone": lambda k: f"t{(int(k[4:]) - 1) % 2}",
        "first_ip": pve.first_ip,
        "is_lifeline": pve.is_lifeline,
        "csrf": auth.csrf_token,
        "nav": [n for n in NAV if user and (user["admin"] or n[0] in MEMBER_PAGES)],
        "me": user,
        "v": ASSET_VERSION,
    }


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "same-origin"
    # Inline styles carry bar widths and the terminal's own rules. Scripts only ever come from this server.
    r.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )
    if not request.path.startswith("/static/"):
        r.headers["Cache-Control"] = "no-store"
    return r


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(500)
def failed(e):
    code = getattr(e, "code", 500)
    text = {
        404: "This page or container does not exist, or you do not have access to it.",
        500: "Something went wrong here. The details are in the server log.",
        405: "That is not possible here.",
        413: "That was too much to send at once.",
    }.get(code) or getattr(e, "description", "")
    if auth.wants_json():
        return jsonify(error=text), code
    return render_template("error.html", text=text), code


@app.errorhandler(PveError)
def refused(e):
    if auth.wants_json():
        return jsonify(error=str(e)), 503 if e.offline else 409
    return render_template("error.html", text=str(e)), 503


@app.errorhandler(ValueError)
def bad_value(e):
    if isinstance(e, UnicodeError) or not auth.wants_json():
        app.logger.exception("Unexpected value error")
        return failed(e)
    return jsonify(error=str(e)), 400
