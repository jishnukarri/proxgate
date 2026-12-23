"""First account, signing in, authenticator codes and invitations."""

import re
import secrets
import time

import segno
from flask import Blueprint, abort, flash, g, jsonify, redirect, render_template, request, session, url_for

import auth
import config
import health
import store
from auth import signed_in
from pages.common import json_body, text_field

bp = Blueprint("signin", __name__)


def qr_code(row):
    return segno.make(auth.totp_uri(row), error="m").svg_data_uri(scale=5, border=2, dark="#1b0f3d")


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    if store.any_users():
        return redirect(url_for("signin.login"))
    if request.method == "POST":
        auth.check_csrf()
        ip = auth.client_ip()
        if store.wait_time("(setup)", ip):
            flash("Too many tries. Wait 15 minutes.")
        elif not config.SETUP_PASSWORD or not secrets.compare_digest(
            request.form.get("current", "").encode("utf-8", "surrogatepass"), config.SETUP_PASSWORD.encode()
        ):
            store.note_fail("(setup)", ip)
            flash("That is not the current gateway password.")
        else:
            try:
                uid = store.add_user(
                    request.form.get("name", ""),
                    request.form.get("password", ""),
                    auth.new_totp_secret(),
                    True,
                    first=True,
                )
                store.audit(store.user(uid)["name"], ip, "Created the first account")
                auth.begin_pending(store.user(uid))
                return redirect(url_for("signin.enrol"))
            except ValueError as e:
                flash(str(e))
    return render_template("auth.html", step="setup")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if not store.any_users():
        return redirect(url_for("signin.setup"))
    if auth.session_user():
        return redirect(url_for("overview.health_page"))
    if request.method == "POST":
        auth.check_csrf()
        name, ip = request.form.get("name", "").strip()[:64], auth.client_ip()
        wait = store.wait_time(name, ip)
        if wait:
            flash(f"Too many tries. Wait {health.span(wait + 59)}, then try again.")
        else:
            row = store.user_named(name)
            if store.password_ok(row, request.form.get("password", "")) and row["active"]:
                auth.begin_pending(row)
                return redirect(url_for("signin.code" if row["totp_ok"] else "signin.enrol"))
            store.note_fail(name, ip)
            store.audit(name or "(blank)", ip, "Sign-in refused", ok=False, detail="Wrong name or password")
            flash("That name and password do not match.")
    return render_template("auth.html", step="login")


@bp.route("/login/code", methods=["GET", "POST"])
def code():
    row = auth.pending_user()
    if not row or not row["totp_ok"]:
        return redirect(url_for("signin.login"))
    if request.method == "POST":
        auth.check_csrf()
        ip, given = auth.client_ip(), request.form.get("code", "")
        if store.wait_time(row["name"], ip):
            flash("Too many tries. Wait 15 minutes, then try again.")
        elif auth.totp_ok(row, given) or ("-" in given and store.use_recovery_code(row["id"], given)):
            auth.begin(row)
            return redirect(url_for("overview.health_page"))
        else:
            store.note_fail(row["name"], ip)
            store.audit(row["name"], ip, "Sign-in refused", ok=False, detail="Wrong code")
            flash("That code did not work. Codes change every 30 seconds and work once.")
    return render_template("auth.html", step="code")


@bp.route("/login/authenticator", methods=["GET", "POST"])
def enrol():
    row = auth.pending_user()
    if not row or row["totp_ok"]:
        return redirect(url_for("signin.login"))
    if request.method == "POST":
        auth.check_csrf()
        if store.wait_time(row["name"], auth.client_ip()):
            flash("Too many tries. Wait 15 minutes, then try again.")
        elif auth.totp_ok(row, request.form.get("code", "")):
            store.update(row["id"], totp_ok=1)
            codes = store.new_recovery_codes(row["id"])
            auth.begin(store.user(row["id"]))
            return render_template("auth.html", step="recovery", codes=codes)
        else:
            store.note_fail(row["name"], auth.client_ip())
            flash("That code did not match. Check the phone's clock is set automatically, then try the next code.")
    return render_template(
        "auth.html", step="enrol", qr=qr_code(row), secret=" ".join(re.findall(".{1,4}", row["totp"]))
    )


@bp.route("/invite/<token>", methods=["GET", "POST"])
def invite(token):
    inv = store.invite(token)
    if not inv:
        return render_template(
            "error.html", text="This invitation has expired or was already used. Ask for a new one."
        ), 404
    if request.method == "POST":
        auth.check_csrf()
        password = request.form.get("password", "")
        try:
            store.check_new_password(password, inv["name"])
            if not store.take_invite(token):
                abort(404)
            if inv["user_id"]:
                store.reset_login(inv["user_id"], password, auth.new_totp_secret())
                uid = inv["user_id"]
            else:
                uid = store.add_user(inv["name"], password, auth.new_totp_secret(), inv["admin"])
            store.audit(inv["name"], auth.client_ip(), "Accepted an invitation")
            auth.begin_pending(store.user(uid))
            return redirect(url_for("signin.enrol"))
        except ValueError as e:
            flash(str(e))
    return render_template("auth.html", step="invite", name=inv["name"])


@bp.post("/logout")
@signed_in()
def logout():
    session.clear()
    return redirect(url_for("signin.login"))


@bp.post("/api/confirm")
@signed_in()
def confirm_code():
    ip = auth.client_ip()
    if store.wait_time(g.user["name"], ip):
        raise ValueError("Too many tries. Wait 15 minutes.")
    if not auth.totp_ok(g.user, text_field(json_body(), "code", 12)):
        store.note_fail(g.user["name"], ip)
        raise ValueError("That code did not work. If you just used it, wait for the next one.")
    session["fresh"] = int(time.time())
    return jsonify(message="Confirmed.")
