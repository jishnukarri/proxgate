"""People, what they may reach, and your own account."""

import re

from flask import Blueprint, abort, g, jsonify, render_template, request, session, url_for

import auth
import pve
import store
from auth import signed_in
from pages.common import audit, json_body, require_name, text_field

bp = Blueprint("people", __name__)


@bp.get("/people")
@signed_in(admin=True)
def people():
    return render_template(
        "people.html",
        page="people",
        users=store.users(),
        invites=store.open_invites(),
        grants=store.grants,
        views=pve.view(),
    )


@bp.get("/account")
@signed_in()
def account():
    return render_template("account.html", page="account", left=store.recovery_left(g.user["id"]))


def person(uid):
    return store.user(uid) or abort(404)


def invite_link(token):
    return request.host_url.rstrip("/") + url_for("signin.invite", token=token)


@bp.post("/api/people/invite")
@signed_in(admin=True, fresh=True)
def add_person():
    data = json_body()
    token = store.new_invite(text_field(data, "name", 40), bool(data.get("admin")))
    audit("Invited", text_field(data, "name", 40) + (" as admin" if data.get("admin") else ""))
    return jsonify(message="Invitation ready. It works once, for 48 hours.", link=invite_link(token))


@bp.post("/api/people/invite/cancel")
@signed_in(admin=True)
def cancel_invite():
    name = text_field(json_body(), "name", 40)
    store.cancel_invite(name)
    audit("Cancelled invitation", name)
    return jsonify(message=f"The invitation for {name} no longer works.")


@bp.post("/api/people/<int:uid>/access")
@signed_in(admin=True, fresh=True)
def set_access(uid):
    who, data = person(uid), json_body()
    wanted = {}
    for name, level in data.items():
        found = re.fullmatch(r"access:(prox\d):(\d+)", name)
        if found and level in ("view", "control") and pve.guest(found[1], int(found[2])):
            wanted[(found[1], int(found[2]))] = level
    # Keep permissions on machines that are not answering: their guests may not be listed right now.
    for (k, v), level in store.grants(uid).items():
        if f"access:{k}:{v}" not in data:
            wanted.setdefault((k, v), level)
    store.set_grants(uid, wanted)
    audit("Changed access", who["name"], detail=f"{len(wanted)} containers")
    return jsonify(message=f"Saved what {who['name']} can use.")


@bp.post("/api/people/<int:uid>/<action>")
@signed_in(admin=True, fresh=True)
def manage_person(uid, action):
    who = person(uid)
    if action in ("disable", "remove") and uid == g.user["id"]:
        raise ValueError("You cannot do this to your own account.")
    if action == "reset":
        token = store.new_invite(who["name"], who["admin"], uid)
        audit("Made a reset link", who["name"])
        return jsonify(message="Reset link ready. The old password works until it is used.", link=invite_link(token))
    if action in ("disable", "enable"):
        store.set_active(uid, action == "enable")
        audit("Blocked account" if action == "disable" else "Unblocked account", who["name"])
        return jsonify(message=f"{who['name']} {'can no longer' if action == 'disable' else 'can now'} sign in.")
    if action == "remove":
        require_name(json_body(), who["name"])
        store.remove_user(uid)
        audit("Removed account", who["name"])
        return jsonify(message=f"{who['name']} was removed.")
    abort(404)


@bp.post("/api/account/password")
@signed_in(fresh=True)
def change_password():
    data, ip = json_body(), auth.client_ip()
    if store.wait_time(g.user["name"], ip):
        raise ValueError("Too many tries. Wait 15 minutes.")
    if not store.password_ok(g.user, str(data.get("current", ""))):
        store.note_fail(g.user["name"], ip)
        raise ValueError("The current password is not right.")
    store.set_password(g.user["id"], str(data.get("password", "")), g.user["name"])
    session["epoch"] = store.user(g.user["id"])["epoch"]
    audit("Changed password")
    return jsonify(message="Password changed. Other devices were signed out.")


@bp.post("/api/account/recovery")
@signed_in(fresh=True)
def recovery():
    audit("Made new recovery codes")
    return jsonify(
        message="New recovery codes. The old ones no longer work.", codes=store.new_recovery_codes(g.user["id"])
    )


@bp.post("/api/account/signout-others")
@signed_in()
def signout_others():
    store.end_sessions(g.user["id"])
    session["epoch"] = store.user(g.user["id"])["epoch"]
    audit("Signed out other devices")
    return jsonify(message="Other devices were signed out.")
