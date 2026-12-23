"""The Proxmox machines themselves."""

import re
from urllib.parse import urlsplit

from flask import Blueprint, abort, jsonify, render_template

import config
import health
import host
import pve
import store
from auth import signed_in
from pages.common import (
    FRAMES,
    audit,
    get_machine,
    history,
    json_body,
    require_name,
    run_change,
    save_notes,
    text_field,
)
from pve import PveError, q

bp = Blueprint("machines", __name__)


@bp.get("/machines")
@signed_in(admin=True)
def machines():
    return render_template("machines.html", page="machines", views=pve.view())


def saved_machine(key):
    """What was entered for a machine, without its secret."""
    row = next(r for r in pve.saved_machines()["machines"] if r["key"] == key)
    return {k: row[k] for k in ("url", "token_id", "ref")}


def machine_form(old=None):
    data = json_body()
    address = text_field(data, "address")
    if "://" not in address:
        address = "https://" + address
    u = urlsplit(address)
    if u.scheme != "https" and not (config.DEV_HTTP and u.hostname == "127.0.0.1"):
        raise ValueError("The address must start with https, so the token cannot be read on the way.")
    if not re.fullmatch(r"[A-Za-z0-9.\-]+(:\d{1,5})?", u.netloc):
        raise ValueError("Enter an address like 192.168.1.50.")
    url = f"{u.scheme}://{u.hostname}:{u.port or 8006}"
    token_id, secret, ref = (
        text_field(data, "token_id"),
        text_field(data, "token_secret"),
        text_field(data, "ref").upper(),
    )
    if not re.fullmatch(r"[^\s@!=]+@[^\s@!=]+![^\s@!=]+", token_id):
        raise ValueError("The token ID looks like root@pam!gateway.")
    if ref and not re.fullmatch(r"[A-Z0-9]{1,3}", ref):
        raise ValueError("The short label can be up to 3 letters or numbers.")
    if not secret and old:
        if (url, token_id) != (old["url"], old["token_id"]):
            raise ValueError("Enter the token secret again when you change the address or the token.")
        secret = old["token_secret"]
    if not secret or re.search(r"\s", secret):
        raise ValueError("Enter the token secret.")
    return {**(old or {"fingerprint": ""}), "url": url, "token_id": token_id, "token_secret": secret, "ref": ref}


def save_machine(settings, action):
    where = urlsplit(settings["url"]).hostname
    try:
        m = pve.save_machine(settings)
    except PveError as e:
        audit(action, where, False, str(e))
        raise PveError(f"Not saved. {e}") from None
    host.forget(m.key)
    audit(action, m.node)
    return m


@bp.post("/api/machines")
@signed_in(admin=True, fresh=True)
def add_machine():
    m = save_machine(machine_form(), "Added machine")
    return jsonify(message=f"{m.node} is added.")


@bp.post("/api/machines/<key>/access")
@signed_in(admin=True, fresh=True)
def change_machine(key):
    get_machine(key)
    m = save_machine(
        machine_form(next(r for r in pve.saved_machines()["machines"] if r["key"] == key)), "Changed machine"
    )
    return jsonify(message=f"{m.node} is saved.")


@bp.post("/api/machines/<key>/forget")
@signed_in(admin=True, fresh=True)
def forget_machine(key):
    get_machine(key)
    name = pve.view()[key]["name"]
    require_name(json_body(), name)
    if any(r["g"] and r["g"]["machine"] == key for rows in health.public_paths() for r in rows):
        raise ValueError(f"Sites or ports still lead to {name}. Remove those first.")
    pve.forget_machine(key)
    store.drop_machine_grants(key)
    host.forget(key)
    audit("Removed machine", name)
    return jsonify(message=f"{name} is removed from this gateway.")


@bp.post("/api/machines/<key>/check")
@signed_in(admin=True)
def check_machine(key):
    """Whether the machine lets the gateway in, asked right after its key was added."""
    m = get_machine(key)
    if host.ready(m, again=True):
        audit("Connected for commands", m.node)
        return jsonify(message=f"{m.node} is connected. Files, updates and terminals work now.")
    return jsonify(
        error=f"Not connected yet. {m.node or 'The machine'} answered: {(host.why_not(m) or 'nothing').rstrip('.')}"
    ), 409


@bp.get("/machines/<key>")
@signed_in(admin=True)
def machine(key):
    m = get_machine(key)
    # A machine that never answered still opens, so a wrong address can be put right.
    frame, graphs = history(m, m.on_node() if m.node else "")
    try:
        faces = [
            f
            for f in m.get(m.on_node("/network"))
            if f.get("type") in ("bridge", "eth", "bond", "vlan") and f.get("active")
        ]
    except PveError:
        faces = []
    try:
        notes = m.get(m.on_node("/config")).get("description", "")
    except PveError:
        notes = None
    return render_template(
        "machine.html",
        signed=bool(pve.view()[key]["ok"]) and host.ready(m),
        line=host.install_command(),
        key_name=host.public_key().split()[-1],
        saved=saved_machine(key),
        notes=notes,
        page="machines",
        m=pve.view()[key],
        charts=graphs,
        frame=frame,
        frames=FRAMES,
        faces=faces,
    )


@bp.post("/api/machines/<key>/notes")
@signed_in(admin=True)
def machine_notes(key):
    m = get_machine(key)
    return save_notes(m.node, key, m.on_node())


@bp.post("/api/machines/<key>/power")
@signed_in(admin=True, fresh=True)
def machine_power(key):
    m, data = get_machine(key), json_body()
    action = text_field(data, "action")
    if action not in ("reboot", "shutdown"):
        raise ValueError("Unknown power action.")
    require_name(data, m.node)
    return run_change(
        "Restarted machine" if action == "reboot" else "Shut down machine",
        m.node,
        key,
        lambda: m.call("POST", m.on_node("/status"), {"command": action}),
        f"{m.node} is {'restarting' if action == 'reboot' else 'shutting down'}.",
    )


@bp.post("/api/machines/<key>/updates")
@signed_in(admin=True)
def check_updates(key):
    m = get_machine(key)
    return run_change(
        "Checked for updates",
        m.node,
        key,
        lambda: m.call("POST", m.on_node("/apt/update")),
        f"Checking {m.node} for updates.",
    )


@bp.post("/api/machines/<key>/services/<service>/restart")
@signed_in(admin=True, fresh=True)
def restart_service(key, service):
    m = get_machine(key)
    if service not in {s["service"] for s in pve.view()[key]["services"]}:
        abort(404)
    return run_change(
        "Restarted service",
        f"{service} on {m.node}",
        key,
        lambda: m.call("POST", m.on_node(f"/services/{q(service)}/restart")),
        f"Restarting {service}.",
    )
