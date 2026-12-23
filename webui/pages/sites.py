"""Public sites and ports."""

import secrets
import threading

from flask import Blueprint, abort, render_template, request

import config
import health
import iptables_manager
import nginx_manager
import pve
import store
from auth import signed_in
from pages.common import json_body, run_change, text_field
from pve import PveError

bp = Blueprint("sites", __name__)


@bp.get("/sites")
@signed_in(admin=True)
def sites():
    s, p = health.public_paths()
    return render_template("sites.html", page="sites", sites=s, ports=p, views=pve.view())


def picked_guest(data):
    key, _, vmid = text_field(data, "guest").partition("/")
    x = pve.guest(key, vmid) if vmid.isdigit() else None
    if not x:
        raise ValueError("Pick a container from the list.")
    return x


def public_server_only():
    if config.NO_PUBLIC or config.READ_ONLY:
        raise PveError("Sites and ports can only be changed on the public server, not from this copy.")


def apply_public():
    """Put saved sites and ports into effect now. The background services repeat this every few seconds."""
    nginx_manager.rebuild()
    iptables_manager.rebuild()


@bp.post("/api/sites")
@signed_in(admin=True)
def add_site():
    public_server_only()
    data = json_body()
    domain, port, x = (
        nginx_manager.validate_domain(text_field(data, "domain", 260)),
        nginx_manager.validate_port(data.get("port")),
        picked_guest(data),
    )
    if domain == request.host.split(":")[0].lower():
        raise ValueError("That is the address of this page.")
    row = {"id": secrets.token_hex(8), "domain": domain, "guest": x["name"], "machine": x["machine"], "port": port}

    def go():
        with store.edit_json(config.ROUTES_FILE) as rows:
            if any(r.get("domain", "").lower() == domain for r in rows):
                raise ValueError(f"{domain} is already set up.")
            rows.append(row)
        try:
            apply_public()
        except RuntimeError:
            # Nginx refused it, so do not leave it saved for the background service to retry.
            with store.edit_json(config.ROUTES_FILE) as rows:
                rows[:] = [r for r in rows if r["id"] != row["id"]]
            raise
        threading.Thread(target=pve.recheck_sites, daemon=True).start()

    return run_change("Added site", f"{domain} to {x['name']}:{port}", None, go, f"{domain} now leads to {x['name']}.")


@bp.post("/api/sites/<rid>/delete")
@signed_in(admin=True)
def drop_site(rid):
    public_server_only()
    row = next((r for r in store.load_json(config.ROUTES_FILE, []) if r.get("id") == rid), None) or abort(404)

    def go():
        with store.edit_json(config.ROUTES_FILE) as rows:
            rows[:] = [r for r in rows if r.get("id") != rid]
        apply_public()

    return run_change("Removed site", row["domain"], None, go, f"{row['domain']} is no longer public.")


@bp.post("/api/ports")
@signed_in(admin=True)
def add_port():
    public_server_only()
    data = json_body()
    x, proto = picked_guest(data), text_field(data, "protocol").lower()
    if proto not in ("tcp", "udp"):
        raise ValueError("Pick TCP or UDP.")
    outside, inside = (
        nginx_manager.validate_port(data.get("external_port")),
        nginx_manager.validate_port(data.get("internal_port")),
    )
    if proto == "tcp" and outside in config.RESERVED_TCP_PORTS:
        raise ValueError(f"Port {outside} is used by this server itself. Pick another public port.")

    def go():
        with store.edit_json(config.MAPPINGS_FILE) as rows:
            if any(r["protocol"] == proto and int(r["external_port"]) == outside for r in rows):
                raise ValueError(f"{proto.upper()} port {outside} is already in use.")
            rows.append(
                {
                    "id": secrets.token_hex(8),
                    "guest": x["name"],
                    "machine": x["machine"],
                    "protocol": proto,
                    "external_port": outside,
                    "internal_port": inside,
                }
            )
        apply_public()

    return run_change(
        "Opened port",
        f"{proto.upper()} {outside} to {x['name']}:{inside}",
        None,
        go,
        f"{proto.upper()} port {outside} now leads to {x['name']}.",
    )


@bp.post("/api/ports/<rid>/delete")
@signed_in(admin=True)
def drop_port(rid):
    public_server_only()
    row = next((r for r in store.load_json(config.MAPPINGS_FILE, []) if r.get("id") == rid), None) or abort(404)

    def go():
        with store.edit_json(config.MAPPINGS_FILE) as rows:
            rows[:] = [r for r in rows if r.get("id") != rid]
        apply_public()

    return run_change(
        "Closed port",
        f"{row['protocol'].upper()} {row['external_port']}",
        None,
        go,
        f"Port {row['external_port']} is closed.",
    )


@bp.post("/api/apply")
@signed_in(admin=True)
def reapply():
    public_server_only()

    def go():
        apply_public()
        pve.recheck_sites()

    return run_change("Reapplied sites and ports", "", None, go, "Every site and port was applied again.")
