"""Health, activity and running tasks."""

from flask import Blueprint, abort, g, jsonify, render_template, request

import auth
import health
import pve
import store
from auth import signed_in
from pages.common import get_machine, visible
from pve import q

bp = Blueprint("overview", __name__)


@bp.get("/")
@signed_in()
def health_page():
    views = visible()
    sites, ports = health.public_paths()

    def mine(r):
        return r["g"] and r["g"]["machine"] in views and r["g"]["vmid"] in views[r["g"]["machine"]]["guests"]

    if not g.user["admin"]:
        sites = [s for s in sites if mine(s)]
    everyone = [x for m in views.values() for x in m["guests"].values()]
    stores = sorted(
        (dict(s, machine=m["name"]) for m in views.values() for s in m["storages"] if s.get("maxdisk")),
        key=lambda s: -(s["disk"] / s["maxdisk"]),
    )
    return render_template(
        "health.html",
        page="health",
        views=views,
        sites=sites,
        stores=stores,
        guests=everyone,
        running=[x for x in everyone if x["status"] == "running"],
        problems=health.problems(views, sites, bool(g.user["admin"])),
        field_rows=health.field_rows,
    )


@bp.get("/activity")
@signed_in()
def activity():
    views = visible()
    tasks = sorted(
        (
            dict(t, machine=k, m=m, g=m["guests"].get(int(t["id"])) if str(t.get("id", "")).isdigit() else None)
            for k, m in views.items()
            for t in m["tasks"]
        ),
        key=lambda t: -t["starttime"],
    )
    return render_template(
        "activity.html",
        page="activity",
        tasks=tasks[:80],
        log=store.audit_rows(80, None if g.user["admin"] else g.user["name"]),
    )


def get_task(key, upid):
    m, parts = get_machine(key), upid.split(":")
    if len(parts) < 8 or parts[0] != "UPID":
        abort(404)
    if not g.user["admin"] and not (parts[6].isdigit() and auth.may(g.user, key, int(parts[6]))):
        abort(404)
    return m, m.on_node(f"/tasks/{q(upid)}")


@bp.get("/api/tasks/<key>/<path:upid>")
@signed_in()
def task(key, upid):
    m, path = get_task(key, upid)
    s = m.get(path + "/status")
    done = s.get("status") == "stopped"
    lines = [x.get("t", "") for x in m.get(path + "/log", limit=500) or []] if done or request.args.get("log") else []
    if done:
        pve.refresh()
    return jsonify(
        done=done,
        ok=health.task_ok({"status": s.get("exitstatus")}),
        result=s.get("exitstatus") or "",
        name=health.task_name(s.get("type")),
        log=lines[-400:],
    )
