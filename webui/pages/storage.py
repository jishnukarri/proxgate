"""Storage, backups and backup schedules."""

import contextlib
import re

from flask import Blueprint, abort, render_template

import pve
import store
from auth import signed_in
from pages.common import backup_files, get_machine, int_field, json_body, pick_storage, run_change, storages, text_field
from pve import PveError, q

bp = Blueprint("storage", __name__)


@bp.get("/storage")
@signed_in(admin=True)
def storage():
    return render_template("storage.html", page="storage", views=pve.view())


@bp.get("/storage/<key>/<name>")
@signed_in(admin=True)
def storage_one(key, name):
    m = get_machine(key)
    view = pve.view()[key]
    s = next((s for s in view["storages"] if s["storage"] == name), None) or abort(404)
    rows = sorted(m.get(m.on_node(f"/storage/{q(name)}/content"), timeout=25), key=lambda c: -(c.get("size") or 0))
    kinds = (s.get("content") or "").split(",")
    catalog = []
    if "vztmpl" in kinds:
        have = {r["volid"].rsplit("/", 1)[-1] for r in rows}
        with contextlib.suppress(PveError):
            catalog = [
                t
                for t in m.get(m.on_node("/aplinfo"), timeout=25)
                if t.get("section") == "system" and t["template"] not in have
            ]
    return render_template(
        "storage_one.html", page="storage", m=view, s=s, rows=rows, catalog=sorted(catalog, key=lambda t: t["template"])
    )


@bp.get("/backups")
@signed_in(admin=True)
def backups():
    files, plans, targets, offline = [], [], {}, []
    for key, m in pve.machines.items():
        try:
            files += backup_files([key])
            plans += [dict(p, machine=key) for p in m.get("/cluster/backup")]
            targets[key] = storages(key, "backup")
        except PveError as e:
            offline.append(str(e))
    files.sort(key=lambda b: -(b.get("ctime") or 0))
    views = pve.view()
    have = {(b["machine"], b["vmid"]) for b in files}
    missing = [x for x in pve.all_guests() if x["machine"] in targets and (x["machine"], x["vmid"]) not in have]
    return render_template(
        "backups.html",
        page="backups",
        files=files,
        plans=plans,
        targets=targets,
        offline=offline,
        views=views,
        missing=missing,
    )


def volume(m, storage_name, volid):
    if not volid.startswith(storage_name + ":"):
        abort(404)
    rows = m.get(m.on_node(f"/storage/{q(storage_name)}/content"), timeout=25)
    return next((r for r in rows if r["volid"] == volid), None) or abort(404)


@bp.post("/api/storage/<key>/<name>/delete")
@signed_in(admin=True, fresh=True)
def delete_file(key, name):
    m, volid = get_machine(key), text_field(json_body(), "volid", 400)
    row = volume(m, name, volid)
    if row.get("content") not in ("backup", "vztmpl", "iso"):
        raise ValueError("Disks that belong to a container are removed with the container.")
    if row.get("protected"):
        raise ValueError("This backup is protected in Proxmox. Remove the protection there first.")
    short = volid.rsplit("/", 1)[-1]
    return run_change(
        "Deleted file",
        short,
        key,
        lambda: m.call("DELETE", m.on_node(f"/storage/{q(name)}/content/{q(volid)}")),
        f"Deleting {short}.",
    )


@bp.post("/api/storage/<key>/<name>/template")
@signed_in(admin=True)
def get_template(key, name):
    m, template = get_machine(key), text_field(json_body(), "template")
    pick_storage(key, "vztmpl", name)
    if not re.fullmatch(r"[\w.+~-]+", template):
        raise ValueError("Pick a system from the list.")
    return run_change(
        "Downloaded template",
        template,
        key,
        lambda: m.call("POST", m.on_node("/aplinfo"), {"storage": name, "template": template}),
        f"Downloading {template}.",
    )


@bp.post("/api/backups/restore")
@signed_in(admin=True, fresh=True)
def restore():
    """Always restores as a new container, so nothing running is overwritten."""
    data = json_body()
    key, where, volid = text_field(data, "machine"), text_field(data, "storage"), text_field(data, "volid", 400)
    m = get_machine(key)
    row = volume(m, where, volid)
    if row.get("content") != "backup" or "lxc" not in (row.get("format", "") + volid + str(row.get("subtype", ""))):
        raise ValueError("Only container backups can be restored here.")
    new = int(m.get("/cluster/nextid"))
    store.drop_guest_grants(key, new)
    target = pick_storage(
        key, "rootdir", text_field(data, "target") or (storages(key, "rootdir") or [{"storage": ""}])[0]["storage"]
    )
    return run_change(
        "Restored backup",
        f"{volid.rsplit('/', 1)[-1]} as {new}",
        key,
        lambda: m.call(
            "POST",
            m.on_node("/lxc"),
            {"vmid": new, "ostemplate": volid, "restore": 1, "storage": target, "unique": 1},
            timeout=60,
        ),
        f"Restoring as new container {new}. The original is untouched. "
        "Both use the same address, so change one before you start it.",
    )


@bp.post("/api/schedules")
@signed_in(admin=True)
def add_schedule():
    data = json_body()
    key = text_field(data, "machine")
    m = get_machine(key)
    at, days = text_field(data, "at"), text_field(data, "days")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        raise ValueError("Pick a time.")
    if days not in ("daily", "sun", "mon,wed,fri"):
        raise ValueError("Pick which days.")
    new = {
        "all": 1,
        "enabled": 1,
        "mode": "snapshot",
        "compress": "zstd",
        "storage": pick_storage(key, "backup", text_field(data, "storage")),
        "schedule": at if days == "daily" else f"{days} {at}",
        "prune-backups": f"keep-last={int_field(data, 'keep', 1, 90, 'Backups to keep')}",
        "comment": "Set up in Proxmox Gateway",
    }
    return run_change(
        "Added backup schedule",
        m.node,
        key,
        lambda: m.call("POST", "/cluster/backup", new),
        f"Every container on {m.node} will be backed up.",
    )


@bp.post("/api/schedules/<key>/<job>/delete")
@signed_in(admin=True)
def drop_schedule(key, job):
    m = get_machine(key)
    return run_change(
        "Removed backup schedule",
        m.node,
        key,
        lambda: m.call("DELETE", f"/cluster/backup/{q(job)}"),
        "Schedule removed. Existing backups are kept.",
    )
