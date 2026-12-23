"""Files and updates inside running containers."""

import posixpath

from flask import Blueprint, Response, abort, g, request

import files
import host
import updates
from auth import signed_in
from pages.common import audit, get_guest, int_field, json_body, run_change
from pve import PveError

bp = Blueprint("contents", __name__)


def not_reachable(m, x):
    """What the Files and Updates tabs show when the gateway cannot get inside, or None when it can."""
    if x["type"] != "lxc":
        return {"blocked": f"{x['name']} is a VM, so this has to be done by hand inside it."}
    if x["status"] != "running":
        return {"blocked": f"Start {x['name']} first."}
    if host.ready(m):
        return None
    if not g.user["admin"]:
        return {"blocked": f"An admin needs to connect {m.node} first."}
    return {"connect": True}


def file_view(m, x):
    """What the Files tab shows: a folder or one file."""
    path = files.clean(request.args.get("path", "/"))
    parts = [p for p in path.split("/") if p]
    data = {"path": path, "crumbs": [(p, "/" + "/".join(parts[: i + 1])) for i, p in enumerate(parts)]}
    data["info"] = files.info(m, x["vmid"], path)
    if data["info"]["folder"]:
        rows = files.listing(m, x["vmid"], path)
        data.update(rows=rows[: files.MAX_ROWS], hidden=max(0, len(rows) - files.MAX_ROWS))
    elif data["info"]["file"]:
        data["text"] = files.read_text(m, x["vmid"], path)
    return data


def running_container(machine, vmid):
    x, m, _ = get_guest(machine, vmid, "control")
    if x["type"] != "lxc" or x["status"] != "running":
        raise PveError(f"{x['name']} must be a running container.")
    if not host.ready(m):
        raise PveError(f"{m.node} is not connected yet. Connect it on its own page first.")
    return x, m


@bp.get("/guests/<machine>/<int:vmid>/download")
@signed_in()
def download(machine, vmid):
    x, m = running_container(machine, vmid)
    path = files.clean(request.args.get("path", ""))
    about = files.info(m, vmid, path)
    if path == "/" or not (about["folder"] or about["file"]):
        abort(400, "Only files and folders can be downloaded.")
    audit("Downloaded", f"{x['name']}: {path}")
    name = posixpath.basename(path) + (".tar.gz" if about["folder"] else "")
    # Always a download, never shown as a page: a file in a container must not run as part of this site.
    r = Response(files.stream(m, vmid, path, about["folder"]), mimetype="application/octet-stream")
    r.headers.set("Content-Disposition", "attachment", filename=name)
    if about["file"] and about["size"]:
        r.content_length = about["size"]
    return r


@bp.post("/api/guests/<machine>/<int:vmid>/upload")
@signed_in()
def upload(machine, vmid):
    request.max_content_length = files.UPLOAD_LIMIT
    x, m = running_container(machine, vmid)
    path = files.child(request.args.get("path", ""), request.args.get("name", ""))
    if request.content_length is None:
        raise ValueError("The browser did not say how big the file is.")
    when = "replace" if request.args.get("replace") else "new"
    return run_change(
        "Uploaded",
        f"{x['name']}: {path}",
        machine,
        lambda: files.write(m, vmid, path, request.stream, request.content_length, when),
        f"{posixpath.basename(path)} is in {x['name']}.",
    )


@bp.post("/api/guests/<machine>/<int:vmid>/files/<action>")
@signed_in()
def change_file(machine, vmid, action):
    request.max_content_length = files.EDIT_LIMIT * 3
    x, m = running_container(machine, vmid)
    data = json_body()
    path = files.clean(str(data.get("path", "")))
    name = str(data.get("name", ""))
    where = f"{x['name']}: {path}"
    if action == "folder":
        new = files.child(path, name)
        return run_change(
            "Made folder", f"{x['name']}: {new}", machine, lambda: files.make_folder(m, vmid, new), f"Made {name}."
        )
    if action == "rename":
        new = files.child(posixpath.dirname(path), name)
        return run_change(
            "Renamed", f"{where} to {name}", machine, lambda: files.move(m, vmid, path, new), f"Renamed to {name}."
        )
    if action == "delete":
        return run_change(
            "Deleted from", where, machine, lambda: files.delete(m, vmid, path), f"Deleted {posixpath.basename(path)}."
        )
    if action == "save":
        content = str(data.get("content", "")).replace("\r\n", "\n")
        if data.get("crlf"):
            content = content.replace("\n", "\r\n")
        content = content.encode()
        return run_change(
            "Edited",
            where,
            machine,
            lambda: files.write(m, vmid, path, content, len(content), int_field(data, "changed", 0, 2**40, "Time")),
            "Saved.",
        )
    abort(404)


@bp.post("/api/guests/<machine>/<int:vmid>/update")
@signed_in()
def update_guest(machine, vmid):
    x, m = running_container(machine, vmid)
    return run_change(
        "Updated", x["name"], machine, lambda: updates.start(m, vmid), f"Updating {x['name']}. The log appears below."
    )
