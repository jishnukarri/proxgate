"""Containers and VMs."""

import ipaddress
import re

from flask import Blueprint, abort, g, render_template, request

import auth
import health
import pve
import store
import updates
from auth import signed_in
from pages.common import (
    FRAMES,
    backup_files,
    check_address,
    check_hostname,
    get_guest,
    get_machine,
    guard_lifeline,
    history,
    int_field,
    json_body,
    parse_net,
    pick_storage,
    require_name,
    run_change,
    save_notes,
    storages,
    text_field,
    visible,
)
from pages.contents import file_view, not_reachable
from pve import PveError, q

bp = Blueprint("guests", __name__)


@bp.get("/guests")
@signed_in()
def guests():
    views = visible()
    rows = [dict(x, m=views[k]) for k in views for x in views[k]["guests"].values()]
    return render_template("guests.html", page="guests", rows=rows, views=views)


TABS = [
    ("", "Overview"),
    ("files", "Files"),
    ("updates", "Updates"),
    ("snapshots", "Snapshots"),
    ("backups", "Backups"),
    ("settings", "Settings"),
    ("activity", "Activity"),
]


@bp.get("/guests/<machine>/<int:vmid>")
@bp.get("/guests/<machine>/<int:vmid>/<tab>")
@signed_in()
def guest(machine, vmid, tab=""):
    x, m, path = get_guest(machine, vmid)
    can = auth.may(g.user, machine, vmid, "control")
    tabs = [t for t in TABS if (t[0] != "settings" or g.user["admin"]) and (t[0] not in ("files", "updates") or can)]
    if tab not in dict(tabs) or (tab == "" and request.path.endswith("/")):
        abort(404)
    data = {"page": "guests", "x": x, "m": pve.view()[machine], "tab": tab, "tabs": tabs, "can": can}
    sites, ports = health.public_paths()

    def is_x(r):
        return r["g"] and (r["g"]["machine"], r["g"]["vmid"]) == (machine, vmid)

    data.update(sites=[s for s in sites if is_x(s)], ports=[p for p in ports if is_x(p)])
    offline = ""
    try:
        if tab == "":
            data["frame"], data["charts"] = history(m, path)
            if g.user["admin"]:
                data["notes"] = m.get(path + "/config").get("description", "")
            data["frames"] = FRAMES
        elif tab == "files":
            data.update(not_reachable(m, x) or file_view(m, x))
        elif tab == "updates":
            data.update(not_reachable(m, x) or {"update": updates.last(m, vmid)})
        elif tab == "snapshots":
            snaps = [s for s in m.get(path + "/snapshot") if s["name"] != "current"]
            data["snaps"] = sorted(snaps, key=lambda s: -(s.get("snaptime") or 0))
        elif tab == "backups":
            data["backups"] = [b for b in backup_files([machine]) if b["vmid"] == vmid]
            data["targets"] = storages(machine, "backup")
        elif tab == "settings":
            cfg = m.get(path + "/config")
            data.update(
                cfg=cfg,
                net=parse_net(cfg.get("net0")),
                rootfs=cfg.get("rootfs") or cfg.get("scsi0") or "",
                mounts=[(k, v) for k, v in cfg.items() if re.fullmatch(r"mp\d+", k)],
                extra_nets=[k for k in cfg if re.fullmatch(r"net[1-9]\d*", k)],
            )
        else:
            data["tasks"] = m.get(m.on_node("/tasks"), vmid=vmid, limit=50)
    except PveError as e:
        offline = str(e)
    return render_template("guest.html", offline=offline, **data)


@bp.get("/guests/new")
@signed_in(admin=True)
def guest_new():
    key = request.args.get("machine") or next(
        (k for k, v in pve.view().items() if v["ok"]), next(iter(pve.machines), "")
    )
    m = get_machine(key)
    templates, disks, offline = [], [], ""
    try:
        for s in storages(key, "vztmpl"):
            templates += m.get(m.on_node(f"/storage/{q(s['storage'])}/content"), content="vztmpl")
        disks = storages(key, "rootdir")
        # Plain systems first, newest first; ready-made apps after them.
        templates.sort(key=lambda t: t["volid"], reverse=True)
        templates.sort(key=lambda t: "-standard" not in t["volid"])
    except PveError as e:
        offline = str(e)
    return render_template(
        "guest_new.html", page="guests", key=key, views=pve.view(), templates=templates, disks=disks, offline=offline
    )


POWER = {
    "start": ("Started", "Starting"),
    "shutdown": ("Shut down", "Shutting down"),
    "reboot": ("Restarted", "Restarting"),
    "stop": ("Forced off", "Forcing off"),
}


@bp.post("/api/guests/<machine>/<int:vmid>/power")
@signed_in()
def power(machine, vmid):
    x, m, path = get_guest(machine, vmid, "control")
    data = json_body()
    action = text_field(data, "action")
    if action not in POWER:
        raise ValueError("Unknown power action.")
    if action != "start":
        guard_lifeline(x, data)
    done, doing = POWER[action]
    return run_change(
        done, x["name"], machine, lambda: m.call("POST", f"{path}/status/{action}"), f"{doing} {x['name']}."
    )


SNAP = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,39}")


def snap_name(name):
    if not SNAP.fullmatch(name) or name == "current":
        raise ValueError("Start the snapshot name with a letter, then use letters, numbers, dashes or underscores.")
    return name


@bp.post("/api/guests/<machine>/<int:vmid>/snapshots")
@signed_in()
def snapshot(machine, vmid):
    x, m, path = get_guest(machine, vmid, "control")
    data = json_body()
    name = snap_name(text_field(data, "name"))
    return run_change(
        "Took snapshot",
        f"{x['name']}: {name}",
        machine,
        lambda: m.call("POST", path + "/snapshot", {"snapname": name, "description": text_field(data, "note")}),
        f"Taking snapshot {name}.",
    )


@bp.post("/api/guests/<machine>/<int:vmid>/snapshots/<name>/<action>")
@signed_in()
def snapshot_action(machine, vmid, name, action):
    x, m, path = get_guest(machine, vmid, "control")
    where = f"{path}/snapshot/{q(snap_name(name))}"
    if action == "rollback":
        guard_lifeline(x, json_body())
        return run_change(
            "Went back to snapshot",
            f"{x['name']}: {name}",
            machine,
            lambda: m.call("POST", where + "/rollback"),
            f"Taking {x['name']} back to {name}.",
        )
    if action == "delete":
        return run_change(
            "Deleted snapshot",
            f"{x['name']}: {name}",
            machine,
            lambda: m.call("DELETE", where),
            f"Deleting snapshot {name}.",
        )
    abort(404)


@bp.post("/api/guests/<machine>/<int:vmid>/backup")
@signed_in()
def backup_now(machine, vmid):
    x, m, _ = get_guest(machine, vmid, "control")
    where = pick_storage(machine, "backup", text_field(json_body(), "storage"))
    return run_change(
        "Backed up",
        x["name"],
        machine,
        lambda: m.call(
            "POST",
            m.on_node("/vzdump"),
            {
                "vmid": vmid,
                "storage": where,
                "mode": "snapshot",
                "compress": "zstd",
                "notes-template": "{{guestname}}, from Proxmox Gateway",
            },
        ),
        f"Backing up {x['name']} to {where}.",
    )


@bp.post("/api/guests/<machine>/<int:vmid>/resources")
@signed_in(admin=True)
def resources(machine, vmid):
    x, m, path = get_guest(machine, vmid, "control")
    data, node = json_body(), pve.view()[machine]["node"]
    new = {
        "cores": int_field(data, "cores", 1, node.get("maxcpu") or 512, "Cores"),
        "memory": int_field(data, "memory", 64, (node.get("maxmem") or 2**50) // health.MB, "Memory", " MB"),
        "onboot": int(bool(data.get("onboot"))),
    }
    if x["type"] == "lxc":
        new["swap"] = int_field(data, "swap", 0, 1048576, "Swap", " MB")
    return run_change(
        "Changed resources",
        x["name"],
        machine,
        lambda: m.call("PUT", path + "/config", new),
        f"Saved {x['name']}." + ("" if x["type"] == "lxc" else " Restart it to use the new settings."),
    )


@bp.post("/api/guests/<machine>/<int:vmid>/onboot")
@signed_in(admin=True)
def onboot(machine, vmid):
    x, m, path = get_guest(machine, vmid, "control")
    on = int(bool(json_body().get("onboot")))
    return run_change(
        "Turned on auto-start" if on else "Turned off auto-start",
        x["name"],
        machine,
        lambda: m.call("PUT", path + "/config", {"onboot": on}),
        f"{x['name']} will {'now' if on else 'no longer'} start with {m.node}.",
    )


@bp.post("/api/guests/<machine>/<int:vmid>/notes")
@signed_in(admin=True)
def guest_notes(machine, vmid):
    x, _, path = get_guest(machine, vmid, "control")
    return save_notes(x["name"], machine, path)


@bp.post("/api/guests/<machine>/<int:vmid>/disk")
@signed_in(admin=True)
def grow(machine, vmid):
    x, m, path = get_guest(machine, vmid, "control")
    if x["type"] != "lxc":
        raise ValueError("Growing a VM disk also needs changes inside the VM. Use Proxmox for this one.")
    add = int_field(json_body(), "grow", 1, 4096, "Extra space", " GB")
    return run_change(
        "Grew disk",
        f"{x['name']} by {add} GB",
        machine,
        lambda: m.call("PUT", path + "/resize", {"disk": "rootfs", "size": f"+{add}G"}, timeout=60),
        f"Adding {add} GB to {x['name']}.",
    )


@bp.post("/api/guests/<machine>/<int:vmid>/network")
@signed_in(admin=True)
def network(machine, vmid):
    x, m, path = get_guest(machine, vmid, "control")
    if x["type"] != "lxc":
        raise ValueError("A VM's address is set inside the VM.")
    data = json_body()
    guard_lifeline(x, data)
    ip, gw = check_address(data, x)
    cfg = m.get(path + "/config")
    net = parse_net(cfg.get("net0"))
    if not net:
        raise ValueError("This container has no first network card.")
    net["ip"] = ip
    net.pop("gw", None)
    if gw:
        net["gw"] = gw
    new = {"net0": ",".join(f"{k}={v}" for k, v in net.items()), "digest": cfg["digest"]}
    dns = text_field(data, "dns")
    if dns:
        try:
            new["nameserver"] = " ".join(str(ipaddress.ip_address(d)) for d in dns.replace(",", " ").split())
        except ValueError:
            raise ValueError("Enter DNS servers as addresses, such as 1.1.1.1.") from None
    elif cfg.get("nameserver"):
        new["delete"] = "nameserver"
    return run_change(
        "Changed address",
        f"{x['name']} to {ip}",
        machine,
        lambda: m.call("PUT", path + "/config", new),
        f"{x['name']} will use {'an automatic address' if ip == 'dhcp' else ip}. Its sites follow within a minute.",
    )


@bp.post("/api/guests/<machine>/<int:vmid>/clone")
@signed_in(admin=True)
def clone(machine, vmid):
    x, m, path = get_guest(machine, vmid, "control")
    name = check_hostname(text_field(json_body(), "name"))
    new = int(m.get("/cluster/nextid"))
    store.drop_guest_grants(machine, new)
    return run_change(
        "Copied",
        f"{x['name']} to {name}",
        machine,
        lambda: m.call(
            "POST",
            path + "/clone",
            {"newid": new, ("hostname" if x["type"] == "lxc" else "name"): name, "full": 1},
            timeout=60,
        ),
        f"Copying {x['name']} to {name} as {new}. Change its address before you start it.",
    )


@bp.post("/api/guests/<machine>/<int:vmid>/delete")
@signed_in(admin=True, fresh=True)
def delete(machine, vmid):
    x, m, path = get_guest(machine, vmid, "control")
    require_name(json_body(), x["name"])
    if x["status"] == "running":
        raise ValueError(f"Shut {x['name']} down first.")
    sites, ports = health.public_paths()
    used = [
        r.get("domain") or f"port {r['external_port']}"
        for r in sites + ports
        if r["g"] and (r["g"]["machine"], r["g"]["vmid"]) == (machine, vmid)
    ]
    if used:
        raise ValueError(f"{', '.join(used)} still leads here. Remove it under Sites and ports first.")
    answer = run_change(
        "Deleted",
        x["name"],
        machine,
        lambda: m.call("DELETE", path, {"purge": 1}),
        f"Deleting {x['name']}. Its backups are kept.",
    )
    store.drop_guest_grants(machine, vmid)
    return answer


@bp.post("/api/guests")
@signed_in(admin=True)
def create():
    data = json_body()
    key = text_field(data, "machine")
    m = get_machine(key)
    name = check_hostname(text_field(data, "name"))
    template = text_field(data, "template")
    if not re.fullmatch(r"[\w.-]+:vztmpl/[\w.+~-]+", template):
        raise ValueError("Pick a system to install.")
    password, ssh = data.get("password") or "", text_field(data, "ssh", 4000)
    if not isinstance(password, str) or (password and not 8 <= len(password) <= 128):
        raise ValueError("Use 8 to 128 characters for the root password.")
    if not password and not ssh:
        raise ValueError("Set a root password or an SSH key, or you will not be able to sign in to it.")
    if ssh and not all(re.match(r"(ssh-|ecdsa-|sk-)", line) for line in ssh.splitlines() if line.strip()):
        raise ValueError("That does not look like an SSH public key. It should start with ssh-ed25519 or ssh-rsa.")
    ip, gw = check_address(data)
    target = pick_storage(key, "rootdir", text_field(data, "storage"))
    disk = int_field(data, "disk", 1, 4096, "Disk", " GB")
    new = {
        "hostname": name,
        "ostemplate": template,
        "unprivileged": 1,
        "features": "nesting=1",
        "rootfs": f"{target}:{disk}",
        "cores": int_field(data, "cores", 1, 128, "Cores"),
        "memory": int_field(data, "memory", 64, 1048576, "Memory", " MB"),
        "swap": 512,
        "net0": f"name=eth0,bridge=vmbr0,firewall=1,ip={ip}" + (f",gw={gw}" if gw else ""),
        "onboot": int(bool(data.get("onboot"))),
        "start": int(bool(data.get("start"))),
    }
    if password:
        new["password"] = password
    if ssh:
        new["ssh-public-keys"] = ssh
    new["vmid"] = int(m.get("/cluster/nextid"))
    store.drop_guest_grants(key, new["vmid"])
    return run_change(
        "Created",
        f"{name} on {m.node}",
        key,
        lambda: m.call("POST", m.on_node("/lxc"), new, timeout=60),
        f"Creating {name} as {new['vmid']}.",
    )
