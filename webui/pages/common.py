"""Lookups, form fields and checks shared by the pages."""

import ipaddress
import re
from urllib.parse import urlsplit

from flask import abort, g, jsonify, request

import auth
import health
import pve
import store
from health import size
from pve import PveError, q


def visible():
    """Machines and guests as this person may see them."""
    views = pve.view()
    if g.user["admin"]:
        return views
    mine = store.grants(g.user["id"])
    out = {}
    for k, m in views.items():
        guests = {v: x for v, x in m["guests"].items() if (k, v) in mine}
        if guests:
            out[k] = {
                **m,
                "guests": guests,
                "storages": [],
                "disks": [],
                "node": {},
                "updates": None,
                "services": [],
                "tasks": [t for t in m["tasks"] if str(t.get("id")) in map(str, guests)],
                "running": [t for t in m["running"] if str(t.get("id")) in map(str, guests)],
            }
    return out


def get_guest(machine, vmid, level="view"):
    x = pve.guest(machine, vmid)
    if not x or not auth.may(g.user, machine, vmid):
        abort(404)
    if not auth.may(g.user, machine, vmid, level):
        abort(403, "You can look at this container but not change it.")
    return x, pve.machines[machine], pve.machines[machine].on_node(f"/{x['type']}/{x['vmid']}")


def get_machine(key):
    if key not in pve.machines:
        abort(404)
    return pve.machines[key]


def json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def text_field(data, key, limit=200):
    value = data.get(key, "")
    value = value if isinstance(value, str) else str(value)
    if len(value) > limit or any(ord(c) < 32 and c not in "\n\t" for c in value):
        raise ValueError(f"The value for {key} is not usable.")
    return value.strip()


def int_field(data, key, low, high, label, unit=""):
    try:
        n = int(str(data.get(key, "")).strip())
    except ValueError:
        raise ValueError(f"{label} must be a whole number.") from None
    if not low <= n <= high:
        raise ValueError(f"{label} must be between {low} and {high}{unit}.")
    return n


def audit(action, target="", ok=True, detail=""):
    store.audit(g.user["name"], auth.client_ip(), action, target, ok, detail)


def run_change(action, target, machine, fn, message):
    """Run one change, record it either way, and hand the browser the task to follow."""
    try:
        upid = fn()
    except (PveError, RuntimeError) as e:
        audit(action, target, False, str(e))
        if isinstance(e, PveError):
            raise
        raise PveError(str(e)) from None
    audit(action, target)
    pve.refresh()
    task = {"machine": machine, "upid": upid} if isinstance(upid, str) and upid.startswith("UPID:") else None
    return jsonify(message=message, task=task)


def require_name(data, name):
    if text_field(data, "confirm") != name:
        raise ValueError(f"Type {name} exactly to confirm.")


def guard_lifeline(x, data):
    """Losing this guest cuts the gateway off from home, so it cannot be undone from here."""
    if pve.is_lifeline(x):
        require_name(data, x["name"])


HOSTNAME = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)


def check_hostname(value):
    if not HOSTNAME.fullmatch(value) or len(value) > 100:
        raise ValueError("Use letters, numbers and dashes for the name, with no spaces.")
    return value


def check_address(data, x=None):
    """Read a DHCP or fixed address choice. Returns Proxmox's ip and gw values."""
    if text_field(data, "mode") == "dhcp":
        return "dhcp", None
    raw = text_field(data, "ip")
    try:
        face = ipaddress.IPv4Interface(raw if "/" in raw else raw + "/24")
    except ValueError:
        raise ValueError("Enter an address such as 192.168.1.70/24.") from None
    if face.network.prefixlen < 31 and face.ip in (face.network.network_address, face.network.broadcast_address):
        raise ValueError(f"{face.ip} is reserved by the network. Pick another address.")
    for other in pve.all_guests():
        if (
            other is not x
            and str(face.ip) in (other.get("ips") or [])
            and not (x and (other["machine"], other["vmid"]) == (x["machine"], x["vmid"]))
        ):
            raise ValueError(f"{face.ip} is already used by {other['name']}.")
    for m in pve.machines.values():
        if urlsplit(m.url).hostname == str(face.ip):
            raise ValueError(f"{face.ip} is the address of {m.node or m.key}.")
    gw = text_field(data, "gw")
    if gw:
        try:
            gw = ipaddress.IPv4Address(gw)
        except ValueError:
            raise ValueError("Enter the router's address, such as 192.168.1.1.") from None
        if gw not in face.network or gw == face.ip:
            raise ValueError(f"The router {gw} is not on the same network as {face.ip}.")
    return str(face), str(gw) if gw else None


def parse_net(value):
    return dict(p.split("=", 1) for p in (value or "").split(",") if "=" in p)


def storages(machine, content):
    """Storage on a machine that can hold this kind of content."""
    rows = pve.machines[machine].get(pve.machines[machine].on_node("/storage"), enabled=1) or []
    return [s for s in rows if content in (s.get("content") or "").split(",") and s.get("active")]


def pick_storage(machine, content, wanted):
    names = [s["storage"] for s in storages(machine, content)]
    if wanted not in names:
        raise ValueError("Pick a storage from the list.")
    return wanted


FRAMES = {"hour": "Last hour", "day": "Last day", "week": "Last week", "month": "Last month"}


def charts(points):
    def cores(p):
        return p.get("cpu") * 100 if p.get("cpu") is not None else None

    def share(a, b):
        return lambda p: 100 * p[a] / p[b] if p.get(a) is not None and p.get(b) else None

    mem = share("memused", "memtotal") if any(p.get("memtotal") for p in points or []) else share("mem", "maxmem")

    def rate(v):
        return size(v) + "/s" if v >= 1024**2 else f"{v / 1024:.0f} KB/s"

    def draw(*a, **kw):
        return health.chart(points, *a, width=400, height=180, **kw)

    return [
        ("Processor", draw([("Busy", "c1", cores)], fmt=lambda v: f"{v:.0f}%" if v >= 10 else f"{v:.1f}%")),
        ("Memory", draw([("In use", "c2", mem)], top=100)),
        ("Network", draw([("In", "c1", lambda p: p.get("netin")), ("Out", "c3", lambda p: p.get("netout"))], fmt=rate)),
    ]


def history(m, path):
    frame = request.args.get("time", "day")
    frame = frame if frame in FRAMES else "day"
    try:
        return frame, charts(m.get(f"{path}/rrddata", timeframe=frame))
    except PveError:
        return frame, []


def backup_files(keys):
    out = []
    for key in keys:
        m, view = pve.machines[key], pve.view()[key]
        for s in storages(key, "backup"):
            for b in m.get(m.on_node(f"/storage/{q(s['storage'])}/content"), content="backup", timeout=25):
                out.append(
                    {
                        **b,
                        "vmid": int(b.get("vmid") or 0),
                        "machine": key,
                        "storage": s["storage"],
                        "guest": view["guests"].get(int(b.get("vmid") or 0)),
                    }
                )
    return sorted(out, key=lambda b: -(b.get("ctime") or 0))


def save_notes(target, machine, path):
    # Notes often hold passwords, so the log only says that they changed.
    notes = text_field(json_body(), "notes", 8000)
    new = {"description": notes} if notes else {"delete": "description"}
    return run_change(
        "Changed notes",
        target,
        machine,
        lambda: pve.machines[machine].call("PUT", path + "/config", new),
        "Notes saved.",
    )
