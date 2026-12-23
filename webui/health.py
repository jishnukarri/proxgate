"""Turns readings into plain statements, and numbers into readable text."""

import re
import time
from html.parser import HTMLParser

import config
import pve
from store import load_json

GB, MB = 1024**3, 1024**2


def size(n):
    n = n or 0
    if n >= 1024 * GB:
        return f"{n / 1024 / GB:.1f} TB"
    if n >= 100 * GB:
        return f"{n / GB:.0f} GB"
    if n >= GB:
        return f"{n / GB:.1f} GB"
    return f"{n / MB:.0f} MB"


def pct(used, total):
    return round(100 * (used or 0) / total) if total else 0


def span(seconds):
    s = int(seconds or 0)
    for unit, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= unit:
            n = s // unit
            return f"{n} {name}{'' if n == 1 else 's'}"
    return "under a minute"


def ago(ts):
    if not ts:
        return "never"
    s = time.time() - ts
    return "just now" if s < 60 else span(s) + " ago"


def when(ts):
    if not ts:
        return ""
    t, now = time.localtime(ts), time.localtime()
    if t[:3] == now[:3]:
        return time.strftime("Today %H:%M", t)
    return time.strftime("%-d %b %H:%M" if t[0] == now[0] else "%-d %b %Y", t)


class _Words(HTMLParser):
    def __init__(self):
        super().__init__()
        self.out = []

    def handle_starttag(self, tag, attrs):
        if tag in ("br", "p", "div", "h1", "h2", "h3", "li"):
            self.out.append("\n")

    def handle_data(self, data):
        self.out.append(data)


def plain_notes(notes):
    """Notes as text. Install scripts leave web page code in them, which is dropped here."""
    if not re.search(r"</?(div|a|p|h\d|img|span|br)\b", notes or ""):
        return (notes or "").strip()
    words = _Words()
    words.feed(notes)
    words.close()
    return re.sub(r"\n\s*\n+", "\n\n", "".join(words.out)).strip()


TASKS = {
    "vzstart": "Start",
    "vzstop": "Force stop",
    "vzshutdown": "Shut down",
    "vzreboot": "Restart",
    "vzdump": "Back up",
    "vzcreate": "Create container",
    "vzdestroy": "Delete container",
    "vzrestore": "Restore container",
    "vzclone": "Copy container",
    "vzsnapshot": "Take snapshot",
    "vzrollback": "Go back to snapshot",
    "vzdelsnapshot": "Delete snapshot",
    "vncproxy": "Console",
    "vncshell": "Machine terminal",
    "termproxy": "Terminal",
    "aptupdate": "Check for updates",
    "download": "Download template",
    "imgdel": "Delete file",
    "startall": "Start all at boot",
    "stopall": "Stop all",
    "srvrestart": "Restart service",
    "qmstart": "Start",
    "qmstop": "Force stop",
    "qmshutdown": "Shut down",
    "qmreboot": "Restart",
    "qmcreate": "Create VM",
    "qmdestroy": "Delete VM",
    "qmsnapshot": "Take snapshot",
    "qmrollback": "Go back to snapshot",
    "qmclone": "Copy VM",
    "resize": "Grow disk",
    "vzresize": "Grow disk",
    "push_file": "Send file",
    "pull_file": "Fetch file",
}


def task_name(kind):
    return TASKS.get(kind, kind)


def task_ok(t):
    s = t.get("status")
    return s is None or s == "OK" or s.startswith("WARNINGS")


def public_paths():
    """(sites, ports), each joined to the guest it leads to."""
    out = []
    for path in (config.ROUTES_FILE, config.MAPPINGS_FILE):
        rows = []
        for r in load_json(path, []):
            g = pve.find_guest(r)
            rows.append({**r, "g": g, "ip": pve.first_ip(g), "state": pve.site_state(r.get("id"))})
        out.append(rows)
    return out


def problems(views, sites, everything=True):
    """Most serious first. Each has a level, what is wrong, what it means and where to act."""
    found = []

    def add(level, title, detail, url, act="Look into it", api=""):
        found.append({"level": level, "title": title, "detail": detail, "url": url, "act": act, "api": api})

    public = {}
    for s in sites:
        if s["g"]:
            public.setdefault((s["g"]["machine"], s["g"]["vmid"]), []).append(s["domain"])

    for m in views.values():
        key, name = m["key"], m["name"]
        if m["ok"] is False:
            add(
                "bad",
                f"{name} is not answering",
                f"Last reading {ago(m['seen'])}. Its containers may still be running." if m["seen"] else m["error"],
                f"/machines/{key}",
            )
        for g in m["guests"].values():
            url, sites_here = f"/guests/{key}/{g['vmid']}", public.get((key, g["vmid"]), [])
            if g["status"] != "running" and (g.get("onboot") or sites_here):
                add(
                    "bad",
                    f"{g['name']} is stopped",
                    f"{', '.join(sites_here)} cannot load." if sites_here else "It is set to run all the time.",
                    url,
                    "Open container",
                )
            if g["status"] == "running":
                mem, disk = pct(g["mem"], g["maxmem"]), pct(g["disk"], g["maxdisk"])
                if mem >= 90:
                    add(
                        "warn",
                        f"{g['name']} is short of memory",
                        f"Using {size(g['mem'])} of {size(g['maxmem'])}.",
                        url + "/settings",
                        "Change memory",
                    )
                if disk >= 85:
                    add(
                        "bad" if disk >= 95 else "warn",
                        f"{g['name']}'s disk is {disk}% full",
                        f"{size(g['maxdisk'] - g['disk'])} left.",
                        url + "/settings",
                        "Grow disk",
                    )
            if pve.is_lifeline(g) and g.get("onboot") is False:
                add(
                    "warn",
                    f"{g['name']} will not start after a restart",
                    "This page and every public site reach home through it. "
                    f"If {name} restarts, all of them go offline.",
                    url + "/settings",
                    "Turn on auto-start",
                    f"/api{url}/onboot",
                )
        if not everything:
            continue
        for s in m["storages"]:
            p = pct(s.get("disk"), s.get("maxdisk"))
            if s.get("status") != "available":
                add(
                    "bad",
                    f"{s['storage']} on {name} is unavailable",
                    "Backups and containers that use it will fail.",
                    "/storage",
                )
            elif p >= 80:
                add(
                    "bad" if p >= 92 else "warn",
                    f"{s['storage']} on {name} is {p}% full",
                    f"{size(s['maxdisk'] - s['disk'])} left.",
                    "/storage",
                    "See what uses it",
                )
        n = m["node"]
        if n and m["ok"]:
            if pct((n.get("memory") or {}).get("used"), (n.get("memory") or {}).get("total")) >= 90:
                add(
                    "warn",
                    f"{name} is short of memory",
                    f"{size(n['memory']['total'] - n['memory']['used'])} left for everything on it.",
                    f"/machines/{key}",
                )
            if (n.get("cpu") or 0) >= 0.9:
                add("warn", f"{name}'s processor is flat out", f"{n['cpu'] * 100:.0f}% busy.", f"/machines/{key}")
        for d in m["disks"]:
            if d.get("health") not in ("PASSED", "OK", "UNKNOWN", None):
                add(
                    "bad",
                    f"A disk in {name} is failing",
                    f"{d.get('model')} reports {d['health']}. Back up now and replace it.",
                    f"/machines/{key}",
                )
        failed = [
            t
            for t in m["tasks"]
            if not task_ok(t)
            and t.get("type") in ("vzdump", "vzstart", "qmstart", "startall")
            and time.time() - t["starttime"] < 86400
        ]
        if failed:
            t = failed[0]
            g = m["guests"].get(int(t["id"])) if str(t.get("id", "")).isdigit() else None
            add(
                "warn",
                f"{task_name(t['type'])} failed{' for ' + g['name'] if g else ''}",
                f"{when(t['starttime'])}: {t['status']}",
                "/activity",
                "Open activity",
            )
    if everything:
        for s in sites:
            if not s["g"]:
                add(
                    "bad",
                    f"{s['domain']} leads nowhere",
                    f"No container called {s['guest']} was found.",
                    "/sites",
                    "Open sites",
                )
            elif s["g"]["status"] == "running" and s["state"] and not s["state"][0]:
                add(
                    "bad",
                    f"{s['domain']} is not answering",
                    f"{s['g']['name']} is running, but nothing answers on port {s['port']}.",
                    "/sites",
                    "Open sites",
                )
        for m in views.values():
            for g in m["guests"].values():
                if (
                    (m["key"], g["vmid"]) in public
                    and g.get("onboot") is False
                    and g["status"] == "running"
                    and not pve.is_lifeline(g)
                ):
                    url = f"/guests/{m['key']}/{g['vmid']}"
                    add(
                        "note",
                        f"{g['name']} will not start after a restart",
                        f"{', '.join(public[(m['key'], g['vmid'])])} would stay down until someone starts it.",
                        url + "/settings",
                        "Turn on auto-start",
                        f"/api{url}/onboot",
                    )
        bare = [
            g for m in views.values() if m["backed"] is not None for v, g in m["guests"].items() if v not in m["backed"]
        ]
        if bare:
            total = sum(len(m["guests"]) for m in views.values())
            who = (
                "No container has a backup"
                if len(bare) == total
                else f"{bare[0]['name']} has no backup"
                if len(bare) == 1
                else f"{len(bare)} containers have no backup"
            )
            add(
                "warn",
                who,
                "If a disk fails, everything in them is gone."
                if len(bare) > 1
                else "If its disk fails, everything in it is gone.",
                "/backups",
                "Set up backups",
            )
    order = {"bad": 0, "warn": 1, "note": 2}
    return sorted(found, key=lambda p: order[p["level"]])


def field_rows(guests):
    """Split guests into rows so that area follows allowed memory as evenly as possible."""
    gs = sorted(guests, key=lambda g: (-(g["maxmem"] or 0), g["vmid"]))
    n = len(gs)
    if not n:
        return []
    count = max(1, min(n, 3 if n > 2 else n, 6) if n <= 12 else -(-n // 4))
    w = [max(g["maxmem"] or 0, GB) for g in gs]
    total = [0]
    for x in w:
        total.append(total[-1] + x)
    best = {(0, 0): (0, [])}
    for r in range(1, count + 1):
        for end in range(r, n + 1):
            options = [
                (max(best[(r - 1, s)][0], total[end] - total[s]), best[(r - 1, s)][1] + [s])
                for s in range(r - 1, end)
                if (r - 1, s) in best and end - s <= 4
            ]
            if options:
                best[(r, end)] = min(options, key=lambda o: o[0])
    cuts = list(range(0, n, 4)) if (count, n) not in best else best[count, n][1]
    return [
        {"grow": total[b] - total[a], "guests": [dict(g, grow=x) for g, x in zip(gs[a:b], w[a:b], strict=False)]}
        for a, b in zip(cuts, cuts[1:] + [n], strict=False)
    ]


def chart(points, series, top=None, fmt=lambda v: f"{v:.0f}%", width=720, height=190):
    """Line chart geometry for the template. series: [(label, css class, getter)]"""
    pts = [p for p in points or [] if p.get("time")]
    pts = pts[:: max(1, len(pts) // 240)]
    lines, peak = [], 0
    for label, css, get in series:
        vals = [(p["time"], get(p)) for p in pts]
        vals = [(t, v) for t, v in vals if v is not None]
        if len(vals) > 1:
            lines.append((label, css, vals))
            peak = max(peak, max(v for _, v in vals))
    if not lines:
        return None
    top = top or (peak * 1.15) or 1
    t0, t1 = min(v[0][0] for *_, v in lines), max(v[-1][0] for *_, v in lines)
    left, bottom, up = 62, 24, 8

    def x_at(t):
        return left + (width - left - 6) * (t - t0) / max(1, t1 - t0)

    def y_at(v):
        return up + (height - bottom - up) * (1 - min(v, top) / top)

    label_fmt = "%H:%M" if t1 - t0 < 90000 else "%-d %b"
    return {
        "w": width,
        "h": height,
        "left": left,
        "base": height - bottom,
        "grid": [(round(y_at(top * f), 1), fmt(top * f)) for f in (0, 0.5, 1)],
        "ticks": [
            (round(x_at(t0 + (t1 - t0) * f), 1), time.strftime(label_fmt, time.localtime(t0 + (t1 - t0) * f)), a)
            for f, a in ((0, "start"), (0.5, "middle"), (1, "end"))
        ],
        "lines": [
            {
                "label": label,
                "css": c,
                "now": fmt(v[-1][1]),
                "peak": fmt(max(x for _, x in v)),
                "d": "M" + "L".join(f"{x_at(t):.1f} {y_at(x):.1f}" for t, x in v),
                "area": f"M{x_at(v[0][0]):.1f} {height - bottom}L"
                + "L".join(f"{x_at(t):.1f} {y_at(x):.1f}" for t, x in v)
                + f"L{x_at(v[-1][0]):.1f} {height - bottom}Z",
            }
            for label, c, v in lines
        ],
    }
