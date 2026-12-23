"""Proxmox client and the shared, always-warm picture of every machine."""

import hashlib
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlsplit

import requests
import urllib3
import websocket

import config
import store

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

GB = 1024**3
FAST, DETAIL, SLOW = 8, 45, 900  # seconds between readings
IDLE_AFTER, IDLE_EVERY = 120, 60  # slow down when nobody is looking


class PveError(Exception):
    def __init__(self, message, offline=False):
        super().__init__(message)
        self.offline = offline


class _Pinned(requests.adapters.HTTPAdapter):
    def __init__(self, fingerprint):
        self.fingerprint = fingerprint
        super().__init__(pool_maxsize=16)

    def init_poolmanager(self, *a, **kw):
        if self.fingerprint:
            kw["assert_fingerprint"] = self.fingerprint
        super().init_poolmanager(*a, **kw)


def q(part):
    return quote(str(part), safe="")


class Machine:
    def __init__(self, key, url, token_id, token_secret, ref="", fingerprint=""):
        self.key, self.url, self.ref, self.fingerprint = key, url, ref, fingerprint
        self._auth = f"PVEAPIToken={token_id}={token_secret}"
        self._local = threading.local()
        self.node = ""

    def _session(self):
        if not hasattr(self._local, "s"):
            s = requests.Session()
            s.verify = False
            s.mount("https://", _Pinned(self.fingerprint))
            s.headers["Authorization"] = self._auth
            self._local.s = s
        return self._local.s

    def call(self, method, path, data=None, timeout=10):
        # Terminals stay usable in a read-only copy; opening one changes nothing by itself.
        if config.READ_ONLY and method != "GET" and not path.endswith("/termproxy"):
            raise PveError("This is a read-only test copy, so nothing was changed.")
        kw = {"params": data} if method in ("GET", "DELETE") else {"data": data}
        try:
            r = self._session().request(method, f"{self.url}/api2/json{path}", timeout=(4, timeout), **kw)
        except requests.RequestException:
            raise PveError(
                f"{self.node or urlsplit(self.url).hostname} is not answering. Check that it is on and connected.",
                offline=True,
            ) from None
        if not r.ok:
            raise PveError(self._explain(r))
        return r.json().get("data")

    def _explain(self, r):
        try:
            body = r.json()
            errors = body.get("errors")
            if errors:
                return "Proxmox refused: " + "; ".join(f"{k}: {str(v).strip()}" for k, v in errors.items())
            if body.get("message"):
                return "Proxmox refused: " + body["message"].strip()
        except ValueError:
            pass
        return f"Proxmox refused: {r.reason or r.status_code}"

    def get(self, path, timeout=10, **params):
        return self.call("GET", path, params or None, timeout)

    def on_node(self, path=""):
        if not self.node:
            raise PveError("This machine has not answered yet.", offline=True)
        return f"/nodes/{q(self.node)}{path}"

    # ---- terminals

    def open_terminal(self, guest=None):
        """Return a connected socket to a guest's console, or the machine's own shell."""
        base = self.on_node(f"/{guest['type']}/{guest['vmid']}" if guest else "")
        t = self.call("POST", f"{base}/termproxy")
        u = urlsplit(self.url)
        ws = websocket.create_connection(
            f"{'wss' if u.scheme == 'https' else 'ws'}://{u.netloc}/api2/json{base}/vncwebsocket?port={t['port']}&vncticket={q(t['ticket'])}",
            header=[f"Authorization: {self._auth}"],
            subprotocols=["binary"],
            timeout=10,
            sslopt={"cert_reqs": ssl.CERT_NONE},
        )
        if self.fingerprint:
            seen = hashlib.sha256(ws.sock.getpeercert(True)).hexdigest()
            if seen != self.fingerprint.replace(":", "").lower():
                ws.close()
                raise PveError("This machine's certificate does not match the saved one.")
        ws.send(f"{t['user']}:{t['ticket']}\n")
        first = ws.recv()
        first = first.encode() if isinstance(first, str) else first
        if not first.startswith(b"OK"):
            ws.close()
            raise PveError("Proxmox did not accept the terminal connection.")
        ws.settimeout(None)
        return ws, first[2:]


machines = {}
_view = {}  # key -> last good reading, kept when a machine stops answering
_lock = threading.Lock()
_wake = threading.Event()
_ready = threading.Event()
_last_look = 0.0
_sites = {}  # route id -> (answers, checked at)
_pool = ThreadPoolExecutor(16, thread_name_prefix="pve")


def default_ref(node, taken):
    letters = [c for c in node.upper() if c.isalnum()] or ["M"]
    for second in letters[1:] + list("123456789"):
        if letters[0] + second not in taken:
            return letters[0] + second
    return letters[0]


def _blank(m):
    return {
        "key": m.key,
        "ref": m.ref,
        "name": m.node or urlsplit(m.url).hostname,
        "ok": None,
        "error": "",
        "seen": 0,
        "node": {},
        "storages": [],
        "guests": {},
        "disks": [],
        "updates": None,
        "services": [],
        "tasks": [],
        "running": [],
        "detail_at": 0,
        "slow_at": 0,
        "backed": None,
    }


def guest_ips(m, g):
    if g["type"] == "lxc":
        faces = [f for f in m.get(m.on_node(f"/lxc/{g['vmid']}/interfaces"), timeout=6) or [] if f.get("name") != "lo"]
    else:
        got = m.get(m.on_node(f"/qemu/{g['vmid']}/agent/network-get-interfaces"), timeout=6) or {}
        faces = [f for f in got.get("result", []) if f.get("name") != "lo"]
    out = []
    for f in faces:
        # Skip bridges created inside the guest, such as Docker's.
        if re.match(r"(docker|br-|veth|tailscale|tun|wg)", f.get("name", "")):
            continue
        for a in f.get("ip-addresses") or []:
            ip = a.get("ip-address", "")
            if "." in ip and not ip.startswith("127."):
                out.append(ip)
    return out


def _try(fn, fallback):
    try:
        return fn()
    except PveError as e:
        if e.offline:
            raise
        return fallback


def _backed_up(m):
    """Newest backup per guest ID."""
    newest = {}
    for s in m.get(m.on_node("/storage"), enabled=1) or []:
        if "backup" in (s.get("content") or "").split(",") and s.get("active"):
            for b in m.get(m.on_node(f"/storage/{q(s['storage'])}/content"), content="backup", timeout=25):
                vmid = int(b.get("vmid") or 0)
                newest[vmid] = max(newest.get(vmid, 0), b.get("ctime") or 0)
    return newest


def _read(m):
    now = time.time()
    with _lock:
        old = _view.get(m.key) or _blank(m)
    new = dict(old)
    try:
        res = m.get("/cluster/resources", timeout=6)
        nodes = [r for r in res if r["type"] == "node"]
        if not nodes:
            raise PveError("No node reported.")
        m.node = nodes[0]["node"]
        new["name"] = m.node
        status = m.get(m.on_node("/status"), timeout=6)
        new["node"] = {
            **nodes[0],
            **{
                k: status.get(k)
                for k in ("memory", "swap", "rootfs", "loadavg", "cpuinfo", "pveversion", "uptime", "cpu", "wait")
            },
            "kernel": (status.get("current-kernel") or {}).get("release", ""),
        }
        new["storages"] = sorted((r for r in res if r["type"] == "storage"), key=lambda s: s["storage"])
        guests = {}
        for r in res:
            if r["type"] not in ("lxc", "qemu"):
                continue
            before = old["guests"].get(r["vmid"], {})
            guests[r["vmid"]] = {
                **{k: before.get(k) for k in ("ips", "onboot", "net")},
                **{
                    k: r.get(k)
                    for k in (
                        "vmid",
                        "type",
                        "status",
                        "cpu",
                        "maxcpu",
                        "mem",
                        "maxmem",
                        "disk",
                        "maxdisk",
                        "uptime",
                        "netin",
                        "netout",
                        "tags",
                        "lock",
                        "template",
                    )
                },
                "name": r.get("name") or str(r["vmid"]),
                "machine": m.key,
            }
        changed = {v: g["status"] for v, g in guests.items()} != {v: g["status"] for v, g in old["guests"].items()}
        if changed or now - old["detail_at"] > DETAIL:

            def detail(g):
                cfg = _try(lambda: m.get(m.on_node(f"/{g['type']}/{g['vmid']}/config"), timeout=6), {})
                g["onboot"] = bool(int(cfg.get("onboot") or 0))
                g["net"] = cfg.get("net0", "")
                g["ips"] = _try(lambda: guest_ips(m, g), g.get("ips") or []) if g["status"] == "running" else []

            list(_pool.map(detail, guests.values()))
            new["tasks"] = _try(lambda: m.get(m.on_node("/tasks"), limit=60), old["tasks"])
            new["detail_at"] = now
        new["running"] = _try(lambda: m.get(m.on_node("/tasks"), source="active", limit=20), [])
        new["guests"] = guests
        new.update(ok=True, error="", seen=now)
        if now - old["slow_at"] > SLOW:
            new["disks"] = _try(lambda: m.get(m.on_node("/disks/list"), timeout=25), old["disks"])
            new["updates"] = _try(lambda: m.get(m.on_node("/apt/update"), timeout=25), old["updates"])
            new["services"] = _try(lambda: m.get(m.on_node("/services"), timeout=25), old["services"])
            new["backed"] = _try(lambda: _backed_up(m), old["backed"])
            new["slow_at"] = now
    except PveError as e:
        new.update(ok=False, error=str(e))
    if not new["ref"]:
        new["ref"] = m.ref or default_ref(new["name"], {v["ref"] for k, v in _view.items() if k != m.key})
    with _lock:
        if machines.get(m.key) is m:  # not removed or changed while it was being read
            _view[m.key] = new


def _check_sites():
    def check(route):
        g = find_guest(route)
        ip = first_ip(g)
        up = False
        if ip:
            try:
                socket.create_connection((ip, int(route["port"])), 4).close()
                up = True
            except (OSError, ValueError):
                pass
        return route["id"], (up, time.time())

    fresh = dict(_pool.map(check, store.load_json(config.ROUTES_FILE, [])))
    _sites.clear()
    _sites.update(fresh)


def _loop():
    sites_at = 0
    readers = ThreadPoolExecutor(8, thread_name_prefix="read")
    while True:
        try:
            list(readers.map(_read, list(machines.values())))
            _ready.set()
            if time.time() - sites_at > 40:
                _check_sites()
                sites_at = time.time()
        except Exception as e:  # keep reading whatever happens; the page shows data age
            print(f"[ERROR] reading Proxmox: {type(e).__name__}: {e}", flush=True)
            _ready.set()
        idle = time.time() - _last_look > IDLE_AFTER
        _wake.wait(IDLE_EVERY if idle else FAST)
        _wake.clear()


def saved_machines():
    data = store.load_json(config.MACHINES_FILE, None)
    if data is None:
        raise RuntimeError(f"{config.MACHINES_FILE} is damaged. Repair it, or delete it to start with no machines.")
    return data


def _use(m):
    with _lock:
        machines[m.key] = m
        _view[m.key] = _blank(m)


def _check(settings):
    """Make sure the address and token work before they are saved."""
    m = Machine(**settings)
    nodes = m.get("/nodes")
    if not nodes:
        raise PveError(
            "That address answered, but showed no machine. "
            "Give the token full access: untick Privilege Separation when you make it."
        )
    m.node = nodes[0]["node"]
    m.get(m.on_node("/status"))
    return m


def save_machine(settings):
    """Add a machine, or change the one with the same key. Returns it once it has answered."""
    m = _check({**settings, "key": settings.get("key") or "new"})
    with store.edit_json(config.MACHINES_FILE) as data:
        if not settings.get("key"):
            # A number is never used twice, so a new machine cannot inherit what people could reach on an old one.
            m.key = f"prox{data['next']}"
            data["next"] += 1
        row = {**settings, "key": m.key}
        if any(r["url"] == row["url"] and r["key"] != m.key for r in data["machines"]):
            raise ValueError("That machine is already here.")
        at = next((i for i, r in enumerate(data["machines"]) if r["key"] == m.key), len(data["machines"]))
        data["machines"][at : at + 1] = [row]
    _use(m)
    _read(m)
    return m


def forget_machine(key):
    with store.edit_json(config.MACHINES_FILE) as data:
        data["machines"] = [r for r in data["machines"] if r["key"] != key]
    with _lock:
        machines.pop(key, None)
        _view.pop(key, None)


def start():
    if not config.MACHINES_FILE.exists():
        found = config.machines_from_env()
        store.save_json(
            config.MACHINES_FILE, {"next": 1 + max((int(s["key"][4:]) for s in found), default=0), "machines": found}
        )
    for s in saved_machines()["machines"]:
        _use(Machine(**s))
    threading.Thread(target=_loop, daemon=True, name="pve-loop").start()


def refresh():
    """Ask for a new reading now, after a change."""
    with _lock:
        for v in _view.values():
            v["detail_at"] = 0
            if v["slow_at"]:
                v["slow_at"] = min(v["slow_at"], time.time() - SLOW + 60)
    _wake.set()


def view():
    """Every machine's last reading. Never waits on a machine that is down."""
    global _last_look
    if time.time() - _last_look > IDLE_AFTER:
        _wake.set()
    _last_look = time.time()
    _ready.wait(12)
    with _lock:
        return {k: dict(v) for k, v in _view.items()}


def guest(machine, vmid):
    return (view().get(machine) or {}).get("guests", {}).get(int(vmid))


def all_guests():
    return [g for m in view().values() for g in m["guests"].values()]


def first_ip(g):
    return (g.get("ips") or [None])[0] if g else None


def find_guest(entry):
    """The guest a saved site or port leads to."""
    with _lock:
        everyone = [g for m in _view.values() for g in m["guests"].values()]
    return store.guest_for(entry, everyone)


def site_state(route_id):
    return _sites.get(route_id)


def recheck_sites():
    _check_sites()


def is_lifeline(g):
    """The guest that carries this server's own connection home."""
    return bool(g) and "tailscale" in g["name"].lower()
