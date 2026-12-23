"""A pretend Proxmox machine: remembers every change it is asked to make."""

import base64
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

GB = 1024**3


class Fake:
    def __init__(self, node, guests):
        self.node, self.guests, self.calls, self.down, self.typed = node, guests, [], False, []
        self.refuse = None
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def go(self):
                u = urlsplit(self.path)
                n = int(self.headers.get("Content-Length") or 0)
                data = {
                    k: v[0]
                    for k, v in parse_qs(self.rfile.read(n).decode() if n else u.query, keep_blank_values=True).items()
                }
                if fake.down:
                    self.close_connection = True
                    self.connection.close()
                    return
                if self.headers.get("Upgrade"):
                    return self.socket()
                path = unquote(u.path.removeprefix("/api2/json"))
                if "WRONG" in self.headers.get("Authorization", ""):
                    return self.reply(None, 401, "invalid token value!")
                if self.command != "GET":
                    fake.calls.append((self.command, path, data))
                    if fake.refuse:
                        return self.reply(None, 500, fake.refuse)
                out = fake.answer(self.command, path, data)
                self.reply(out, 200 if out is not None else 501)

            def reply(self, data, code=200, message=None):
                b = json.dumps({"data": data, **({"message": message} if message else {})}).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def socket(self):
                key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                self.send_response(101)
                for k, v in (
                    ("Upgrade", "websocket"),
                    ("Connection", "Upgrade"),
                    ("Sec-WebSocket-Protocol", "binary"),
                    ("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()),
                ):
                    self.send_header(k, v)
                self.end_headers()
                self.close_connection = True

                def put(b):
                    for i in range(0, len(b), 100):
                        part = b[i : i + 100]
                        self.connection.sendall(bytes([0x82, len(part)]) + part)

                while True:
                    h = self.rfile.read(2)
                    if len(h) < 2 or h[0] & 15 == 8:
                        return
                    size = h[1] & 127
                    if size == 126:
                        size = int.from_bytes(self.rfile.read(2), "big")
                    mask = self.rfile.read(4)
                    got = bytes(c ^ mask[i % 4] for i, c in enumerate(self.rfile.read(size))).decode()
                    fake.typed.append(got)
                    if got.startswith("root@pam:"):
                        put(b"OK")
                        put(b"login: ")
                    elif got.startswith("0:"):
                        put(got.split(":", 2)[2].encode())

            # http.server asks for these names.
            do_GET = do_POST = do_PUT = do_DELETE = go  # noqa: N815

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def upid(self, kind, vmid=""):
        return f"UPID:{self.node}:0001:0002:0003:{kind}:{vmid}:root@pam!t:"

    def answer(self, method, path, d):
        parts = path.strip("/").split("/")
        if method != "GET":
            vmid = next((int(p) for p in parts if p.isdigit()), d.get("vmid", ""))
            if parts[-1] == "termproxy":
                return {"port": 5900, "ticket": "T:1", "user": "root@pam"}
            if parts[-2:-1] == ["status"]:
                self.guests[vmid]["status"] = "running" if parts[-1] in ("start", "reboot") else "stopped"
            if parts[-1] == "config":
                return ""
            return self.upid("task", vmid)
        if path == "/cluster/resources":
            return [
                {"type": "node", "node": self.node, "maxcpu": 4, "maxmem": 16 * GB, "cpu": 0.1, "status": "online"},
                {
                    "type": "storage",
                    "storage": "big",
                    "maxdisk": 100 * GB,
                    "disk": 50 * GB,
                    "status": "available",
                    "content": "backup,rootdir,vztmpl",
                },
                *[
                    {
                        "type": "lxc",
                        "vmid": v,
                        "maxcpu": 1,
                        "maxmem": GB,
                        "mem": GB // 4,
                        "maxdisk": 8 * GB,
                        "disk": GB,
                        "cpu": 0,
                        "uptime": 60,
                        **g,
                    }
                    for v, g in self.guests.items()
                ],
            ]
        if path == "/cluster/nextid":
            return "200"
        if path == "/cluster/backup":
            return []
        if path == "/nodes":
            return [{"node": self.node}]
        last = parts[-1]
        if last == "lxc":
            return [{"vmid": v, **g} for v, g in self.guests.items()]
        if last == "qemu":
            return []
        if last == "status" and len(parts) == 3:
            return {
                "memory": {"used": GB, "total": 16 * GB},
                "rootfs": {"used": GB, "total": 50 * GB},
                "swap": {},
                "uptime": 99,
                "cpu": 0.1,
                "loadavg": ["0", "0", "0"],
            }
        if last == "status":
            return {"status": "stopped", "exitstatus": "OK", "type": "vzstart"}
        if last == "config":
            return {
                "hostname": "x",
                "digest": "abc",
                "description": "pw: hunter2 <script>alert(1)</script>",
                "cores": 1,
                "memory": 1024,
                "onboot": 0,
                "net0": "name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:00:11:22,ip=dhcp,type=veth",
                "rootfs": "big:1,size=8G",
            }
        if last == "interfaces":
            return [
                {"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}]},
                {"name": "eth0", "ip-addresses": [{"ip-address": f"10.0.{len(self.node)}.{int(parts[-2]) % 250}"}]},
            ]
        if last == "storage":
            return [{"storage": "big", "content": "backup,rootdir,vztmpl", "active": 1, "avail": 50 * GB}]
        if last == "content":
            rows = [
                {
                    "volid": "big:backup/vzdump-lxc-100-2026_12_01-00_00_00.tar.zst",
                    "content": "backup",
                    "vmid": 100,
                    "size": GB,
                    "ctime": 1764547200,
                    "format": "tar.zst",
                },
                {"volid": "big:subvol-100", "content": "rootdir", "vmid": 100, "size": GB},
                {"volid": "big:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst", "content": "vztmpl", "size": GB},
            ]
            return [r for r in rows if d.get("content") in (None, r["content"])]
        if last == "snapshot":
            return [
                {"name": "before", "snaptime": time.time() - 99, "description": "<script>alert(1)</script>"},
                {"name": "current"},
            ]
        if last == "services":
            return [{"service": "cron", "state": "running", "desc": "Cron"}]
        if last in ("tasks", "rrddata", "list", "update", "network", "aplinfo", "log"):
            return []
        return None
