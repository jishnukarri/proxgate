"""Terminals, relayed between the browser and Proxmox."""

import contextlib
import re
import threading
import time
from urllib.parse import urlsplit

from flask import Blueprint, current_app, g, render_template, request, url_for
from flask_sock import Sock

import auth
import host
import pve
import store
from auth import signed_in
from pages.common import get_guest, get_machine
from pve import PveError

bp = Blueprint("terminals", __name__)
sock = Sock()


@bp.get("/machines/<key>/terminal")
@signed_in(admin=True)
def machine_terminal(key):
    signed = host.ready(get_machine(key))
    m = pve.view()[key]
    return render_template(
        "terminal.html",
        signed=signed,
        page="machines",
        title=m["name"],
        back=url_for("machines.machine", key=key),
        socket=f"/ws/machines/{key}",
        host=True,
    )


@bp.get("/guests/<machine>/<int:vmid>/terminal")
@signed_in()
def guest_terminal(machine, vmid):
    x, m, _ = get_guest(machine, vmid, "control")
    return render_template(
        "terminal.html",
        signed=x["type"] == "lxc" and host.ready(m),
        page="guests",
        title=x["name"],
        back=url_for("guests.guest", machine=machine, vmid=vmid),
        socket=f"/ws/guests/{machine}/{vmid}",
        host=False,
        off=x["status"] != "running",
        x=x,
    )


IDLE_LIMIT = 30 * 60


MAX_TERMINALS = 6


_open = {}


_open_lock = threading.Lock()


def same_origin():
    """Browsers do not apply the usual cross-site rules to WebSockets, so check by hand."""
    return urlsplit(request.headers.get("Origin", "")).netloc == request.host


def relay(ws, allowed, target, connect):
    user, ip = g.user, auth.client_ip()

    def say(line):
        ws.send(f"\r\n\x1b[1m{line}\x1b[0m\r\n".encode())

    with _open_lock:
        if _open.get(user["id"], 0) >= MAX_TERMINALS:
            return say(f"You already have {MAX_TERMINALS} terminals open. Close one first.")
        _open[user["id"]] = _open.get(user["id"], 0) + 1
    up = None
    try:
        try:
            up, first = connect()
        except (PveError, OSError, pve.websocket.WebSocketException) as e:
            store.audit(user["name"], ip, "Opened terminal", target, False, str(e))
            return say(str(e) if isinstance(e, PveError) else "Could not open the terminal. Try again.")
        store.audit(user["name"], ip, "Opened terminal", target)
        if first:
            ws.send(first)

        def pump():
            try:
                while True:
                    data = up.recv()
                    if not data:
                        break
                    ws.send(data.encode() if isinstance(data, str) else data)
            except Exception:
                pass
            finally:
                with contextlib.suppress(Exception):
                    ws.close()

        threading.Thread(target=pump, daemon=True).start()
        last_typed = last_check = time.time()
        while True:
            msg = ws.receive(timeout=20)
            now = time.time()
            if now - last_check > 15:
                # Blocking someone, or taking away access, ends their open terminals too.
                last_check = now
                if not auth.session_user() or not allowed():
                    say("Your access ended.")
                    break
            if msg is None:
                if now - last_typed > IDLE_LIMIT:
                    say("Closed after 30 minutes without typing.")
                    break
                up.send("2")
                continue
            if not isinstance(msg, str) or not msg:
                continue
            if msg[0] == "0":
                last_typed = now
                data = msg[1:]
                up.send(f"0:{len(data.encode())}:{data}")
            elif re.fullmatch(r"1\d{1,3}:\d{1,3}", msg):
                up.send(f"1:{msg[1:]}:")
    except Exception as e:
        if type(e).__name__ != "ConnectionClosed":
            current_app.logger.warning("Terminal ended: %s", type(e).__name__)
    finally:
        with _open_lock:
            _open[user["id"]] -= 1
        if up:
            with contextlib.suppress(Exception):
                up.close()


def open_shell(m, x=None):
    """Signed in when the machine is connected, otherwise Proxmox's own login prompt."""
    if (not x or x["type"] == "lxc") and host.ready(m):
        return host.Shell(m, x and x["vmid"]), b""
    return m.open_terminal(x)


@sock.route("/ws/guests/<machine>/<int:vmid>")
def ws_guest(ws, machine, vmid):
    g.user = auth.session_user()
    x = pve.guest(machine, vmid)
    if not g.user or not same_origin() or not x or not auth.may(g.user, machine, vmid, "control"):
        return
    uid = g.user["id"]
    relay(
        ws,
        lambda: auth.may(store.user(uid), machine, vmid, "control"),
        x["name"],
        lambda: open_shell(pve.machines[machine], x),
    )


@sock.route("/ws/machines/<key>")
def ws_machine(ws, key):
    g.user = auth.session_user()
    if not g.user or not same_origin() or not g.user["admin"] or key not in pve.machines:
        return
    if not auth.is_fresh():
        ws.send(b"code")
        return
    uid = g.user["id"]
    relay(
        ws,
        lambda: store.user(uid)["admin"],
        f"{pve.machines[key].node} (machine)",
        lambda: open_shell(pve.machines[key]),
    )
