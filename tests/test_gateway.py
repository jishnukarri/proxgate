"""Run with: python -m pytest tests"""

import json
import re
import threading
import time

import pytest

import app as gw
import auth
import config
import health
import iptables_manager
import nginx_manager
import pve
import store
from conftest import A, B

PW = "correct horse battery staple"


@pytest.fixture(scope="module", autouse=True)
def world():
    # Nothing here may touch this computer's own Nginx or firewall.
    nginx_manager.nginx = lambda *a: None
    iptables_manager.rebuild = lambda: []
    pve.view()
    yield


@pytest.fixture(autouse=True)
def clean():
    with store.db() as c:
        c.execute("DELETE FROM fails")
        c.execute("UPDATE users SET totp_last=0")
    A.calls.clear(), B.calls.clear(), A.typed.clear()
    A.refuse = None


def code(name, step=0):
    row = store.user_named(name)
    with store.db() as c:
        c.execute("UPDATE users SET totp_last=0 WHERE id=?", (row["id"],))
    return auth.totp_at(row["totp"], int(time.time()) // 30 + step)


def token(c):
    with c.session_transaction() as s:
        return s.get("csrf", "")


def form(c, url, **data):
    c.get(url)
    return c.post(url, data={"csrf": token(c), **data})


def person(name, admin=False, grants=None, fresh=True):
    row = store.user_named(name)
    uid = row["id"] if row else store.add_user(name, PW, auth.new_totp_secret(), admin)
    store.update(uid, totp_ok=1, active=1)
    store.set_grants(uid, grants or {})
    c = gw.app.test_client()
    now = int(time.time())
    with c.session_transaction() as s:
        s.update(uid=uid, epoch=store.user(uid)["epoch"], at=now, fresh=now if fresh else 0, csrf="tok")
    c.api = lambda url, **d: c.post(url, json=d, headers={"X-CSRF": "tok"})
    return c


@pytest.fixture
def admin():
    return person("boss", True)


@pytest.fixture
def member():
    return person("sam", grants={("prox1", 100): "control", ("prox2", 100): "view"})


# ---- signing in


def test_first_account_and_two_step_login():
    with store.db() as db:
        db.execute("DELETE FROM users")
    c = gw.app.test_client()
    assert c.get("/login").location == "/setup"
    assert "not the current gateway password" in form(c, "/setup", current="wrong", name="owner", password=PW).text
    assert "at least 12" in form(c, "/setup", current="the old shared one", name="owner", password="short").text
    assert form(c, "/setup", current="the old shared one", name="owner", password=PW).location == "/login/authenticator"
    assert c.get("/").location == "/login", "a password alone must not sign anyone in"
    page = c.get("/login/authenticator").text
    assert "data:image/svg" in page
    codes = re.findall(r"<li>([0-9a-f]{6}-[0-9a-f]{6})</li>", form(c, "/login/authenticator", code=code("owner")).text)
    assert len(codes) == 8 and c.get("/").status_code == 200
    assert gw.app.test_client().get("/setup").location == "/login", "set-up must close after the first account"

    c = gw.app.test_client()
    assert "do not match" in form(c, "/login", name="owner", password="wrong").text
    assert form(c, "/login", name="OWNER", password=PW).location == "/login/code"
    assert c.get("/").location == "/login"
    assert "did not work" in form(c, "/login/code", code="000000").text
    good = code("owner")
    assert form(c, "/login/code", code=good).location == "/"
    d = gw.app.test_client()
    form(d, "/login", name="owner", password=PW)
    assert "did not work" in form(d, "/login/code", code=good).text, "a code must work only once"
    assert form(d, "/login/code", code=codes[0]).location == "/"
    e = gw.app.test_client()
    form(e, "/login", name="owner", password=PW)
    assert "did not work" in form(e, "/login/code", code=codes[0]).text, "a recovery code must work only once"


def test_too_many_wrong_passwords_are_stopped():
    c = gw.app.test_client()
    for _ in range(store.MAX_FAILS):
        form(c, "/login", name="owner", password="wrong")
    assert "Too many tries" in form(c, "/login", name="owner", password=PW).text


def test_known_totp_values():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238 test key
    assert auth.totp_at(secret, 59 // 30) == "287082" and auth.totp_at(secret, 1111111109 // 30) == "081804"


def test_sessions_end(admin):
    with admin.session_transaction() as s:
        s["at"] = int(time.time()) - auth.SESSION_LIFE - 1
    assert admin.get("/").location == "/login"
    sam = person("sam")
    assert sam.get("/").status_code == 200
    store.set_active(store.user_named("sam")["id"], False)
    assert sam.get("/").location == "/login"


# ---- every address is guarded


def test_every_route_needs_sign_in_and_token(admin):
    public = {"static", "signin.login", "signin.setup", "signin.code", "signin.enrol", "signin.invite"}
    for rule in gw.app.url_map.iter_rules():
        if rule.endpoint in public or rule.websocket or rule.rule.startswith("/ws/"):
            continue
        url = re.sub(r"<(?:[^:>]+:)?[^>]+>", "1", rule.rule)
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            r = gw.app.test_client().open(url, method=method)
            assert r.status_code in (301, 302, 401), (method, url, r.status_code)
            assert getattr(gw.app.view_functions[rule.endpoint], "guarded", False), url
            if method == "POST":
                assert admin.post(url, json={}).status_code == 400, f"{url} accepted a request without its token"


def test_member_sees_and_does_only_what_was_given(member):
    home = member.get("/").text + member.get("/guests").text + member.get("/activity").text
    assert "photos" in home and "films" in home and "secret" not in home and "tailscale" not in home
    for url in ("/machines", "/storage", "/sites", "/backups", "/people", "/guests/new", "/machines/prox1/terminal"):
        assert member.get(url).status_code == 403, url
    for url in ("/guests/prox1/101", "/guests/prox1/101/terminal", "/guests/prox1/100/settings"):
        assert member.get(url).status_code == 404, url
    assert member.get("/guests/prox2/100").status_code == 200
    assert member.get("/guests/prox2/100/terminal").status_code == 403
    assert member.api("/api/guests/prox1/101/power", action="stop").status_code == 404
    assert member.api("/api/guests/prox2/100/power", action="stop").status_code == 403
    assert member.api("/api/guests/prox1/100/resources", cores=4, memory=99, swap=0).status_code == 403
    assert member.api("/api/guests/prox1/100/delete", confirm="photos").status_code == 403
    assert member.api("/api/people/invite", name="friend").status_code == 403
    assert member.get("/api/tasks/prox1/" + A.upid("vzstart", 101)).status_code == 404
    assert not A.calls and not B.calls
    assert member.api("/api/guests/prox1/100/power", action="reboot").status_code == 200
    assert A.calls == [("POST", "/nodes/alpha/lxc/100/status/reboot", {})]


def test_nothing_secret_or_unescaped_reaches_the_browser(admin):
    pages = [
        "/",
        "/machines/prox1",
        "/guests",
        "/guests/prox1/100",
        "/guests/prox1/100/settings",
        "/guests/prox1/100/snapshots",
        "/people",
        "/backups",
        "/storage/prox1/big",
        "/guests/new",
        "/sites",
    ]
    for p in pages:
        r = admin.get(p)
        assert r.status_code == 200, p
        assert "TOPSECRET" not in r.text and "<script>alert" not in r.text, p
        assert "script-src 'self'" in r.headers["Content-Security-Policy"] and r.headers["Cache-Control"] == "no-store"
        assert not re.search(r"<script(?![^>]*src=)|\son[a-z]+=", r.text), (
            f"{p} has an inline script the browser would refuse"
        )


# ---- actions send the right thing


def test_container_actions(admin):
    g = "/api/guests/prox1/100"
    assert admin.api(g + "/resources", cores=2, memory=2048, swap=0, onboot="on").status_code == 200
    assert A.calls[-1] == (
        "PUT",
        "/nodes/alpha/lxc/100/config",
        {"cores": "2", "memory": "2048", "onboot": "1", "swap": "0"},
    )
    assert admin.api(g + "/network", mode="static", ip="10.0.5.77", gw="10.0.5.1").status_code == 200
    net = dict(p.split("=") for p in A.calls[-1][2]["net0"].split(","))
    assert net["ip"] == "10.0.5.77/24" and net["gw"] == "10.0.5.1" and net["hwaddr"] == "AA:BB:CC:00:11:22"
    for bad in (
        {"ip": "10.0.5.101"},
        {"ip": "nonsense"},
        {"ip": "10.0.5.0/24"},
        {"ip": "10.0.5.9/24,hwaddr=x"},
        {"ip": "10.0.5.9", "gw": "10.9.9.1"},
    ):
        n = len(A.calls)
        assert admin.api(g + "/network", mode="static", **bad).status_code == 400 and len(A.calls) == n, bad
    assert admin.api(g + "/snapshots", name="before-update", note="hi").status_code == 200
    assert admin.api(g + "/snapshots", name="../../x").status_code == 400
    assert admin.api(g + "/backup", storage="big").status_code == 200 and A.calls[-1][1] == "/nodes/alpha/vzdump"
    assert admin.api(g + "/backup", storage="elsewhere").status_code == 400
    assert admin.api(g + "/disk", grow=5).status_code == 200 and A.calls[-1][2] == {"disk": "rootfs", "size": "+5G"}
    assert admin.api(g + "/power", action="explode").status_code == 400
    A.refuse = "storage is full"
    r = admin.api(g + "/snapshots", name="again")
    assert r.status_code == 409 and "storage is full" in r.json["error"]


def test_notes_are_for_admins(admin, member):
    page = admin.get("/guests/prox1/100").text
    assert "hunter2" in page and "<script>alert" not in page and "hunter2" in admin.get("/machines/prox1").text
    assert "hunter2" not in member.get("/guests/prox1/100").text
    assert member.api("/api/guests/prox1/100/notes", notes="x").status_code == 403
    assert admin.api("/api/guests/prox1/100/notes", notes="user: a\npass: s3cret").status_code == 200
    assert A.calls[-1][1:] == ("/nodes/alpha/lxc/100/config", {"description": "user: a\npass: s3cret"})
    assert "s3cret" not in json.dumps([dict(r) for r in store.audit_rows()])
    assert admin.api("/api/guests/prox1/100/notes", notes="").status_code == 200 and A.calls[-1][2] == {
        "delete": "description"
    }
    assert (
        admin.api("/api/machines/prox1/notes", notes="hi").status_code == 200
        and A.calls[-1][1] == "/nodes/alpha/config"
    )
    assert health.plain_notes("<div align='center'><h2>Jellyfin</h2><p>Hi &amp; bye</p></div>") == "Jellyfin\nHi & bye"
    assert health.plain_notes("a < b\nroot: x") == "a < b\nroot: x"


def test_create_and_restore(admin):
    new = {
        "machine": "prox1",
        "name": "photos2",
        "template": "big:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst",
        "storage": "big",
        "cores": 1,
        "memory": 512,
        "disk": 8,
        "mode": "dhcp",
        "password": "longenough",
    }
    assert admin.api("/api/guests", **new).status_code == 200
    sent = A.calls[-1][2]
    assert sent["vmid"] == "200" and sent["rootfs"] == "big:8" and sent["unprivileged"] == "1" and sent["start"] == "0"
    assert "longenough" not in json.dumps([dict(r) for r in store.audit_rows()]), "passwords must not be logged"
    for bad in ({"name": "a b"}, {"template": "/etc/passwd"}, {"storage": "nope"}, {"password": ""}, {"cores": "two"}):
        assert admin.api("/api/guests", **{**new, **bad}).status_code == 400, bad
    vol = "big:backup/vzdump-lxc-100-2026_12_01-00_00_00.tar.zst"
    assert admin.api("/api/backups/restore", machine="prox1", storage="big", volid=vol).status_code == 200
    assert A.calls[-1][2]["vmid"] == "200", "a restore must never overwrite an existing container"
    assert admin.api("/api/storage/prox1/big/delete", volid="big:subvol-100").status_code == 400, (
        "a container's disk must not be deletable as a file"
    )
    assert admin.api("/api/storage/prox1/big/delete", volid=vol).status_code == 200


def test_dangerous_actions_need_name_and_new_code(admin):
    assert admin.api("/api/guests/prox1/106/delete", confirm="wrong").status_code == 400
    assert admin.api("/api/guests/prox1/101/delete", confirm="secret").status_code == 400, (
        "running containers must be shut down first"
    )
    assert admin.api("/api/guests/prox1/105/power", action="stop").status_code == 400, (
        "the link home needs its name typed"
    )
    assert admin.api("/api/machines/prox1/power", action="reboot", confirm="beta").status_code == 400
    assert not A.calls
    stale = person("boss", True, fresh=False)
    r = stale.api("/api/guests/prox1/106/delete", confirm="old")
    assert r.status_code == 403 and r.json["need_code"] and not A.calls
    assert stale.api("/api/confirm", code="000000").status_code == 400
    assert stale.api("/api/confirm", code=code("boss")).status_code == 200
    store.set_grants(store.user_named("sam")["id"], {("prox1", 106): "control"})
    assert stale.api("/api/guests/prox1/106/delete", confirm="old").status_code == 200
    assert A.calls[-1] == ("DELETE", "/nodes/alpha/lxc/106", {"purge": "1"})
    assert not store.grants(store.user_named("sam")["id"]), "access must not pass to whatever reuses the ID"


# ---- sites and ports


def test_sites_and_ports(admin):
    def add(**d):
        return admin.api("/api/sites", **{"domain": "a.example.com", "guest": "prox2/100", "port": 80, **d})

    assert add().status_code == 200
    row = store.load_json(config.ROUTES_FILE, [])[0]
    assert (row["guest"], row["machine"], row["port"]) == ("films", "prox2", 80)
    for bad in (
        {},
        {"domain": "x; }"},
        {"domain": "b.example.com", "port": 0},
        {"domain": "b.example.com", "guest": "prox9/1"},
        {"domain": "localhost"},
    ):
        assert add(**bad).status_code == 400, bad
    keep = nginx_manager.nginx

    def broken(*a):
        raise RuntimeError("nginx says no")

    nginx_manager.nginx = broken
    assert add(domain="c.example.com").status_code == 409
    nginx_manager.nginx = keep
    assert len(store.load_json(config.ROUTES_FILE, [])) == 1, "a site Nginx refused must not stay saved"

    def port(n, proto="tcp"):
        return admin.api("/api/ports", guest="prox1/100", protocol=proto, external_port=n, internal_port=80)

    assert [port(n).status_code for n in (22, 80, 443, 5000)] == [400] * 4
    assert port(25565).status_code == 200 and port(25565).status_code == 400 and port(25565, "udp").status_code == 200
    assert (
        admin.api(f"/api/sites/{row['id']}/delete").status_code == 200 and store.load_json(config.ROUTES_FILE, []) == []
    )


def test_nginx_never_shows_the_wrong_site():
    routes = [
        {"id": "1", "domain": "up.example.com", "guest": "photos", "port": 80},
        {"id": "2", "domain": "down.example.com", "guest": "gone", "port": 80},
    ]
    text, active = nginx_manager.render(routes, [{"name": "photos", "machine": "prox1", "ip": "10.0.0.5"}])
    assert [a["domain"] for a in active] == ["up.example.com"]
    assert text.index("default_server") < text.index("up.example.com"), "unknown names need their own answer"
    down = text[text.rindex("down.example.com") :]
    assert "return 503" in down and "proxy_pass" not in down
    up = text[text.rindex("server_name up.example.com") : text.index("down.example.com")]
    assert "client_max_body_size 50000m;" in up and "proxy_request_buffering off;" in up, "photo uploads must fit"
    twin = [
        {"name": "web", "machine": "prox1", "ip": "10.0.0.1"},
        {"name": "web", "machine": "prox2", "ip": "10.0.0.2"},
    ]
    assert store.guest_for({"guest": "web", "machine": "prox2"}, twin)["ip"] == "10.0.0.2"


# ---- a machine that stops answering


def test_silent_machine_keeps_its_containers(admin):
    B.down = True
    try:
        pve._read(pve.machines["prox2"])
        t = time.time()
        page = admin.get("/")
        assert time.time() - t < 2 and "beta is not answering" in page.text and "films" in page.text
        r = admin.api("/api/guests/prox2/100/power", action="reboot")
        assert r.status_code == 503 and "not answering" in r.json["error"]
        assert admin.get("/guests/prox2/100/settings").status_code == 200 and admin.get("/backups").status_code == 200
    finally:
        B.down = False
    pve._read(pve.machines["prox2"])
    assert pve.view()["prox2"]["ok"]


# ---- people


def test_invites_and_last_admin(admin):
    link = admin.api("/api/people/invite", name="newbie").json["link"]
    path = "/invite/" + link.rsplit("/", 1)[1]
    c = gw.app.test_client()
    assert form(c, path, password=PW).location == "/login/authenticator"
    assert c.get(path).status_code == 404, "an invitation must work once"
    assert not store.user_named("newbie")["admin"]
    uid = store.user_named("newbie")["id"]
    assert (
        admin.api(
            f"/api/people/{uid}/access",
            **{"access:prox1:100": "view", "access:prox1:101": "none", "access:prox1:999": "control"},
        ).status_code
        == 200
    )
    assert store.grants(uid) == {("prox1", 100): "view"}
    me = store.user_named("boss")["id"]
    assert admin.api(f"/api/people/{me}/remove", confirm="boss").status_code == 400
    with store.db() as c:
        c.execute("UPDATE users SET admin=0 WHERE name='owner'")
    with pytest.raises(ValueError):
        store.remove_user(me)


# ---- terminals, over a real server


@pytest.fixture(scope="module")
def server():
    from werkzeug.serving import make_server

    s = make_server("127.0.0.1", 0, gw.app, threaded=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{s.server_port}"
    s.shutdown()


def dial(host, path, who, origin=None):
    import websocket

    cookie = who.get_cookie("gateway").value if who else ""
    return websocket.create_connection(
        f"ws://{host}{path}", cookie=f"gateway={cookie}", origin=origin or f"http://{host}", timeout=5
    )


def silent(ws):
    import websocket

    try:
        return not ws.recv()
    except (websocket.WebSocketConnectionClosedException, ConnectionError):
        return True


def test_terminals(server, member, admin):
    ws = dial(server, "/ws/guests/prox1/100", member)
    assert ws.recv() == b"login: "
    ws.send("1120:40")
    ws.send("0héllo:1\n")
    assert ws.recv().decode() == "héllo:1\n"
    assert "1:120:40:" in A.typed and "0:9:héllo:1\n" in A.typed
    ws.close()
    before = len(A.calls)
    assert silent(dial(server, "/ws/guests/prox1/101", member)), "not given to this member"
    assert silent(dial(server, "/ws/guests/prox2/100", member)), "may look, not control"
    assert silent(dial(server, "/ws/machines/prox1", member)), "machines are for admins"
    assert silent(dial(server, "/ws/guests/prox1/100", None)), "nobody signed in"
    assert silent(dial(server, "/ws/guests/prox1/100", member, origin="https://evil.example")), "another website"
    assert dial(server, "/ws/machines/prox1", person("boss", True, fresh=False)).recv() == b"code"
    assert len(A.calls) == before, "a refused terminal must never reach Proxmox"
    assert dial(server, "/ws/machines/prox1", person("boss", True)).recv() == b"login: "


def test_layout_and_chart_maths():
    rows = health.field_rows([{"vmid": i, "maxmem": i * health.GB} for i in range(1, 9)])
    assert sum(len(r["guests"]) for r in rows) == 8 and max(len(r["guests"]) for r in rows) <= 4
    many = health.field_rows([{"vmid": i, "maxmem": health.GB} for i in range(40)])
    assert sum(len(r["guests"]) for r in many) == 40
    assert health.field_rows([]) == [] and health.chart([], []) is None
