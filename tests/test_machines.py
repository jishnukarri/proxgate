"""Adding, changing and removing machines in the page."""

import json

import pytest

import config
import host
import pve
import store
from conftest import A, B
from fake_pve import Fake
from test_gateway import person

T = "root@pam!gw"


@pytest.fixture
def boss():
    return person("boss", True)


@pytest.fixture(scope="module")
def third():
    return Fake("gamma", {300: {"name": "music", "status": "running"}})


def saved():
    return json.loads(config.MACHINES_FILE.read_text())


def test_env_was_moved_into_the_file():
    assert [m["key"] for m in saved()["machines"]] == ["prox1", "prox2"] and saved()["next"] == 3
    assert config.MACHINES_FILE.stat().st_mode & 0o777 == 0o600


def test_add_change_and_remove(boss, third):
    def add(**d):
        return boss.api(
            "/api/machines", **{"address": third.url, "token_id": T, "token_secret": "s3cret", "ref": "gm", **d}
        )

    before = saved()
    for bad, why in (
        ({"address": "http://192.168.1.9"}, "https"),
        ({"address": "https://a b"}, "address like"),
        ({"address": "https://x@evil"}, "address like"),
        ({"token_id": "root"}, "root@pam!gateway"),
        ({"token_secret": ""}, "secret"),
        ({"ref": "TOOLONG"}, "label"),
    ):
        r = add(**bad)
        assert r.status_code == 400 and why in r.json["error"], bad
    r = add(token_secret="WRONG")
    assert r.status_code == 409 and "invalid token value" in r.json["error"]
    assert "not answering" in add(address="http://127.0.0.1:9").json["error"]
    assert add(address=A.url).status_code == 400, "same machine twice"
    assert saved()["machines"] == before["machines"]

    assert add(address=third.url + "/#v1:0:18").json["message"] == "gamma is added.", (
        "the address bar of Proxmox can be pasted as it is"
    )
    key = saved()["machines"][-1]["key"]
    assert pve.view()[key]["ref"] == "GM" and "music" in boss.get("/guests").text
    page = boss.get(f"/machines/{key}").text
    assert "gamma" in page and T in page and "s3cret" not in page and "s3cret" not in boss.get("/machines").text

    def change(**d):
        return boss.api(
            f"/api/machines/{key}/access", **{"address": third.url, "token_id": T, "token_secret": "", "ref": "ZZ", **d}
        )

    assert (
        change().status_code == 200
        and saved()["machines"][-1]["token_secret"] == "s3cret"
        and pve.view()[key]["ref"] == "ZZ"
    )
    r = change(address=B.url)
    assert r.status_code == 400 and "secret again" in r.json["error"], (
        "a saved secret must not be sent to a new address"
    )

    person("sam", grants={(key, 300): "control", ("prox1", 100): "view"})
    assert boss.api(f"/api/machines/{key}/forget", confirm="wrong").status_code == 400
    assert boss.api(f"/api/machines/{key}/forget", confirm="gamma").status_code == 200
    assert (
        key not in pve.view()
        and boss.get(f"/machines/{key}").status_code == 404
        and "music" not in boss.get("/guests").text
    )
    assert store.grants(store.user_named("sam")["id"]) == {("prox1", 100): "view"}
    assert add().status_code == 200
    again = saved()["machines"][-1]["key"]
    assert again != key, "a used key must not come back"
    boss.api(f"/api/machines/{again}/forget", confirm="gamma")
    assert "s3cret" not in str([dict(r) for r in store.audit_rows()])


def test_a_machine_with_sites_cannot_be_removed(boss):
    store.save_json(
        config.ROUTES_FILE, [{"id": "x", "domain": "a.example.com", "guest": "films", "machine": "prox2", "port": 80}]
    )
    r = boss.api("/api/machines/prox2/forget", confirm="beta")
    store.save_json(config.ROUTES_FILE, [])
    assert r.status_code == 400 and "Remove those first" in r.json["error"] and "prox2" in pve.machines


def test_only_admins_with_a_fresh_code(boss):
    sam, stale = person("sam", grants={("prox1", 100): "control"}), person("boss", True, fresh=False)
    for url in ("/api/machines", "/api/machines/prox1/access", "/api/machines/prox1/forget"):
        assert sam.api(url).status_code == 403 and stale.api(url).json["need_code"], url
    assert sam.api("/api/machines/prox1/check").status_code == 403


def test_shell_and_connection_check(boss, monkeypatch):
    working = {"now": False}
    monkeypatch.setattr(host, "ready", lambda m, again=False: working["now"])
    monkeypatch.setattr(host, "why_not", lambda m: "Permission denied (publickey).")
    page = boss.get("/machines/prox1").text
    assert "Connect the gateway" in page and "ssh-ed25519" in page and "PRIVATE" not in page
    assert "/machines/prox1#shell" in boss.get("/guests/prox1/100/files").text
    r = boss.api("/api/machines/prox1/check")
    assert r.status_code == 409 and "Permission denied" in r.json["error"]
    working["now"] = True
    assert boss.api("/api/machines/prox1/check").status_code == 200
    assert "Connect the gateway" not in boss.get("/machines/prox1").text


def test_pages_with_no_machines_or_one_that_never_answered(boss, monkeypatch):
    dead = pve.Machine("prox9", "https://127.0.0.1:9", T, "x")
    monkeypatch.setattr(pve, "machines", {"prox9": dead})
    monkeypatch.setattr(pve, "_view", {"prox9": pve._blank(dead)})
    monkeypatch.setattr("pages.machines.saved_machine", lambda key: {"url": dead.url, "token_id": T, "ref": ""})
    page = boss.get("/machines/prox9")
    assert page.status_code == 200 and "Test and save" in page.text
    pages = ("/", "/machines", "/guests", "/storage", "/backups", "/sites", "/activity", "/people")
    for url in pages:
        assert boss.get(url).status_code == 200, url
    monkeypatch.setattr(pve, "machines", {})
    monkeypatch.setattr(pve, "_view", {})
    for url in pages:
        assert boss.get(url).status_code == 200, url
    assert "Add your first machine" in boss.get("/").text
    assert boss.get("/guests/new").status_code < 500
