"""Files and signed-in terminals, run against a throwaway folder on this computer instead of a container."""

import io
import os
import re
import shlex
import subprocess
import tarfile
import time
from pathlib import Path

import pytest

import config
import files
import host
import store
import updates
from conftest import A, B  # noqa: F401
from test_gateway import person


@pytest.fixture
def box(monkeypatch, tmp_path):
    monkeypatch.setattr(host, "ready", lambda m, again=False: True)
    monkeypatch.setattr(host, "in_guest", lambda vmid, *args: shlex.join(args))
    monkeypatch.setattr(host, "command", lambda m, remote, tty=False: ["sh", "-c", "exec sh" if tty else remote])
    d = tmp_path / "data"
    d.mkdir()
    (d / "notes.txt").write_text("hello\n")
    (d / "sub").mkdir()
    (d / "od'd $(touch pwned) <b>\n/x".replace("/", "_")).write_text("strange name")
    (d / "way out").symlink_to("/etc")
    (d / "photo.bin").write_bytes(b"\0\1\2" * 1000)
    return d


G = "/guests/prox1/100"


@pytest.fixture
def boss():
    return person("boss", True)


def test_list_and_view(box, boss):
    page = boss.get(f"{G}/files", query_string={"path": str(box)})
    assert page.status_code == 200 and all(n in page.text for n in ("notes.txt", "sub", "way out", "photo.bin"))
    assert "&lt;b&gt;" in page.text, "file names must be escaped"
    names = {r["name"] for r in files.listing(None, 100, str(box))}
    assert names == set(os.listdir(box)) and not (box / "pwned").exists()
    text = boss.get(f"{G}/files", query_string={"path": str(box / "notes.txt")}).text
    assert re.search(r"<textarea[^>]*>\nhello\n</textarea>", text)
    assert "not text" in boss.get(f"{G}/files", query_string={"path": str(box / "photo.bin")}).text
    assert "no longer exists" in boss.get(f"{G}/files", query_string={"path": str(box / "gone")}).text


def test_edit_keeps_mode_and_refuses_to_overwrite_newer_work(box, boss):
    f = box / "notes.txt"
    f.chmod(0o640)

    def save(content, changed, **d):
        return boss.api(f"/api{G}/files/save", path=str(f), content=content, changed=changed, **d)

    then = int(f.stat().st_mtime)
    assert save("new\ntext é", then).status_code == 200
    assert f.read_text() == "new\ntext é" and f.stat().st_mode & 0o777 == 0o640
    os.utime(f, (then + 99, then + 99))
    r = save("lost?", then)
    assert r.status_code == 409 and "Someone changed" in r.json["error"] and f.read_text() == "new\ntext é"
    assert save("a\nb", then + 99, crlf="1").status_code == 200 and f.read_bytes() == b"a\r\nb"
    assert sorted(os.listdir(box)) == sorted(
        {"notes.txt", "sub", "way out", "photo.bin"} | {n for n in os.listdir(box) if n.startswith("od")}
    ), "temporary files left behind"


def test_upload_download(box, boss):
    big = os.urandom(3_000_000)

    def up(name, data, **q):
        return boss.post(
            f"/api{G}/upload",
            query_string={"path": str(box), "name": name, **q},
            data=data,
            headers={"X-CSRF": "tok"},
            content_type="application/octet-stream",
        )

    assert up("big file.bin", big).status_code == 200 and (box / "big file.bin").read_bytes() == big
    assert up("notes.txt", b"x").status_code == 409 and (box / "notes.txt").read_text() == "hello\n"
    assert up("notes.txt", b"x", replace=1).status_code == 200 and (box / "notes.txt").read_text() == "x"
    for bad in ("../evil", "", "..", "a/b"):
        assert up(bad, b"x").status_code == 400
    r = boss.get(f"{G}/download", query_string={"path": str(box / "big file.bin")})
    assert (
        r.data == big
        and r.headers["Content-Disposition"].startswith("attachment")
        and r.mimetype == "application/octet-stream"
    )
    r = boss.get(f"{G}/download", query_string={"path": str(box / "sub")})
    assert tarfile.open(fileobj=io.BytesIO(r.data)).getnames() == ["sub"]  # noqa: SIM115
    assert boss.get(f"{G}/download", query_string={"path": "/dev/zero"}).status_code == 400


def test_folder_rename_delete(box, boss):
    def do(action, **d):
        return boss.api(f"/api{G}/files/{action}", **d)

    assert do("folder", path=str(box), name="new one").status_code == 200 and (box / "new one").is_dir()
    assert do("rename", path=str(box / "notes.txt"), name="n2.txt").status_code == 200 and (box / "n2.txt").exists()
    assert do("rename", path=str(box / "n2.txt"), name="sub").status_code == 409
    assert do("rename", path=str(box / "n2.txt"), name="../../x").status_code == 400
    assert do("delete", path=str(box / "new one")).status_code == 200 and not (box / "new one").exists()
    for system in ("/etc", "/", "/etc/..", "/etc/../usr", "relative"):
        assert do("delete", path=system).status_code == 400, system


def test_who_may_use_files(box, boss):
    sam = person("sam", grants={("prox1", 100): "control", ("prox2", 100): "view"})
    where = {"path": str(box / "notes.txt")}
    assert sam.get(f"{G}/files", query_string=where).status_code == 200
    for guest, code in (("prox2/100", 403), ("prox1/101", 404)):
        assert sam.get(f"/guests/{guest}/files", query_string=where).status_code == 404
        assert sam.get(f"/guests/{guest}/download", query_string=where).status_code == code
        assert sam.api(f"/api/guests/{guest}/files/delete", **where).status_code == code
        assert (
            sam.post(f"/api/guests/{guest}/upload?path=/tmp&name=x", data=b"x", headers={"X-CSRF": "tok"}).status_code
            == code
        )
    assert (box / "notes.txt").exists()


def test_read_only_and_local_copies(box, boss, monkeypatch):
    monkeypatch.setattr(config, "READ_ONLY", True)
    assert (
        boss.api(f"/api{G}/files/delete", path=str(box / "notes.txt")).status_code == 409
        and (box / "notes.txt").exists()
    )
    monkeypatch.setattr(config, "READ_ONLY", False)
    monkeypatch.setattr(config, "NO_PUBLIC", True)
    before = store.load_json(config.ROUTES_FILE, [])
    assert boss.api("/api/sites", domain="z.example.com", guest="prox1/100", port=80).status_code == 409
    assert store.load_json(config.ROUTES_FILE, []) == before


def test_unconnected_machine_sends_only_admins_to_its_shell(boss, monkeypatch):
    monkeypatch.setattr(host, "ready", lambda m, again=False: False)
    host.public_key()
    assert host.KEY.stat().st_mode & 0o777 == 0o600
    assert "/machines/prox1#shell" in boss.get(f"{G}/files").text
    sam = person("sam", grants={("prox1", 100): "control"})
    page = sam.get(f"{G}/files").text
    assert "#shell" not in page and "An admin needs to connect" in page


def test_shell(box):
    shell = host.Shell(None, 100)
    shell.send("1:91:33:")
    line = "stty size; echo é-$((6*7))\n"
    shell.send(f"0:{len(line.encode())}:{line}")
    seen, end = b"", time.time() + 5
    while "é-42".encode() not in seen and time.time() < end:
        seen += shell.recv()
    shell.close()
    assert b"33 91" in seen and "é-42".encode() in seen and shell.process.poll() is not None


def test_commands_are_quoted():
    real = host.in_guest(100, "sh", "-c", files.DELETE, "sh", "/a; reboot '$(x)")
    assert shlex.split(real)[-1] == "/a; reboot '$(x)" and real.startswith("pct exec 100 -- sh -c ")


def test_setup_line_is_safe_to_repeat(tmp_path):
    keys = tmp_path / "authorized_keys"
    keys.write_text("ssh-rsa OLD someone")  # no newline at the end, as a hand-edited file may have
    for _ in range(2):
        subprocess.run(["sh", "-c", host.install_command().replace("/root/.ssh", str(tmp_path))], check=True)
    assert keys.read_text() == f"ssh-rsa OLD someone\n{host.public_key()}\n"


@pytest.fixture
def apt(box, monkeypatch, tmp_path):
    """A pretend apt-get, so an update can really run without touching this computer."""

    def install(script):
        tool = tmp_path / "bin" / "apt-get"
        tool.parent.mkdir(exist_ok=True)
        tool.write_text("#!/bin/sh\n" + script)
        tool.chmod(0o755)

    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    monkeypatch.setattr(updates, "LOG", str(tmp_path / "update.log"))
    monkeypatch.setattr(updates, "PID", str(tmp_path / "update.pid"))
    return install


def finish():
    end = time.time() + 8
    while (last := updates.last(None, 100))["state"] == "running" and time.time() < end:
        time.sleep(0.05)
    return last


def test_update(apt, boss):
    def page():
        return boss.get(f"{G}/updates").text

    def go():
        return boss.api(f"/api{G}/update")

    assert "Not updated from here yet" in page()
    apt('echo "ran $*"; case "$*" in *upgrade) sleep 0.7; echo "<b>all new</b>";; esac')
    started = time.time()
    assert go().status_code == 200 and time.time() - started < 0.6, "must not wait for the update"
    assert "Running now" in page()
    again = go()
    assert again.status_code == 409 and "already running" in again.json["error"]
    last = finish()
    assert (
        last["state"] == "done"
        and "-y --with-new-pkgs upgrade" in last["log"]
        and "gateway-finished" not in last["log"]
    )
    assert "&lt;b&gt;all new" in page() and "Finished" in page()

    apt('echo "E: Could not resolve deb.debian.org"; exit 100')
    assert go().status_code == 200
    last = finish()
    assert last["state"] == "failed" and last["log"].count("Could not resolve") == 1, "no upgrade after a failed update"
    assert "Did not work" in page()

    apt("sleep 5")
    assert go().status_code == 200
    os.killpg(int(Path(updates.PID).read_text()), 9)
    time.sleep(0.1)
    assert updates.last(None, 100)["state"] == "stopped" and "Cut off" in page()


def test_who_may_update(apt, boss, monkeypatch):
    apt("true")
    sam = person("sam", grants={("prox1", 100): "control", ("prox2", 100): "view"})
    assert sam.get(f"{G}/updates").status_code == 200
    assert sam.get("/guests/prox2/100/updates").status_code == 404
    assert sam.api("/api/guests/prox2/100/update").status_code == 403
    assert sam.api("/api/guests/prox1/101/update").status_code == 404
    monkeypatch.setattr(config, "READ_ONLY", True)
    assert boss.api(f"/api{G}/update").status_code == 409 and not os.path.exists(updates.LOG)
