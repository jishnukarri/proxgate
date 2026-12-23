"""The background service: finding guests and keeping the firewall right."""

import subprocess

import pytest

import config
import iptables_manager
import store
import sync
from conftest import B

KNOWN = [{"machine": "prox2", "vmid": 100, "name": "films", "type": "lxc", "ip": "10.0.0.9"}]
MAPPING = {"id": "1", "guest": "films", "protocol": "tcp", "external_port": 25565, "internal_port": 80}


@pytest.fixture(autouse=True)
def files(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_FILE", tmp_path / "state.json")
    monkeypatch.setattr(config, "MAPPINGS_FILE", tmp_path / "mappings.json")
    store.save_json(config.STATE_FILE, KNOWN)


def test_a_silent_machine_keeps_its_guests():
    B.down = True
    try:
        sync.discover()
    finally:
        B.down = False
    guests = store.load_json(config.STATE_FILE, [])
    assert KNOWN[0] in guests and any(g["name"] == "photos" and g["ip"] for g in guests)
    assert not any(g["name"] == "old" for g in guests), "stopped guests have no address"


def test_a_missing_machine_list_changes_nothing(monkeypatch, tmp_path):
    (tmp_path / "bad.json").write_text("{")
    for name in ("bad.json", "none.json"):
        monkeypatch.setattr(config, "MACHINES_FILE", tmp_path / name)
        sync.discover()
        assert store.load_json(config.STATE_FILE, []) == KNOWN


def test_firewall_rules_skip_what_would_lock_us_out():
    rules = iptables_manager.wanted_rules(
        [
            MAPPING,
            {**MAPPING, "internal_port": 81},  # same public port twice
            {**MAPPING, "external_port": 22},  # would cut off SSH
            {**MAPPING, "guest": "gone", "external_port": 1000},
        ],
        KNOWN,
    )
    assert rules["PROXMOX_GW_DNAT"] == ["-p tcp -m tcp --dport 25565 -j DNAT --to-destination 10.0.0.9:80"]
    assert len(rules["PROXMOX_GW_FWD"]) == 2 and len(rules["PROXMOX_GW_SNAT"]) == 1


def test_firewall_is_only_touched_when_it_differs(monkeypatch):
    chains, changes = {}, []

    def iptables(table, action, chain, *args, check=True):
        code, out = 0, ""
        if action == "-S":
            code, out = (0, "".join(f"-A {chain} {r}\n" for r in chains[chain])) if chain in chains else (1, "")
        elif action == "-C":
            code = 0 if args[-1] in chains.get(chain, []) else 1
        else:
            changes.append((action, chain))
            if action in ("-N", "-F"):
                chains[chain] = []
            elif action == "-A":
                chains[chain].append(" ".join(args))
            elif action == "-I":
                chains.setdefault(chain, []).insert(0, args[-1])
        return subprocess.CompletedProcess([], code, out, "")

    monkeypatch.setattr(iptables_manager, "iptables", iptables)
    store.save_json(config.MAPPINGS_FILE, [MAPPING])
    REAL_REBUILD()
    assert len(chains["PROXMOX_GW_FWD"]) == 2 and "PROXMOX_GW_FWD" in chains["FORWARD"]
    changes.clear()
    REAL_REBUILD()
    assert not changes, "nothing changed, so open connections must be left alone"
    store.save_json(config.MAPPINGS_FILE, [])
    REAL_REBUILD()
    assert chains["PROXMOX_GW_DNAT"] == [] and len(chains["PROXMOX_GW_FWD"]) == 1


# test_gateway replaces rebuild() so no test can reach this computer's own firewall.
REAL_REBUILD = iptables_manager.rebuild
