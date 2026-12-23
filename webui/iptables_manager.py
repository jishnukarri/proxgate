"""Forwards public TCP and UDP ports to guests with iptables."""

import subprocess

import config
from store import guest_for, load_json

# Our own chain, its table, and the built-in chain that leads to it.
CHAINS = (
    ("PROXMOX_GW_DNAT", "nat", "PREROUTING"),
    ("PROXMOX_GW_FWD", "filter", "FORWARD"),
    ("PROXMOX_GW_SNAT", "nat", "POSTROUTING"),
)


def iptables(table, *args, check=True):
    return subprocess.run(["iptables", "-w", "-t", table, *args], text=True, capture_output=True, check=check)


def wanted_rules(mappings, guests):
    """The rules each of our chains should hold, written the way iptables prints them back."""
    dnat, forward, snat = [], ["-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"], []
    used = set()
    for mapping in mappings:
        guest = guest_for(mapping, guests)
        protocol, outside, inside = mapping["protocol"], int(mapping["external_port"]), int(mapping["internal_port"])
        reserved = protocol == "tcp" and outside in config.RESERVED_TCP_PORTS
        if not guest or reserved or (protocol, outside) in used:
            continue
        used.add((protocol, outside))
        ip = guest["ip"]
        to_guest = f"-d {ip}/32 -p {protocol}"
        dnat.append(f"-p {protocol} -m {protocol} --dport {outside} -j DNAT --to-destination {ip}:{inside}")
        forward.append(f"{to_guest} -m {protocol} --dport {inside} -m conntrack --ctstate NEW -j ACCEPT")
        # Replies must come back through this server.
        snat.append(f"{to_guest} -m {protocol} --dport {inside} -j MASQUERADE")
    return dict(zip((name for name, _, _ in CHAINS), (dnat, forward, snat), strict=True))


def rebuild():
    """Bring the firewall in line with the saved ports. Chains that are already right are left alone."""
    if config.READ_ONLY:
        return
    wanted = wanted_rules(load_json(config.MAPPINGS_FILE, []), load_json(config.STATE_FILE, []))
    for chain, table, parent in CHAINS:
        now = iptables(table, "-S", chain, check=False)
        if now.returncode:
            iptables(table, "-N", chain)
        rules = [line.removeprefix(f"-A {chain} ") for line in now.stdout.splitlines() if line.startswith("-A ")]
        if rules != wanted[chain]:
            iptables(table, "-F", chain)
            for rule in wanted[chain]:
                iptables(table, "-A", chain, *rule.split())
            print(f"[INFO] {chain}: {len(wanted[chain])} rules", flush=True)
        if iptables(table, "-C", parent, "-j", chain, check=False).returncode:
            iptables(table, "-I", parent, "1", "-j", chain)
