"""Background service: finds container addresses and keeps the public sites and ports pointing at them."""

import os
import time

import config
import iptables_manager
import nginx_manager
import pve
import store

DISCOVER_EVERY = int(os.getenv("SCAN_INTERVAL", "30"))
APPLY_EVERY = 5


def find_guests(machine, known):
    """Running guests that have an address. Raises PveError if the machine does not answer."""
    machine.node = machine.get("/nodes")[0]["node"]
    before = {g["vmid"]: g["ip"] for g in known}
    found = []
    for kind in ("lxc", "qemu"):
        for row in machine.get(machine.on_node(f"/{kind}")):
            if row["status"] != "running":
                continue
            guest = {
                "machine": machine.key,
                "vmid": int(row["vmid"]),
                "name": row.get("name") or str(row["vmid"]),
                "type": kind,
            }
            try:
                ip = pve.first_ip({"ips": pve.guest_ips(machine, guest)})
            except pve.PveError:
                # "Could not ask" is not "has no address".
                ip = before.get(guest["vmid"])
            if ip:
                found.append({**guest, "ip": ip})
    return found


def discover():
    """Refresh the saved list of guests. A machine that does not answer keeps its last known ones."""
    saved = store.load_json(config.MACHINES_FILE, None)
    if saved is None:
        return  # Not "no machines": an empty list would take every site offline.
    old = store.load_json(config.STATE_FILE, [])
    new = []
    for settings in saved["machines"]:
        known = [g for g in old if g["machine"] == settings["key"]]
        try:
            new += find_guests(pve.Machine(**settings), known)
        except pve.PveError as e:
            print(f"[WARN] Keeping {len(known)} known guests of {settings['key']}: {e}", flush=True)
            new += known
    if new != old:
        store.save_json(config.STATE_FILE, new)
        print(f"[INFO] {len(new)} guests with an address", flush=True)


def attempt(what, fn):
    """One failing part must not stop the others."""
    try:
        fn()
    except Exception as e:
        print(f"[ERROR] {what}: {type(e).__name__}: {e}", flush=True)


def main():
    discovered = None
    while True:
        if discovered is None or time.monotonic() - discovered >= DISCOVER_EVERY:
            attempt("Finding guests", discover)
            discovered = time.monotonic()
        attempt("Nginx", nginx_manager.rebuild)
        attempt("Firewall", iptables_manager.rebuild)
        time.sleep(APPLY_EVERY)


if __name__ == "__main__":
    main()
