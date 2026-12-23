"""Settings, read once from .env and the environment."""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE = Path(__file__).resolve().parent.parent
load_dotenv(BASE / ".env")

STATE_DIR = Path(os.getenv("GATEWAY_STATE_DIR", "/var/lib/proxmox-gateway"))
NGINX_DIR = Path(os.getenv("GATEWAY_NGINX_DIR", "/etc/nginx/proxmox-gateway"))

STATE_FILE = STATE_DIR / "state.json"
ROUTES_FILE = STATE_DIR / "nginx_routes.json"
# Machines and their access tokens, edited on the Machines page.
MACHINES_FILE = STATE_DIR / "machines.json"
MAPPINGS_FILE = STATE_DIR / "mappings.json"
DB_FILE = STATE_DIR / "gateway.db"

SSL_CERT = os.getenv("SSL_CERT", "")
SSL_KEY = os.getenv("SSL_KEY", "")

SESSION_SECRET = os.getenv("WEBUI_SESSION_SECRET", "")
# Only used once, to prove who may create the first account.
SETUP_PASSWORD = os.getenv("WEBUI_PASSWORD", "")

# Development only: refuse every change to Proxmox, Nginx and iptables.
READ_ONLY = os.getenv("GATEWAY_READ_ONLY") == "1"
# Development only: this computer is not the public server, so leave its Nginx and firewall alone.
NO_PUBLIC = os.getenv("GATEWAY_NO_PUBLIC") == "1"
# Development only: allow the login cookie over plain http.
DEV_HTTP = os.getenv("GATEWAY_DEV_HTTP") == "1"

# Forwarding these would cut off SSH, the websites or this page.
RESERVED_TCP_PORTS = {22, 80, 443, 5000}


def machines_from_env():
    """Machines from the old PVE1_*, PVE2_* settings. Only read once, to fill machines.json the first time."""
    found = []
    for n in range(1, 10):
        url, token_id, secret, ref, fingerprint = (
            os.getenv(f"PVE{n}_{k}", "") for k in ("URL", "TOKEN_ID", "TOKEN_SECRET", "REF", "FINGERPRINT")
        )
        if url and token_id and secret:
            found.append(
                {
                    "key": f"prox{n}",
                    "url": url.rstrip("/"),
                    "token_id": token_id,
                    "token_secret": secret,
                    "ref": ref,
                    "fingerprint": fingerprint,
                }
            )
    return found
