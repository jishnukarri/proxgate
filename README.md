# Proxmox Gateway

One web page to look after several Proxmox machines, and to give their containers public addresses.

## Where things are

| Path | What it does |
|---|---|
| `webui/app.py` | Starts the web page |
| `webui/pages/` | One file per part of the page |
| `webui/pve.py` | Talks to Proxmox and keeps the latest readings |
| `webui/host.py` | Runs commands in containers through `pct` over SSH |
| `webui/sync.py` | Background service: finds container addresses, updates Nginx and the firewall |
| `webui/store.py` | Accounts, access and saved lists |
| `deploy/` | The systemd services and Nginx settings used on the server |

Data is in `/var/lib/proxmox-gateway`. It holds access tokens and an SSH key, so keep it private. Machines are added on the
Machines page.

## Settings in `.env`

| Name | Needed | Meaning |
|---|---|---|
| `WEBUI_SESSION_SECRET` | Yes | Signs the sign-in cookies. At least 32 random characters |
| `WEBUI_PASSWORD` | First start | Proves who may make the first account |
| `SSL_CERT`, `SSL_KEY` | Yes | Certificate used for the public sites |
| `SCAN_INTERVAL` | No | Seconds between looking for container addresses. 30 if left out |

## Run and test

    ./run-local.sh --read-only       # on your own computer, at http://127.0.0.1:5077
    uvx ruff check webui tests && uvx ruff format --check webui tests
    uvx --with-requirements requirements.txt pytest

## On the server

    systemctl status proxmox-gateway-web proxmox-gateway-sync
    journalctl -u proxmox-gateway-web -f
