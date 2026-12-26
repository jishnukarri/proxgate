"""Writes the public site routes into Nginx."""

import ipaddress
import re
import subprocess

import config
from store import guest_for, load_json

CONFIG_FILE = config.NGINX_DIR / "routes.conf"
DOMAIN_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")

# Nginx stops uploads at 1 MB by default. Each app sets its own limit, so let large files through,
# and stream them so they never fill this server's disk.
UPLOADS = [
    "    client_max_body_size 50000m;",
    "    client_body_buffer_size 1m;",
    "    proxy_request_buffering off;",
]


def validate_domain(domain):
    domain = (domain or "").strip().lower().rstrip(".")
    if len(domain) > 253 or not DOMAIN_RE.fullmatch(domain):
        raise ValueError("Enter a full address such as photos.prox1.lon.jishnu.tech.")
    return domain


def validate_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError("Enter the port as a number.") from None
    if not 1 <= port <= 65535:
        raise ValueError("Ports go from 1 to 65535.")
    return port


def nginx(*args):
    r = subprocess.run(args, text=True, capture_output=True, timeout=30)
    if r.returncode:
        raise RuntimeError((r.stdout + r.stderr).strip()[-400:])


def _tls():
    return [f"    ssl_certificate {config.SSL_CERT};", f"    ssl_certificate_key {config.SSL_KEY};"]


def render(routes, guests):
    """Return (config text, routes that currently have an address)."""
    lines = [
        "# Managed by Proxmox Gateway. Do not edit: changes are overwritten.",
        "",
        "# Addresses nobody set up must not fall through to somebody else's site.",
        "server {",
        "    listen 443 ssl default_server;",
        "    server_name _;",
        *_tls(),
        "    return 404;",
        "}",
        "",
    ]
    active = []
    for route in routes:
        try:
            domain, port = validate_domain(route.get("domain")), validate_port(route.get("port"))
        except ValueError:
            continue
        g = guest_for(route, guests)
        ip = None
        if g and g.get("ip"):
            try:
                ip = str(ipaddress.ip_address(g["ip"]))
            except ValueError:
                ip = None
        lines += [
            "server {",
            "    listen 80;",
            f"    server_name {domain};",
            "    return 301 https://$host$request_uri;",
            "}",
            "",
            "server {",
            "    listen 443 ssl;",
            f"    server_name {domain};",
            *_tls(),
            *UPLOADS,
            "",
        ]
        if ip:
            active.append({**route, "domain": domain, "port": port, "ip": ip})
            lines += [
                "    location / {",
                f"        proxy_pass http://{ip}:{port};",
                "        proxy_http_version 1.1;",
                "        proxy_set_header Host $host;",
                "        proxy_set_header X-Real-IP $remote_addr;",
                "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
                "        proxy_set_header X-Forwarded-Proto $scheme;",
                "        proxy_set_header Upgrade $http_upgrade;",
                '        proxy_set_header Connection "upgrade";',
                "        proxy_read_timeout 3600;",
                "        proxy_send_timeout 3600;",
                "    }",
            ]
        else:
            # The guest is off or has no address: say so, never show another site.
            lines += ["    default_type text/plain;", '    return 503 "This site is temporarily unavailable.\\n";']
        lines += ["}", ""]
    return "\n".join(lines), active


def rebuild():
    text, active = render(load_json(config.ROUTES_FILE, []), load_json(config.STATE_FILE, []))
    if config.READ_ONLY:
        return active
    config.NGINX_DIR.mkdir(parents=True, exist_ok=True)
    old = CONFIG_FILE.read_text() if CONFIG_FILE.exists() else ""
    if text != old:
        CONFIG_FILE.write_text(text)
        try:
            nginx("nginx", "-t")
            nginx("systemctl", "reload", "nginx")
        except Exception:
            CONFIG_FILE.write_text(old)
            raise
    return active
