import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "webui"), str(ROOT / "tests")]

from fake_pve import Fake  # noqa: E402

A = Fake(
    "alpha",
    {
        100: {"name": "photos", "status": "running"},
        101: {"name": "secret", "status": "running"},
        105: {"name": "tailscale", "status": "running"},
        106: {"name": "old", "status": "stopped"},
    },
)
B = Fake("beta", {100: {"name": "films", "status": "running"}})
tmp = tempfile.mkdtemp()
os.environ.update(
    {
        "GATEWAY_STATE_DIR": tmp + "/state",
        "GATEWAY_NGINX_DIR": tmp + "/nginx",
        "GATEWAY_DEV_HTTP": "1",
        "GATEWAY_READ_ONLY": "",
        "WEBUI_SESSION_SECRET": "t" * 40,
        "WEBUI_PASSWORD": "the old shared one",
        "SSL_CERT": "/c.pem",
        "SSL_KEY": "/k.pem",
        "PVE1_URL": A.url,
        "PVE1_TOKEN_ID": "a",
        "PVE1_TOKEN_SECRET": "TOPSECRET",
        "PVE1_REF": "",
        "PVE2_URL": B.url,
        "PVE2_TOKEN_ID": "b",
        "PVE2_TOKEN_SECRET": "TOPSECRET",
        "PVE2_REF": "",
    }
)
