#!/usr/bin/env bash
# Runs the gateway on this computer only, at http://127.0.0.1:5077. Stop it with Ctrl+C.
# Buttons change your real containers. Use "./run-local.sh --read-only" to look around without changing anything.
# Sites and ports belong to the Oracle server, so they cannot be changed from here.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x .venv/bin/gunicorn ]; then
  echo "First run: installing what it needs..."
  python3 -m venv .venv
  .venv/bin/pip install --quiet -r requirements.txt
fi

export GATEWAY_READ_ONLY=0 GATEWAY_DEV_HTTP=1 GATEWAY_NO_PUBLIC=1 GATEWAY_STATE_DIR="$PWD/.local" GATEWAY_NGINX_DIR="$PWD/.local/nginx"
if [ "${1:-}" = "--read-only" ]; then
  export GATEWAY_READ_ONLY=1
  echo "Read-only: buttons will not change anything. Terminals are still real."
else
  echo "Full control: buttons change your real containers."
fi

echo "Open http://127.0.0.1:5077"
cd webui
exec ../.venv/bin/gunicorn --worker-class gthread --threads 24 --bind 127.0.0.1:5077 --log-level warning app:app
