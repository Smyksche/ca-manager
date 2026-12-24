#!/usr/bin/env bash
# Runs CA Manager from source; on Windows inside WSL:
#   wsl.exe -d Ubuntu-24.04 -- bash scripts/wsl.sh bash scripts/dev.sh
# Data: ~/ca-manager-dev (override with CA_MANAGER_DATA_DIR). Pair it with
# "npm run dev" in web/, which proxies /api on http://localhost:5173 to port 8080.
set -euo pipefail
exec cargo run -p ca-manager -- serve \
  --addr 127.0.0.1:8080 \
  --data-dir "${CA_MANAGER_DATA_DIR:-$HOME/ca-manager-dev}" \
  --public-url http://localhost:5173
