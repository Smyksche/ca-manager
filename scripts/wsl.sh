#!/usr/bin/env bash
# Runs a command in this repo inside WSL. On Windows, Rust is only built in
# WSL; the target directory lives on ext4 (faster than /mnt/c).
#
# Call from PowerShell or Git Bash in the project directory:
#   wsl.exe -d Ubuntu-24.04 -- bash scripts/wsl.sh cargo test --workspace
# (in Git Bash, set MSYS_NO_PATHCONV=1 first)
set -euo pipefail
source "$HOME/.cargo/env"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/target/ca-manager}"
cd "$(dirname "$0")/.."
exec "$@"
