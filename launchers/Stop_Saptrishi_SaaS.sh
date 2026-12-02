#!/usr/bin/env sh
# One-click stop for Linux and macOS. Equivalent to: docker compose down
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

if [ ! -f "$PROJECT_DIR/docker-compose.yml" ]; then
    echo "[X] docker-compose.yml not found in $PROJECT_DIR" >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "[X] docker is not installed or not on PATH." >&2
    exit 1
fi

if docker compose version >/dev/null 2>&1; then
    COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE="docker-compose"
else
    echo "[X] Docker Compose v2 is not available." >&2
    exit 1
fi

cd "$PROJECT_DIR"
# shellcheck disable=SC2086
$COMPOSE down
echo "[OK] Saptrishi containers stopped and removed."
