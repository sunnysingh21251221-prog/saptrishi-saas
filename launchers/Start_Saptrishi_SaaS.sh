#!/usr/bin/env sh
# One-click start for Linux and macOS. Equivalent to: docker compose up --build -d
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

if [ ! -f "$PROJECT_DIR/docker-compose.yml" ]; then
    echo "[X] docker-compose.yml not found in $PROJECT_DIR" >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "[X] docker is not installed or not on PATH." >&2
    echo "    Install Docker Engine or Docker Desktop and try again." >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    echo "[X] The Docker daemon is not running." >&2
    echo "    Start Docker (or Docker Desktop) and try again." >&2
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

echo "[*] Building and starting Saptrishi in $PROJECT_DIR ..."
# shellcheck disable=SC2086
$COMPOSE up --build -d

echo "[*] Waiting for the gateway ..."
i=0
while [ "$i" -lt 30 ]; do
    if curl -fsS http://127.0.0.1:8000/healthz >/dev/null 2>&1; then
        break
    fi
    i=$((i + 1))
    sleep 1
done

# shellcheck disable=SC2086
$COMPOSE ps

echo
echo "Dashboard: http://localhost:8000"
echo "Stop it with: $SCRIPT_DIR/Stop_Saptrishi_SaaS.sh"

if command -v xdg-open >/dev/null 2>&1; then
    xdg-open http://localhost:8000 >/dev/null 2>&1 &
elif command -v open >/dev/null 2>&1; then
    open http://localhost:8000 >/dev/null 2>&1 &
fi
