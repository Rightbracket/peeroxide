#!/usr/bin/env bash
# Docker random-NAT test: the M6 dual-NAT rig with one of the two NATs taking
# a new port for every destination (see docker-compose.nat-random.yml), first
# the sender's and then the receiver's. Each time a `cp send` / `cp recv` file
# transfer has to holepunch and complete.
#
# This does not disturb docker-compose.nat.yml or run-nat-test.sh — it
# layers docker-compose.nat-random.yml on top via `-f ... -f ...`.
#
# Prerequisites: Docker with compose plugin, Linux containers
# Usage: bash run-nat-random-test.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== M6 Docker Random-NAT Test ==="

command -v docker >/dev/null || { echo "ERROR: docker not found"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: docker compose not found"; exit 1; }

BASE_FILE="$SCRIPT_DIR/docker-compose.nat.yml"
RANDOM_FILE="$SCRIPT_DIR/docker-compose.nat-random.yml"
COMPOSE_ARGS=(-f "$BASE_FILE" -f "$RANDOM_FILE")
export RANDOM_NAT=a

cleanup() {
    echo "Cleaning up containers..."
    docker compose "${COMPOSE_ARGS[@]}" down --remove-orphans 2>/dev/null || true
}
trap cleanup EXIT

echo "Building containers..."
docker compose "${COMPOSE_ARGS[@]}" build

for RANDOM_NAT in a b; do
    echo "Starting NAT simulation with nat-${RANDOM_NAT} random..."
    docker compose "${COMPOSE_ARGS[@]}" up --abort-on-container-exit --exit-code-from rust-receiver
    # So that the next run starts with new containers and no received file.
    cleanup
done

echo "=== M6 Docker Random-NAT Test PASSED ==="
