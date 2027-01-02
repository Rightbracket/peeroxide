#!/usr/bin/env bash
# Docker random-NAT test: the M6 dual-NAT rig with one peer behind a NAT
# that gives every destination a port of its own (see
# docker-compose.nat-random.yml). The `cp send` / `cp recv` transfer runs
# once with the sender's NAT random, so the swarm server punches from
# birthday sockets, and once with the receiver's, so the client does. Each
# transfer has to holepunch and complete.
#
# This does not disturb docker-compose.nat.yml or run-nat-test.sh — it
# layers docker-compose.nat-random.yml on top via `-f ... -f ...`.
#
# Prerequisites: Docker with compose plugin, Linux containers
# Usage: bash run-nat-random-test.sh [a|b ...]   (default: a b)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== M6 Docker Random-NAT Test ==="

command -v docker >/dev/null || { echo "ERROR: docker not found"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: docker compose not found"; exit 1; }

SIDES=("$@")
if [ "${#SIDES[@]}" -eq 0 ]; then
    SIDES=(a b)
fi
for side in "${SIDES[@]}"; do
    case "$side" in
        a|b) ;;
        *) echo "ERROR: expected a or b, got '$side'"; exit 1 ;;
    esac
done

BASE_FILE="$SCRIPT_DIR/docker-compose.nat.yml"
RANDOM_FILE="$SCRIPT_DIR/docker-compose.nat-random.yml"
COMPOSE_ARGS=(-f "$BASE_FILE" -f "$RANDOM_FILE")
# The overlay cannot be read without it, even to build or clean up.
export RANDOM_NAT="${SIDES[0]}"

cleanup() {
    echo "Cleaning up containers..."
    docker compose "${COMPOSE_ARGS[@]}" down --remove-orphans 2>/dev/null || true
}
trap cleanup EXIT

echo "Building containers..."
docker compose "${COMPOSE_ARGS[@]}" build

for side in "${SIDES[@]}"; do
    export RANDOM_NAT="$side"
    echo "Starting NAT simulation with nat-${side} random..."
    docker compose "${COMPOSE_ARGS[@]}" up --abort-on-container-exit --exit-code-from rust-receiver
    # The next run starts with new containers and no file received.
    cleanup
done

echo "=== M6 Docker Random-NAT Test PASSED ==="
