#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BRIDGE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ENV_FILE:-${BRIDGE_DIR}/.env}"

if [ ! -f "${ENV_FILE}" ]; then
  echo "[start_agent] ERROR: ${ENV_FILE} not found." >&2
  exit 1
fi

chmod 600 "${ENV_FILE}" 2>/dev/null || true

echo "[start_agent] Supervising jump_agent.py with env=${ENV_FILE}"
while true; do
  python3 "${BRIDGE_DIR}/jump_agent.py" --env-file "${ENV_FILE}" || true
  echo "[start_agent] jump_agent.py exited; restarting in 3s..." >&2
  sleep 3
done
