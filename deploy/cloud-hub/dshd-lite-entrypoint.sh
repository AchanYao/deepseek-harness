#!/usr/bin/env bash
set -euo pipefail

# Ephemeral `dshd-lite` container entrypoint:
# 1. Validates `DSH_JOIN_TOKEN` (5-minute single-use ephemeral token) without ever printing it.
# 2. Hands off `DSH_JOIN_TOKEN` solely to the `dshd run` child process and clears it from
#    this supervisor shell's environment immediately after spawn (`dshd` also scrubs its own env).
# 3. Enforces glibc `MALLOC_ARENA_MAX=2` and locked `DSH_DAEMON_MODE=ephemeral`.
# 4. Handles `SIGTERM`/`SIGINT` within the 1000ms graceful shutdown fence (`GRACEFUL_SHUTDOWN_FENCE_MS`).
# 5. Enforces optional container-local `DSH_IDLE_SHUTDOWN_SEC` watchdog fallback to prevent orphaned billing VMs.

export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
export DSH_DAEMON_MODE="ephemeral"

DSH_PROFILE_DIR="${DSH_PROFILE_DIR:-/tmp/dsh-profile}"
DSH_WORKSPACE_ROOT="${DSH_WORKSPACE_ROOT:-/workspace}"
DSH_DSHD_ENTRY="${DSH_DSHD_ENTRY:-/app/apps/dshd/src/bin.ts}"
SHUTDOWN_FENCE_MS="${DSH_SHUTDOWN_FENCE_MS:-1000}"

# Fail closed when DSH_JOIN_TOKEN is missing, blank, or malformed (never echo token contents).
raw_token="${DSH_JOIN_TOKEN:-}"
if [ -z "$raw_token" ]; then
  echo "[dshd-lite] error: DSH_JOIN_TOKEN environment variable is required (fail-closed)" >&2
  exit 2
fi

case "$raw_token" in
  dshj_v1_*|dsh_ephemeral_v1_*)
    ;;
  *)
    echo "[dshd-lite] error: DSH_JOIN_TOKEN must carry an ephemeral token prefix (dshj_v1_)" >&2
    unset DSH_JOIN_TOKEN raw_token
    exit 2
    ;;
esac

if [ -n "${DSH_HUB_URL:-}" ]; then
  case "$DSH_HUB_URL" in
    https://*)
      ;;
    http://127.0.0.1:*|http://localhost:*)
      if [ "${DSH_ALLOW_LOOPBACK:-0}" != "1" ]; then
        echo "[dshd-lite] error: plain HTTP DSH_HUB_URL requires DSH_ALLOW_LOOPBACK=1" >&2
        unset DSH_JOIN_TOKEN raw_token
        exit 2
      fi
      ;;
    *)
      echo "[dshd-lite] error: DSH_HUB_URL must use https:// (or loopback with DSH_ALLOW_LOOPBACK=1)" >&2
      unset DSH_JOIN_TOKEN raw_token
      exit 2
      ;;
  esac
fi

if [ ! -f "$DSH_DSHD_ENTRY" ]; then
  echo "[dshd-lite] error: dshd entrypoint not found at $DSH_DSHD_ENTRY" >&2
  unset DSH_JOIN_TOKEN raw_token
  exit 1
fi

mkdir -p "$DSH_PROFILE_DIR" "$DSH_WORKSPACE_ROOT"
chmod 700 "$DSH_PROFILE_DIR"

node_args=()
tsx_tsconfig="${TSX_TSCONFIG_PATH:-/app/tsconfig.base.json}"
case "$DSH_DSHD_ENTRY" in
  *.ts)
    if [ -f "/app/node_modules/tsx/dist/esm/index.mjs" ]; then
      node_args+=(--import /app/node_modules/tsx/dist/esm/index.mjs)
    else
      node_args+=(--import tsx/esm)
    fi
    if [ -f "$tsx_tsconfig" ]; then
      export TSX_TSCONFIG_PATH="$tsx_tsconfig"
    fi
    ;;
esac

dshd_args=(
  "$DSH_DSHD_ENTRY"
  run
  --profile-dir "$DSH_PROFILE_DIR"
  --workspace-root "$DSH_WORKSPACE_ROOT"
)

if [ "${DSH_ALLOW_LOOPBACK:-0}" = "1" ]; then
  dshd_args+=(--allow-loopback)
fi

child_pid=""
watchdog_pid=""

stop_child_with_fence() {
  local sig="$1"
  if [ -n "$watchdog_pid" ]; then
    kill "$watchdog_pid" 2>/dev/null || true
  fi
  if [ -z "$child_pid" ] || ! kill -0 "$child_pid" 2>/dev/null; then
    return 0
  fi

  kill -TERM "$child_pid" 2>/dev/null || true

  # Enforce 1000ms graceful drain fence (10 polls x 100ms) before escalating to SIGKILL.
  local polls=$(( (SHUTDOWN_FENCE_MS + 99) / 100 ))
  if [ "$polls" -lt 1 ]; then
    polls=1
  fi
  local i=0
  while [ "$i" -lt "$polls" ]; do
    if ! kill -0 "$child_pid" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done

  if kill -0 "$child_pid" 2>/dev/null; then
    echo "[dshd-lite] warn: shutdown fence (${SHUTDOWN_FENCE_MS}ms) elapsed after ${sig}; sending SIGKILL" >&2
    kill -KILL "$child_pid" 2>/dev/null || true
  fi
}

on_signal() {
  local sig="$1"
  stop_child_with_fence "$sig"
  wait "$child_pid" 2>/dev/null || true
  exit 0
}

trap 'on_signal SIGTERM' TERM
trap 'on_signal SIGINT' INT

# Hand off DSH_JOIN_TOKEN exclusively to the spawned dshd process, then immediately scrub it from parent shell env.
DSH_JOIN_TOKEN="$raw_token" \
  DSH_DAEMON_MODE="ephemeral" \
  MALLOC_ARENA_MAX="$MALLOC_ARENA_MAX" \
  node "${node_args[@]}" "${dshd_args[@]}" &
child_pid=$!

unset DSH_JOIN_TOKEN raw_token

# Optional container-local hard lifetime safeguard preventing orphaned billing VMs.
if [ -n "${DSH_IDLE_SHUTDOWN_SEC:-}" ] && [[ "${DSH_IDLE_SHUTDOWN_SEC}" =~ ^[0-9]+$ ]] && [ "${DSH_IDLE_SHUTDOWN_SEC}" -gt 0 ]; then
  (
    sleep "${DSH_IDLE_SHUTDOWN_SEC}"
    if kill -0 "$child_pid" 2>/dev/null; then
      echo "[dshd-lite] info: DSH_IDLE_SHUTDOWN_SEC (${DSH_IDLE_SHUTDOWN_SEC}s) reached; initiating graceful stop" >&2
      kill -TERM "$$" 2>/dev/null || true
    fi
  ) &
  watchdog_pid=$!
fi

set +e
wait "$child_pid"
exit_code=$?
set -e

if [ -n "$watchdog_pid" ]; then
  kill "$watchdog_pid" 2>/dev/null || true
fi

exit "$exit_code"
