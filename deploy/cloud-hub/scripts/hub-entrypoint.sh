#!/usr/bin/env bash
set -euo pipefail

# Strip blank/whitespace-only optional env vars injected by Docker Compose (VAR: ${VAR:-})
# so DSH's nullish defaults do not receive empty strings.
unset_if_blank() {
  local name="$1"
  if [ -n "${!name+x}" ]; then
    local val="${!name}"
    local trimmed="${val#"${val%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
    if [ -z "$trimmed" ]; then
      unset "$name"
    fi
  fi
}

for var in \
  DSH_BIND_HOST \
  DEEPSEEK_API_KEY DEEPSEEK_BASE_URL \
  OPENAI_API_KEY OPENAI_BASE_URL \
  ANTHROPIC_API_KEY ANTHROPIC_BASE_URL \
  GEMINI_API_KEY GEMINI_BASE_URL \
  OPENROUTER_API_KEY OPENROUTER_BASE_URL \
  GITHUB_TOKEN GIT_USER_NAME GIT_USER_EMAIL; do
  unset_if_blank "$var"
done

export HOME="${HOME:-/data/home}"
export DSH_HOME="${DSH_HOME:-/data/dsh}"
export DSH_AUTH_DIR="${DSH_AUTH_DIR:-/data/auth}"

DSH_PROFILE="${DSH_PROFILE:-web}"
DSH_PORT="${DSH_PORT:-3080}"
DSH_CLI_BIN="${DSH_CLI_BIN:-/app/apps/cli/lib/bin.js}"
DSH_POLICY_OVERLAY_FILE="${DSH_POLICY_OVERLAY_FILE:-/etc/dsh-hub/policy.overlay.yml}"

if [ ! -f "$DSH_CLI_BIN" ]; then
  echo "[dsh-hub] error: DSH CLI binary not found at $DSH_CLI_BIN" >&2
  exit 1
fi

if [ -z "${DSH_PUBLIC_URL:-}" ]; then
  echo "[dsh-hub] error: DSH_PUBLIC_URL must be set (fail-closed)" >&2
  exit 1
fi

if [ -z "${DSH_TRUSTED_HOSTS:-}" ]; then
  echo "[dsh-hub] error: DSH_TRUSTED_HOSTS must be set (fail-closed)" >&2
  exit 1
fi

mkdir -p "$HOME" "$DSH_HOME" "$DSH_AUTH_DIR"
chmod 700 "$DSH_AUTH_DIR"

# DSH rejects wildcard bind addresses (0.0.0.0 / ::) via isWildcardHost().
# Resolve one concrete non-loopback container IPv4 when DSH_BIND_HOST is unset.
bind_host="${DSH_BIND_HOST:-}"
if [ -z "$bind_host" ]; then
  bind_host="$(node -e "
    const os = require('node:os');
    for (const addrs of Object.values(os.networkInterfaces())) {
      const found = (addrs || []).find((a) => a.family === 'IPv4' && !a.internal);
      if (found) { process.stdout.write(found.address); process.exit(0); }
    }
    process.exit(1);
  ")" || {
    echo "[dsh-hub] error: failed to detect non-loopback IPv4 bind address; set DSH_BIND_HOST explicitly" >&2
    exit 1
  }
fi

case "$bind_host" in
  0.0.0.0|::|"::0"|"[::]")
    echo "[dsh-hub] error: wildcard DSH_BIND_HOST ($bind_host) is forbidden; bind one concrete interface address" >&2
    exit 1
    ;;
esac

launcher_args=(--profile "$DSH_PROFILE")
if [ -f "$DSH_POLICY_OVERLAY_FILE" ]; then
  launcher_args+=(--patch "$DSH_POLICY_OVERLAY_FILE")
fi

app_args=(
  --no-open
  --host "$bind_host"
  --port "$DSH_PORT"
  --public-url "$DSH_PUBLIC_URL"
)

# Split comma- or whitespace-separated trusted host authorities into repeatable flags.
IFS=', ' read -r -a raw_hosts <<< "$DSH_TRUSTED_HOSTS"
host_count=0
for authority in "${raw_hosts[@]}"; do
  if [ -n "$authority" ]; then
    app_args+=(--trusted-host "$authority")
    host_count=$((host_count + 1))
  fi
done

if [ "$host_count" -eq 0 ]; then
  echo "[dsh-hub] error: DSH_TRUSTED_HOSTS parsed to zero authorities (fail-closed)" >&2
  exit 1
fi

echo "[dsh-hub] starting profile=${DSH_PROFILE} bind=${bind_host}:${DSH_PORT} publicUrl=${DSH_PUBLIC_URL} trustedHosts=${host_count}" >&2
exec node "$DSH_CLI_BIN" "${launcher_args[@]}" "${app_args[@]}"
