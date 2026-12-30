#!/usr/bin/env bash
set -euo pipefail

# Non-destructive restore verification drill for DSH Cloud Hub backups.
# Restores a restic snapshot (or local-dir test snapshot) into an isolated 0700
# temporary directory and validates:
#   1. SHA256SUMS integrity across every restored file
#   2. Fail-closed auth material (credentials.json JSON, 32-byte auth.key, sessions.sqlite PRAGMA integrity_check)
#   3. Session JSONL parse validity and optional dsh/sessions/sessions.sqlite PRAGMA integrity_check
#   4. DSH-FS (dsh/fs) and profile config presence
#   5. Rebuildable dsh/cache exclusion

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

ENV_FILE="${ENV_FILE:-$STACK_DIR/.env}"
SNAPSHOT_ID="latest"
LOCAL_SOURCE_DIR=""
KEEP_DIR=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: restore-drill.sh [options]

Options:
  --snapshot <id|latest>  Restic snapshot ID to test (default: latest)
  --local-dir <path>      Restore from a local snapshot directory produced by backup-restic.sh --local-dir
  --env-file <path>       Path to .env file (default: deploy/cloud-hub/.env if present)
  --keep-dir <path>       Retain restored drill files at this directory instead of cleaning up
  --dry-run               Validate configuration and snapshot availability without extracting files
  -h, --help              Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --snapshot)
      SNAPSHOT_ID="${2:?--snapshot requires an ID or latest}"
      shift 2
      ;;
    --local-dir)
      LOCAL_SOURCE_DIR="${2:?--local-dir requires a path}"
      shift 2
      ;;
    --env-file)
      ENV_FILE="${2:?--env-file requires a path}"
      shift 2
      ;;
    --keep-dir)
      KEEP_DIR="${2:?--keep-dir requires a path}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[restore-drill] error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

START_EPOCH="$(date +%s)"

if [ -n "$KEEP_DIR" ]; then
  mkdir -p "$KEEP_DIR"
  chmod 700 "$KEEP_DIR"
  WORK_DIR="$KEEP_DIR"
  CLEANUP_WORK=0
else
  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dsh-hub-restore-drill.XXXXXX")"
  chmod 700 "$WORK_DIR"
  CLEANUP_WORK=1
fi

cleanup() {
  if [ "$CLEANUP_WORK" -eq 1 ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

SNAP_DIR=""

if [ -n "$LOCAL_SOURCE_DIR" ]; then
  target="$LOCAL_SOURCE_DIR/$SNAPSHOT_ID"
  if [ ! -d "$target" ]; then
    echo "[restore-drill] error: local snapshot directory not found: $target" >&2
    exit 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[restore-drill] dry-run: local snapshot verified at $target"
    exit 0
  fi
  cp -Rp "$target/." "$WORK_DIR/"
  SNAP_DIR="$WORK_DIR"
else
  if [ -z "${RESTIC_REPOSITORY:-}" ]; then
    echo "[restore-drill] error: RESTIC_REPOSITORY is not set (or pass --local-dir <path>)" >&2
    exit 1
  fi
  if [ -z "${RESTIC_PASSWORD:-}" ] && [ -z "${RESTIC_PASSWORD_FILE:-}" ]; then
    echo "[restore-drill] error: RESTIC_PASSWORD or RESTIC_PASSWORD_FILE must be set" >&2
    exit 1
  fi
  if ! command -v restic >/dev/null 2>&1; then
    echo "[restore-drill] error: restic binary is not installed" >&2
    exit 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    restic snapshots "$SNAPSHOT_ID" --tag dsh-cloud-hub
    echo "[restore-drill] dry-run: restic snapshot metadata verified"
    exit 0
  fi
  restic restore "$SNAPSHOT_ID" --tag dsh-cloud-hub --target "$WORK_DIR"
  manifest_path="$(find "$WORK_DIR" -maxdepth 4 -name 'backup-manifest.json' -print -quit)"
  if [ -z "$manifest_path" ]; then
    echo "[restore-drill] error: backup-manifest.json not found in restored snapshot" >&2
    exit 1
  fi
  SNAP_DIR="$(dirname "$manifest_path")"
fi

echo "[restore-drill] verifying restored snapshot at $SNAP_DIR"

# 1. Verify non-empty SHA256SUMS manifest.
if [ ! -s "$SNAP_DIR/SHA256SUMS" ]; then
  echo "[restore-drill] FAIL: SHA256SUMS missing or empty" >&2
  exit 1
fi
(
  cd "$SNAP_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS >/dev/null
  else
    shasum -a 256 -c SHA256SUMS >/dev/null
  fi
)
echo "[restore-drill] PASS: SHA256SUMS verified"

# 2. Verify cache exclusion.
if [ -d "$SNAP_DIR/dsh/cache" ]; then
  echo "[restore-drill] FAIL: rebuildable dsh/cache should not be present in backup" >&2
  exit 1
fi
echo "[restore-drill] PASS: dsh/cache excluded"

# 3. Verify SQLite integrity (auth/sessions.sqlite and optional dsh/sessions/sessions.sqlite).
verify_sqlite() {
  local db_path="$1"
  local label="$2"
  if [ ! -f "$db_path" ]; then
    return 0
  fi
  local result=""
  if command -v sqlite3 >/dev/null 2>&1; then
    result="$(sqlite3 "$db_path" "PRAGMA integrity_check;")"
  elif command -v node >/dev/null 2>&1; then
    result="$(node -e "
      const { DatabaseSync } = require('node:sqlite');
      const db = new DatabaseSync(process.argv[1], { readOnly: true });
      const row = db.prepare('PRAGMA integrity_check').get();
      db.close();
      process.stdout.write(String(Object.values(row)[0]));
    " "$db_path")"
  else
    echo "[restore-drill] FAIL: neither sqlite3 nor node available to check $label" >&2
    exit 1
  fi
  if [ "$result" != "ok" ]; then
    echo "[restore-drill] FAIL: SQLite integrity_check failed for $label: $result" >&2
    exit 1
  fi
  echo "[restore-drill] PASS: SQLite PRAGMA integrity_check=ok ($label)"
}

verify_sqlite "$SNAP_DIR/auth/sessions.sqlite" "auth/sessions.sqlite"
verify_sqlite "$SNAP_DIR/dsh/sessions/sessions.sqlite" "dsh/sessions/sessions.sqlite"

# 4. Verify auth credentials.json JSON syntax, auth.key length, and JSONL sessions.
node -e "
  const fs = require('node:fs');
  const path = require('node:path');
  const root = process.argv[1];

  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'backup-manifest.json'), 'utf8'));
  if (manifest.schemaVersion !== 1) throw new Error('unexpected manifest schemaVersion');

  const credsPath = path.join(root, 'auth', 'credentials.json');
  if (fs.existsSync(credsPath)) {
    const creds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
    if (!creds || typeof creds !== 'object') throw new Error('invalid credentials.json');
  }

  const keyPath = path.join(root, 'auth', 'auth.key');
  if (fs.existsSync(keyPath)) {
    const size = fs.statSync(keyPath).size;
    if (size !== 32) throw new Error('auth.key must be 32 bytes, got ' + size);
  }

  const sessionsDir = path.join(root, 'dsh', 'sessions');
  let jsonlFiles = 0;
  let jsonlLines = 0;
  if (fs.existsSync(sessionsDir)) {
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.jsonl')) {
          jsonlFiles++;
          const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/).filter((l) => l.trim().length > 0);
          for (const line of lines) {
            JSON.parse(line);
            jsonlLines++;
          }
        }
      }
    };
    walk(sessionsDir);
  }
  console.log('[restore-drill] PASS: auth + JSONL verified (jsonlFiles=' + jsonlFiles + ', jsonlLines=' + jsonlLines + ')');
" "$SNAP_DIR"

# 5. Check DSH-FS presence (warn if fresh empty deployment).
if [ -d "$SNAP_DIR/dsh/fs" ]; then
  echo "[restore-drill] PASS: dsh/fs directory present"
else
  echo "[restore-drill] WARN: dsh/fs directory not present in snapshot (expected only on uninitialized Hub)"
fi

ELAPSED="$(( $(date +%s) - START_EPOCH ))"
echo "[restore-drill] DRILL PASSED in ${ELAPSED}s (non-destructive; live volumes untouched)"
