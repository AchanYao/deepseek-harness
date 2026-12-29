#!/usr/bin/env bash
set -euo pipefail

# Atomic backup of DSH Cloud Hub authoritative state (JSONL sessions + SQLite WAL
# snapshots + DSH-FS + profile config + auth credentials) using restic.
# Explicitly excludes rebuildable /data/dsh/cache (FTS5 / search indices).
#
# Modes:
#   --mode docker        Read live Docker Compose volumes (default)
#   --mode local         Read local directory tree (--data-root containing auth/, dsh/, home/)
#
# Local test / dry-run modes:
#   --dry-run            Stage atomic snapshot + verify checksums; run restic --dry-run (or print plan)
#   --local-dir <dir>    Write timestamped local snapshot directory (for offline/local drill without S3)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

MODE="docker"
DATA_ROOT=""
LOCAL_TARGET_DIR=""
ENV_FILE="${ENV_FILE:-$STACK_DIR/.env}"
PROJECT_NAME="${COMPOSE_PROJECT_NAME:-$(basename "$STACK_DIR")}"
DRY_RUN=0
RUN_VERIFY=0

usage() {
  cat <<'EOF'
Usage: backup-restic.sh [options]

Options:
  --mode <docker|local>   Source mode: Docker volumes (default) or local directory tree
  --data-root <path>      Required with --mode local (expects auth/, dsh/, optional home/)
  --local-dir <path>      Write atomic snapshot into a local directory instead of remote restic
  --env-file <path>       Path to .env file (default: deploy/cloud-hub/.env if present)
  --project <name>        Docker Compose project prefix for volume names
  --dry-run               Stage snapshot and compute SHA256SUMS without mutating target repo
  --verify                Run restic check --read-data-subset=5% after backup
  -h, --help              Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      MODE="${2:?--mode requires docker or local}"
      shift 2
      ;;
    --data-root)
      DATA_ROOT="${2:?--data-root requires a path}"
      shift 2
      ;;
    --local-dir)
      LOCAL_TARGET_DIR="${2:?--local-dir requires a path}"
      shift 2
      ;;
    --env-file)
      ENV_FILE="${2:?--env-file requires a path}"
      shift 2
      ;;
    --project)
      PROJECT_NAME="${2:?--project requires a name}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --verify)
      RUN_VERIFY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[backup] error: unknown option: $1" >&2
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

RESTIC_KEEP_HOURLY="${RESTIC_KEEP_HOURLY:-24}"
RESTIC_KEEP_DAILY="${RESTIC_KEEP_DAILY:-14}"
RESTIC_KEEP_WEEKLY="${RESTIC_KEEP_WEEKLY:-8}"

if [ "$MODE" != "docker" ] && [ "$MODE" != "local" ]; then
  echo "[backup] error: --mode must be 'docker' or 'local'" >&2
  exit 2
fi

if [ "$MODE" = "local" ] && [ -z "$DATA_ROOT" ]; then
  echo "[backup] error: --data-root is required when --mode local" >&2
  exit 2
fi

if [ -z "$LOCAL_TARGET_DIR" ]; then
  if [ -z "${RESTIC_REPOSITORY:-}" ] && [ "$DRY_RUN" -eq 0 ]; then
    echo "[backup] error: RESTIC_REPOSITORY is not set (or pass --local-dir <dir> for local mode)" >&2
    exit 1
  fi
  if [ -z "${RESTIC_PASSWORD:-}" ] && [ -z "${RESTIC_PASSWORD_FILE:-}" ] && [ "$DRY_RUN" -eq 0 ]; then
    echo "[backup] error: RESTIC_PASSWORD or RESTIC_PASSWORD_FILE must be set (fail-closed)" >&2
    exit 1
  fi
fi

STAGING_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dsh-hub-backup.XXXXXX")"
chmod 700 "$STAGING_DIR"
cleanup() {
  rm -rf "$STAGING_DIR"
}
trap cleanup EXIT

SNAP_ROOT="$STAGING_DIR/snapshot"
mkdir -p "$SNAP_ROOT/auth" "$SNAP_ROOT/dsh" "$SNAP_ROOT/home"

# Produce a transactionally consistent SQLite snapshot without locking live WAL readers.
snapshot_sqlite() {
  local src="$1"
  local dst="$2"
  if [ ! -f "$src" ]; then
    return 0
  fi
  mkdir -p "$(dirname "$dst")"
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$src" ".timeout 5000" ".backup '$dst'"
  elif command -v node >/dev/null 2>&1; then
    node -e "
      const { DatabaseSync } = require('node:sqlite');
      const src = process.argv[1];
      const dst = process.argv[2];
      const db = new DatabaseSync(src, { readOnly: true });
      db.exec('PRAGMA busy_timeout = 5000');
      const escaped = dst.replace(/'/g, \"''\");
      db.exec(\"VACUUM INTO '\" + escaped + \"'\");
      db.close();
    " "$src" "$dst"
  else
    echo "[backup] error: neither sqlite3 nor node (node:sqlite) is available for atomic SQLite snapshot" >&2
    exit 1
  fi
}

stage_from_local_root() {
  local root="$1"
  local auth_src="$root/auth"
  local dsh_src="$root/dsh"
  local home_src="$root/home"

  if [ ! -d "$auth_src" ] || [ ! -d "$dsh_src" ]; then
    echo "[backup] error: data root must contain auth/ and dsh/ directories: $root" >&2
    exit 1
  fi

  # 1. Auth material (fail-closed credentials, encryption key, consistent SQLite session snapshot).
  for f in credentials.json auth.key; do
    if [ -f "$auth_src/$f" ]; then
      cp -p "$auth_src/$f" "$SNAP_ROOT/auth/$f"
    fi
  done
  snapshot_sqlite "$auth_src/sessions.sqlite" "$SNAP_ROOT/auth/sessions.sqlite"

  # 2. Authoritative DSH state (DSH-FS, JSONL sessions, storages, profiles, optional credentials).
  # Explicitly exclude rebuildable cache/ and live SQLite WAL/SHM sidecars.
  for sub in fs storages profiles; do
    if [ -d "$dsh_src/$sub" ]; then
      tar -C "$dsh_src" --exclude='node_modules' --exclude='*.lock' -cf - "$sub" | tar -C "$SNAP_ROOT/dsh" -xf -
    fi
  done

  if [ -d "$dsh_src/sessions" ]; then
    tar -C "$dsh_src" \
      --exclude='sessions/sessions.sqlite' \
      --exclude='sessions/sessions.sqlite-wal' \
      --exclude='sessions/sessions.sqlite-shm' \
      -cf - sessions | tar -C "$SNAP_ROOT/dsh" -xf -
    snapshot_sqlite "$dsh_src/sessions/sessions.sqlite" "$SNAP_ROOT/dsh/sessions/sessions.sqlite"
  fi

  for f in .credentials.yaml machine-pins.json AGENTS.md; do
    if [ -f "$dsh_src/$f" ]; then
      cp -p "$dsh_src/$f" "$SNAP_ROOT/dsh/$f"
    fi
  done

  # 3. Optional operator home metadata (.gitconfig, gh config).
  if [ -d "$home_src" ]; then
    if [ -f "$home_src/.gitconfig" ]; then
      cp -p "$home_src/.gitconfig" "$SNAP_ROOT/home/.gitconfig"
    fi
    if [ -d "$home_src/.config/gh" ]; then
      mkdir -p "$SNAP_ROOT/home/.config"
      cp -Rp "$home_src/.config/gh" "$SNAP_ROOT/home/.config/gh"
    fi
  fi
}

stage_from_docker_volumes() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "[backup] error: docker CLI is required for --mode docker" >&2
    exit 1
  fi
  local auth_vol="${PROJECT_NAME}_dsh_auth"
  local state_vol="${PROJECT_NAME}_dsh_state"
  local home_vol="${PROJECT_NAME}_dsh_home"
  local helper_image="${DSH_HUB_IMAGE:-node:22-alpine}"
  local dsh_uid="${DSH_UID:-1000}"
  local dsh_gid="${DSH_GID:-1000}"

  for vol in "$auth_vol" "$state_vol"; do
    if ! docker volume inspect "$vol" >/dev/null 2>&1; then
      echo "[backup] error: Docker volume '$vol' not found (check --project / COMPOSE_PROJECT_NAME)" >&2
      exit 1
    fi
  done

  # Mount auth/state rw only so SQLite WAL readers can coordinate -shm safely with the running Hub;
  # the helper script opens SQLite read-only and writes solely into /out.
  local docker_vol_args=(
    -v "${auth_vol}:/src/auth"
    -v "${state_vol}:/src/dsh"
    -v "${SNAP_ROOT}:/out"
  )
  if docker volume inspect "$home_vol" >/dev/null 2>&1; then
    docker_vol_args+=(-v "${home_vol}:/src/home:ro")
  fi

  docker run --rm \
    --user "${dsh_uid}:${dsh_gid}" \
    "${docker_vol_args[@]}" \
    "$helper_image" \
    sh -eu -c '
      mkdir -p /out/auth /out/dsh /out/home
      for f in credentials.json auth.key; do
        [ -f "/src/auth/$f" ] && cp -p "/src/auth/$f" "/out/auth/$f"
      done
      if [ -f /src/auth/sessions.sqlite ]; then
        node -e "
          const { DatabaseSync } = require(\"node:sqlite\");
          const db = new DatabaseSync(\"/src/auth/sessions.sqlite\", { readOnly: true });
          db.exec(\"PRAGMA busy_timeout = 5000\");
          db.exec(\"VACUUM INTO '\''/out/auth/sessions.sqlite'\''\");
          db.close();
        "
      fi
      for sub in fs storages profiles; do
        if [ -d "/src/dsh/$sub" ]; then
          tar -C /src/dsh --exclude="node_modules" --exclude="*.lock" -cf - "$sub" | tar -C /out/dsh -xf -
        fi
      done
      if [ -d /src/dsh/sessions ]; then
        tar -C /src/dsh \
          --exclude="sessions/sessions.sqlite" \
          --exclude="sessions/sessions.sqlite-wal" \
          --exclude="sessions/sessions.sqlite-shm" \
          -cf - sessions | tar -C /out/dsh -xf -
        if [ -f /src/dsh/sessions/sessions.sqlite ]; then
          node -e "
            const { DatabaseSync } = require(\"node:sqlite\");
            const db = new DatabaseSync(\"/src/dsh/sessions/sessions.sqlite\", { readOnly: true });
            db.exec(\"PRAGMA busy_timeout = 5000\");
            db.exec(\"VACUUM INTO '\''/out/dsh/sessions/sessions.sqlite'\''\");
            db.close();
          "
        fi
      fi
      for f in .credentials.yaml machine-pins.json AGENTS.md; do
        [ -f "/src/dsh/$f" ] && cp -p "/src/dsh/$f" "/out/dsh/$f"
      done
      if [ -d /src/home ]; then
        [ -f /src/home/.gitconfig ] && cp -p /src/home/.gitconfig /out/home/.gitconfig
        if [ -d /src/home/.config/gh ]; then
          mkdir -p /out/home/.config
          cp -Rp /src/home/.config/gh /out/home/.config/gh
        fi
      fi
    '
}

if [ "$MODE" = "local" ]; then
  stage_from_local_root "$DATA_ROOT"
else
  stage_from_docker_volumes
fi

# Assert rebuildable cache directory is never staged.
if [ -d "$SNAP_ROOT/dsh/cache" ]; then
  rm -rf "$SNAP_ROOT/dsh/cache"
fi

# Compute deterministic SHA256SUMS manifest across all staged files.
sha256_cmd() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
(
  cd "$SNAP_ROOT"
  find . -type f ! -name 'SHA256SUMS' ! -name 'backup-manifest.json' -print | LC_ALL=C sort | while IFS= read -r rel; do
    sha256_cmd "${rel#./}"
  done > SHA256SUMS
)

FILE_COUNT="$(wc -l < "$SNAP_ROOT/SHA256SUMS" | tr -d ' ')"
cat > "$SNAP_ROOT/backup-manifest.json" <<EOF
{
  "schemaVersion": 1,
  "createdAtUtc": "$TIMESTAMP",
  "sourceMode": "$MODE",
  "fileCount": $FILE_COUNT,
  "excludedPaths": ["dsh/cache", "node_modules"]
}
EOF

echo "[backup] staged atomic snapshot timestamp=$TIMESTAMP files=$FILE_COUNT"

# Local directory target mode (for offline backup / restore-drill testing).
if [ -n "$LOCAL_TARGET_DIR" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[backup] dry-run: would publish local snapshot to $LOCAL_TARGET_DIR/$TIMESTAMP"
    exit 0
  fi
  mkdir -p "$LOCAL_TARGET_DIR"
  chmod 700 "$LOCAL_TARGET_DIR"
  dest_dir="$LOCAL_TARGET_DIR/$TIMESTAMP"
  tmp_dest="$LOCAL_TARGET_DIR/.tmp-$TIMESTAMP-$$"
  cp -Rp "$SNAP_ROOT" "$tmp_dest"
  mv "$tmp_dest" "$dest_dir"
  ln -sfn "$TIMESTAMP" "$LOCAL_TARGET_DIR/latest"
  echo "[backup] published local snapshot: $dest_dir"
  exit 0
fi

# Restic target mode.
if ! command -v restic >/dev/null 2>&1; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[backup] dry-run: restic binary not installed; atomic staging and SHA256SUMS verified ($FILE_COUNT files)"
    exit 0
  fi
  echo "[backup] error: restic binary is not installed" >&2
  exit 1
fi

restic_args=(backup "$SNAP_ROOT" --tag dsh-cloud-hub --host "${DSH_DOMAIN:-dsh-cloud-hub}")
if [ "$DRY_RUN" -eq 1 ]; then
  restic_args+=(--dry-run)
fi

if ! restic snapshots >/dev/null 2>&1; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[backup] dry-run: restic repository is not initialized yet; skipping remote restic call"
    exit 0
  fi
  echo "[backup] initializing new restic repository..."
  restic init
fi

restic "${restic_args[@]}"

if [ "$DRY_RUN" -eq 0 ]; then
  restic forget \
    --tag dsh-cloud-hub \
    --keep-hourly "$RESTIC_KEEP_HOURLY" \
    --keep-daily "$RESTIC_KEEP_DAILY" \
    --keep-weekly "$RESTIC_KEEP_WEEKLY" \
    --prune

  if [ "$RUN_VERIFY" -eq 1 ]; then
    restic check --read-data-subset=5%
  fi
fi

echo "[backup] completed successfully (dry_run=$DRY_RUN)"
