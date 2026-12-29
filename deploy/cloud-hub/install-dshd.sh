#!/usr/bin/env bash
# DeepSeek Harness (dshd) standalone daemon installer for macOS and Linux (x86_64 / arm64).
# Enforces SHA-256 verification, isolated profile directories, modern launchctl bootstrap
# gui/$(id -u) / systemd --user units, and ZERO pairing tokens in URLs, argv, or unit files.

set -euo pipefail

VERSION="${DSHD_VERSION:-0.4.0-rc.1}"
HUB_URL="${DSH_HUB_URL:-}"
RELEASE_BASE_URL="${DSHD_RELEASE_BASE_URL:-}"
INSTALL_DIR="${DSHD_INSTALL_DIR:-$HOME/.local/bin}"
PROFILE_DIR="${DSH_DAEMON_HOME:-$HOME/.dsh/daemon}"
REGISTER_SERVICE=1
ENABLE_LINGER=0
SKIP_DOWNLOAD=0

usage() {
  cat <<'EOF'
Usage: install-dshd.sh [options]

Options:
  --hub-url <https://...>       Cloud Hub base URL hosting /releases/dshd/ artifacts
  --release-url <https://...>   Override base URL for dshd release artifacts
  --version <semver>            Target dshd version (default: 0.4.0-rc.1)
  --install-dir <dir>           Binary install directory (default: ~/.local/bin)
  --profile-dir <dir>           Isolated dshd state directory (default: ~/.dsh/daemon)
  --no-service                  Install binary only; skip launchd / systemd service setup
  --linger                      Enable Linux systemd user linger (loginctl enable-linger)
  --skip-download               Use existing binary at <install-dir>/dshd (service setup only)
  -h, --help                    Show this help text

Security:
  Never pass pairing tokens in URLs, query strings, CLI arguments, or OS unit files.
  After installation, pair securely via stdin:
    printf '%s\n' "$DSH_PAIR_TOKEN" | dsh daemon join --stdin-token
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --hub-url)
      HUB_URL="$2"
      shift 2
      ;;
    --release-url)
      RELEASE_BASE_URL="$2"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --profile-dir|--data-dir)
      PROFILE_DIR="$2"
      shift 2
      ;;
    --no-service)
      REGISTER_SERVICE=0
      shift
      ;;
    --linger)
      ENABLE_LINGER=1
      shift
      ;;
    --skip-download)
      SKIP_DOWNLOAD=1
      shift
      ;;
    --token|--token=*|--join|--join=*|dsh_pair_v1_*|dshj_v1_*|dsh_ak_v1_*)
      echo "error: refusing pairing secret in installer arguments (prevents shell history / ps leaks)." >&2
      echo "Pair after installation via: printf '%s\\n' \"\$TOKEN\" | dsh daemon join --stdin-token" >&2
      exit 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_os() {
  case "$(uname -s)" in
    Darwin) echo "darwin" ;;
    Linux) echo "linux" ;;
    *)
      echo "error: unsupported OS: $(uname -s)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "x64" ;;
    arm64|aarch64) echo "arm64" ;;
    *)
      echo "error: unsupported architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum is installed." >&2
    exit 1
  fi
}

sha256_string() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum is installed." >&2
    exit 1
  fi
}

OS="$(detect_os)"
ARCH="$(detect_arch)"

mkdir -p "$INSTALL_DIR"
mkdir -p "$PROFILE_DIR"
chmod 700 "$PROFILE_DIR"
PROFILE_DIR="$(cd "$PROFILE_DIR" && pwd -P)"
INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd -P)"
BINARY_PATH="${INSTALL_DIR}/dshd"

if [ "$SKIP_DOWNLOAD" -eq 0 ]; then
  if [ -z "$RELEASE_BASE_URL" ]; then
    if [ -n "$HUB_URL" ]; then
      RELEASE_BASE_URL="${HUB_URL%/}/releases/dshd"
    else
      echo "error: specify --hub-url <https://...> or --release-url <https://...> (or --skip-download)." >&2
      exit 2
    fi
  fi

  case "$RELEASE_BASE_URL" in
    https://*) ;;
    *)
      echo "error: release URL must use https:// (got: $RELEASE_BASE_URL)" >&2
      exit 2
      ;;
  esac

  ARTIFACT="dshd-${VERSION}-${OS}-${ARCH}"
  ARTIFACT_URL="${RELEASE_BASE_URL%/}/${ARTIFACT}"
  CHECKSUM_URL="${ARTIFACT_URL}.sha256"

  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  echo "Downloading ${ARTIFACT_URL} ..."
  curl -fsSL "$ARTIFACT_URL" -o "${TMP_DIR}/${ARTIFACT}"
  curl -fsSL "$CHECKSUM_URL" -o "${TMP_DIR}/${ARTIFACT}.sha256"

  EXPECTED_SHA="$(awk '{print $1}' "${TMP_DIR}/${ARTIFACT}.sha256" | tr '[:upper:]' '[:lower:]')"
  ACTUAL_SHA="$(sha256_file "${TMP_DIR}/${ARTIFACT}" | tr '[:upper:]' '[:lower:]')"

  if [ -z "$EXPECTED_SHA" ] || [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
    echo "error: SHA-256 verification failed for ${ARTIFACT}" >&2
    echo "  expected: ${EXPECTED_SHA}" >&2
    echo "  actual:   ${ACTUAL_SHA}" >&2
    exit 1
  fi

  chmod 0755 "${TMP_DIR}/${ARTIFACT}"
  mv -f "${TMP_DIR}/${ARTIFACT}" "$BINARY_PATH"
  echo "Verified and installed dshd ${VERSION} (${OS}/${ARCH}) to ${BINARY_PATH}"
else
  if [ ! -x "$BINARY_PATH" ]; then
    echo "error: --skip-download specified but ${BINARY_PATH} is missing or not executable." >&2
    exit 1
  fi
fi

if [ "$REGISTER_SERVICE" -eq 1 ]; then
  PROFILE_HASH12="$(sha256_string "$PROFILE_DIR" | cut -c1-12)"

  if [ "$OS" = "darwin" ]; then
    SERVICE_LABEL="me.dsh.dshd.${PROFILE_HASH12}"
    PLIST_DIR="${HOME}/Library/LaunchAgents"
    PLIST_PATH="${PLIST_DIR}/${SERVICE_LABEL}.plist"
    mkdir -p "$PLIST_DIR"

    TMP_PLIST="${PLIST_PATH}.tmp.$$"
    (
      umask 077
      cat > "$TMP_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${SERVICE_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${BINARY_PATH}</string>
    <string>run</string>
    <string>--profile-dir</string>
    <string>${PROFILE_DIR}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>DSH_DAEMON_HOME</key>
    <string>${PROFILE_DIR}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>/dev/null</string>
  <key>StandardErrorPath</key>
  <string>/dev/null</string>
</dict>
</plist>
EOF
    )
    mv -f "$TMP_PLIST" "$PLIST_PATH"
    GUI_DOMAIN="gui/$(id -u)"
    launchctl bootout "${GUI_DOMAIN}/${SERVICE_LABEL}" >/dev/null 2>&1 || true
    launchctl bootstrap "$GUI_DOMAIN" "$PLIST_PATH"
    echo "Registered macOS LaunchAgent ${SERVICE_LABEL} via launchctl bootstrap ${GUI_DOMAIN}"
  elif [ "$OS" = "linux" ]; then
    SERVICE_NAME="dshd-${PROFILE_HASH12}.service"
    UNIT_DIR="${HOME}/.config/systemd/user"
    UNIT_PATH="${UNIT_DIR}/${SERVICE_NAME}"
    mkdir -p "$UNIT_DIR"

    TMP_UNIT="${UNIT_PATH}.tmp.$$"
    (
      umask 077
      cat > "$TMP_UNIT" <<EOF
[Unit]
Description=DeepSeek Harness Daemon (${PROFILE_HASH12})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart="${BINARY_PATH}" run --profile-dir "${PROFILE_DIR}"
Environment="DSH_DAEMON_HOME=${PROFILE_DIR}"
Environment=MALLOC_ARENA_MAX=2
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
EOF
    )
    mv -f "$TMP_UNIT" "$UNIT_PATH"
    systemctl --user daemon-reload
    systemctl --user enable --now "$SERVICE_NAME"
    if [ "$ENABLE_LINGER" -eq 1 ] && command -v loginctl >/dev/null 2>&1; then
      loginctl enable-linger "$USER" || true
    fi
    echo "Registered Linux systemd --user unit ${SERVICE_NAME}"
  fi
fi

cat <<EOF

Installation complete!
  Binary:      ${BINARY_PATH}
  Profile Dir: ${PROFILE_DIR} (0700)

Next step — pair this machine without leaking tokens into shell history or argv:
  1. In your Cloud Hub Web UI, open Settings -> Machines -> Add Machine and copy the 30-minute pairing token.
  2. Pipe the token via stdin (replace <TOKEN> using a private prompt or file):
       dsh daemon join --stdin-token --profile-dir "${PROFILE_DIR}"
     or with standalone dshd:
       "${BINARY_PATH}" join --stdin-token --profile-dir "${PROFILE_DIR}"
  3. Confirm the 64-bit 4x4 uppercase hex SAS code matches your Cloud Hub Web UI.
  4. Verify daemon health:
       dsh daemon doctor --profile-dir "${PROFILE_DIR}"
EOF
