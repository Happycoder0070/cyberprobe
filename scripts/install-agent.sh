#!/usr/bin/env bash
# CyberProbe Debian 11/12/13 Agent Installer / Uninstaller (systemd)
#
# Install from remote release (mandatory SHA-256 verification):
#   sudo ./scripts/install-agent.sh install \
#     --server-url "wss://probe.example.com/ws/agent" \
#     --token "REPLACE_WITH_NODE_TOKEN" \
#     --asset-url "https://github.com/owner/cyberprobe/releases/download/v0.5.0/cyberprobe-agent-linux-amd64" \
#     --sha256 "REPLACE_WITH_64_HEX_SHA256" \
#     --public-key "REPLACE_WITH_ED25519_PUBLIC_KEY_B64"
#
# Install from a local pre-verified binary:
#   sudo ./scripts/install-agent.sh install \
#     --server-url "wss://probe.example.com/ws/agent" \
#     --token "REPLACE_WITH_NODE_TOKEN" \
#     --local-bin "./dist/cyberprobe-agent-linux-amd64"
#
# Uninstall:
#   sudo ./scripts/install-agent.sh uninstall [--purge]

set -euo pipefail

SERVICE_NAME="cyberprobe-agent"
BIN_PATH="/usr/local/bin/cyberprobe-agent"
CONFIG_DIR="/etc/cyberprobe"
CONFIG_PATH="${CONFIG_DIR}/agent.yaml"
UNIT_PATH="/etc/systemd/system/${SERVICE_NAME}.service"

usage() {
  cat <<'EOF'
Usage:
  install-agent.sh install [options]
    --server-url URL      Control-plane WSS endpoint (e.g. wss://probe.example.com/ws/agent)
    --token TOKEN         Node authentication token issued by cyberprobe-server
    --asset-url URL       Remote binary download URL (requires --sha256)
    --mirror-url URL      Optional fallback mirror URL
    --sha256 HEX          Expected 64-char SHA-256 digest (mandatory for remote downloads)
    --local-bin PATH      Install from a local binary instead of downloading
    --rules-path PATH     Optional path to external YAML/JSON intrusion rules file
    --public-key B64      Optional Ed25519 release signing public key (base64)

  install-agent.sh uninstall [--purge]
    --purge               Also remove /etc/cyberprobe configuration directory
EOF
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "[error] Please run as root (e.g. with sudo)." >&2
    exit 1
  fi
}

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "${raw}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "[error] Unsupported CPU architecture: ${raw}" >&2
      exit 1
      ;;
  esac
}

download_file() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 10 --max-time 120 -o "${dest}" "${url}"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "${dest}" "${url}"
  else
    echo "[error] Neither curl nor wget is installed." >&2
    return 1
  fi
}

verify_sha256() {
  local file="$1"
  local expected
  expected="$(echo "$2" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "${expected}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "[error] Invalid SHA-256 digest (must be 64 lowercase hex characters)." >&2
    return 1
  fi
  local actual
  actual="$(sha256sum "${file}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "[error] SHA-256 mismatch! Expected ${expected}, got ${actual}. Refusing to install." >&2
    return 1
  fi
  echo "[ok] SHA-256 verified."
}

cmd_install() {
  require_root
  local server_url="" token="" asset_url="" mirror_url="" sha256="" local_bin="" rules_path="" public_key=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --server-url) server_url="${2:-}"; shift 2 ;;
      --token) token="${2:-}"; shift 2 ;;
      --asset-url) asset_url="${2:-}"; shift 2 ;;
      --mirror-url) mirror_url="${2:-}"; shift 2 ;;
      --sha256) sha256="${2:-}"; shift 2 ;;
      --local-bin) local_bin="${2:-}"; shift 2 ;;
      --rules-path) rules_path="${2:-}"; shift 2 ;;
      --public-key) public_key="${2:-}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "[error] Unknown option: $1" >&2; usage; exit 1 ;;
    esac
  done

  if [[ -z "${server_url}" || -z "${token}" || "${token}" == "REPLACE_WITH_NODE_TOKEN" ]]; then
    echo "[error] --server-url and a real --token are required." >&2
    exit 1
  fi

  local arch tmp_bin
  arch="$(detect_arch)"
  tmp_bin="$(mktemp /tmp/cyberprobe-agent.XXXXXX)"
  trap 'rm -f "${tmp_bin}"' EXIT

  if [[ -n "${local_bin}" ]]; then
    if [[ ! -f "${local_bin}" ]]; then
      echo "[error] Local binary not found: ${local_bin}" >&2
      exit 1
    fi
    cp "${local_bin}" "${tmp_bin}"
    if [[ -n "${sha256}" ]]; then
      verify_sha256 "${tmp_bin}" "${sha256}"
    fi
  else
    if [[ -z "${asset_url}" || -z "${sha256}" ]]; then
      echo "[error] Remote install requires both --asset-url and --sha256 (or use --local-bin)." >&2
      exit 1
    fi
    echo "[info] Downloading agent binary for linux/${arch}..."
    if ! download_file "${asset_url}" "${tmp_bin}"; then
      if [[ -n "${mirror_url}" ]]; then
        echo "[warn] Primary download failed; trying fallback mirror..."
        download_file "${mirror_url}" "${tmp_bin}"
      else
        echo "[error] Failed to download from ${asset_url}" >&2
        exit 1
      fi
    fi
    verify_sha256 "${tmp_bin}" "${sha256}"
  fi

  chmod 0755 "${tmp_bin}"
  mv -f "${tmp_bin}" "${BIN_PATH}"
  trap - EXIT

  install -d -m 0750 "${CONFIG_DIR}"
  if [[ -z "${public_key}" ]]; then
    public_key="REPLACE_WITH_ED25519_PUBLIC_KEY_B64"
  fi

  umask 077
  cat > "${CONFIG_PATH}" <<EOF
server_url: "${server_url}"
token: "${token}"
rules_path: "${rules_path}"
collect_interval_sec: 5
heartbeat_interval_sec: 15
detect_interval_sec: 15
disk_path: "/"
tls_insecure_skip_verify: false
upgrade:
  public_key: "${public_key}"
  service_name: "${SERVICE_NAME}"
  health_check_timeout_sec: 15
  binary_path: "${BIN_PATH}"
EOF
  chmod 0600 "${CONFIG_PATH}"

  cat > "${UNIT_PATH}" <<EOF
[Unit]
Description=CyberProbe Lightweight Host Telemetry & Security Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} -config ${CONFIG_PATH}
Restart=on-failure
RestartSec=5s
# Low-resource guardrails for 512MB-1GB RAM Debian VPS nodes
MemoryMax=96M
CPUQuota=25%
NoNewPrivileges=false
PrivateTmp=false

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}"
  systemctl restart "${SERVICE_NAME}"
  echo "[ok] ${SERVICE_NAME} installed and started (linux/${arch})."
  systemctl --no-pager --full status "${SERVICE_NAME}" | head -n 12 || true
}

cmd_uninstall() {
  require_root
  local purge=0
  if [[ "${1:-}" == "--purge" ]]; then
    purge=1
  fi

  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
  fi
  rm -f "${UNIT_PATH}" "${BIN_PATH}" "${BIN_PATH}.bak" "${BIN_PATH}.upgrade-pending.json"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi
  if [[ "${purge}" -eq 1 ]]; then
    rm -rf "${CONFIG_DIR}"
    echo "[ok] ${SERVICE_NAME} uninstalled and ${CONFIG_DIR} purged."
  else
    echo "[ok] ${SERVICE_NAME} uninstalled. Config kept at ${CONFIG_DIR} (pass --purge to remove)."
  fi
}

main() {
  local cmd="${1:-}"
  shift || true
  case "${cmd}" in
    install) cmd_install "$@" ;;
    uninstall) cmd_uninstall "$@" ;;
    *) usage; exit 1 ;;
  esac
}

main "$@"
