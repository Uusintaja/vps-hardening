#!/usr/bin/env bash
# ==============================================================================
# plugins/00_system_base.sh - Batch 00 | required
# Debian 13 check, cloud-agent tightening, cloud-init freeze, UTC, base packages
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="00_system_base"
PLUGIN_BATCH="00"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="Debian 13 baseline, UTC timezone, cloud-init freeze, base security packages"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cmd_apply() {
  if [[ ! -f /etc/os-release ]]; then
    err "Missing /etc/os-release."
    exit 1
  fi
  # shellcheck disable=SC1091
  source /etc/os-release
  if [[ "${ID:-}" != "debian" || "${VERSION_ID:-}" != "13" ]]; then
    err "This suite targets Debian 13 (Trixie); detected ${PRETTY_NAME:-unknown}."
    exit 1
  fi
  local arch
  arch="$(dpkg --print-architecture)"
  if [[ "$arch" != "amd64" ]]; then
    err "This suite targets x86_64 (amd64); detected ${arch}."
    exit 1
  fi

  info "Host: $(hostname) | Kernel: $(uname -r) | Arch: ${arch}"

  # Freeze cloud-init network/SSH overrides if cloud-init is installed
  if [[ -d /etc/cloud/cloud.cfg.d ]]; then
    printf 'network: {config: disabled}\n' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
    printf 'ssh_pwauth: false\n' > /etc/cloud/cloud.cfg.d/99-hardening-ssh.cfg
    ok "cloud-init network and SSH overrides frozen"
  fi

  # Tighten common cloud guest agents if present (do not fail if absent)
  local agent
  for agent in qemu-guest-agent xe-daemon; do
    if systemctl is-active --quiet "$agent" 2>/dev/null; then
      info "Cloud guest agent active: ${agent} (kept running; verify provider console requirements)"
    fi
  done

  timedatectl set-timezone UTC 2>/dev/null || ln -sf /usr/share/zoneinfo/UTC /etc/localtime
  ok "Timezone set to UTC"

  apt_retry update
  apt_retry upgrade -y
  apt_retry install -y \
    sudo ca-certificates curl gnupg jq nftables dnsutils \
    unbound chrony systemd-zram-generator unattended-upgrades \
    apt-listchanges debsums restic rclone e2fsprogs iproute2

  if [[ -f /var/run/reboot-required ]]; then
    warn "Kernel or core library upgraded (/var/run/reboot-required exists). Reboot after Batch 00."
  fi
  ok "System base packages and UTC baseline complete"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local os_id="unknown" os_ver="unknown" tz="unknown"

  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    os_id="${ID:-unknown}"
    os_ver="${VERSION_ID:-unknown}"
  fi
  tz="$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo unknown)"

  if [[ "$os_id" != "debian" || "$os_ver" != "13" ]]; then
    status="FAIL"
    notes+=("os=${os_id}:${os_ver}")
  fi
  if [[ "$tz" != "UTC" && "$tz" != "Etc/UTC" ]]; then
    status="FAIL"
    notes+=("tz=${tz}")
  fi
  for bin in nft unbound chronyd restic rclone jq; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      if [[ "$status" == "PASS" ]]; then status="NOT_APPLIED"; fi
      notes+=("missing:${bin}")
    fi
  done

  local summary="os=${os_id}${os_ver}, tz=${tz}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'OS=%s %s\n' "$os_id" "$os_ver"
    printf 'TIMEZONE=%s\n' "$tz"
    printf 'REBOOT_REQUIRED=%s\n' "$(test -f /var/run/reboot-required && echo yes || echo no)"
  } >> "$detail_file"

  case "$status" in
    PASS)        return 0 ;;
    DEGRADED)    return 2 ;;
    NOT_APPLIED) return 3 ;;
    *)           return 1 ;;
  esac
}

case "${1:-}" in
  meta)   cmd_meta ;;
  apply)  cmd_apply ;;
  verify) cmd_verify "${2:?detail_file required}" ;;
  *) err "Usage: $0 {meta|apply|verify <detail_file>}"; exit 2 ;;
esac
