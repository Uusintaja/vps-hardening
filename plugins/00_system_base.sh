#!/usr/bin/env bash
# ==============================================================================
# plugins/00_system_base.sh - Batch 00 | required
# Debian 13 check, cloud-init.disabled, qemu-ga RPC tightening, UTC, base pkgs
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="00_system_base"
PLUGIN_BATCH="00"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="Debian 13 baseline, UTC, cloud-init.disabled, qemu-ga tightening, base packages"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

tighten_qemu_ga() {
  if ! dpkg-query -W -f='${Status}\n' qemu-guest-agent 2>/dev/null | grep -q 'install ok installed'; then
    ok "qemu-guest-agent is not installed"
    return 0
  fi

  local action="${HARDEN_QGA_ACTION:-}"
  if [[ -z "$action" ]]; then
    warn "Detected installed qemu-guest-agent."
    info "Choose action: 1) purge package  2) keep and block exec/file RPCs (default)  3) skip"
    local qga_choice=""
    tty_read qga_choice "Select [1/2/3] (default 2): " 0 0 || qga_choice="2"
    case "${qga_choice:-2}" in
      1) action="purge" ;;
      3) action="skip" ;;
      *) action="tighten" ;;
    esac
  fi

  case "$action" in
    purge)
      apt_retry purge -y qemu-guest-agent
      ok "Purged qemu-guest-agent"
      ;;
    tighten)
      install -d -m 0755 /etc/qemu
      cat <<'EOF' > /etc/qemu/qemu-ga.conf
[general]
block-rpcs=guest-exec,guest-exec-status,guest-file-open,guest-file-read,guest-file-write,guest-file-close
EOF
      chmod 0644 /etc/qemu/qemu-ga.conf
      systemctl restart qemu-guest-agent 2>/dev/null || true
      ok "Tightened /etc/qemu/qemu-ga.conf (blocked guest-exec and guest-file-* RPCs)"
      ;;
    skip)
      info "Skipped qemu-guest-agent modification by choice"
      ;;
    *)
      err "Invalid HARDEN_QGA_ACTION='${action}' (expected purge|tighten|skip)."
      exit 1
      ;;
  esac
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

  # Freeze cloud-init completely (explicit disable sentinel + drop-ins if present)
  install -d -m 0755 /etc/cloud
  touch /etc/cloud/cloud-init.disabled
  if [[ -d /etc/cloud/cloud.cfg.d ]]; then
    printf 'network: {config: disabled}\n' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
    printf 'ssh_pwauth: false\n' > /etc/cloud/cloud.cfg.d/99-hardening-ssh.cfg
  fi
  ok "cloud-init disabled (/etc/cloud/cloud-init.disabled)"

  # Tighten or purge qemu-guest-agent if installed
  tighten_qemu_ga

  timedatectl set-timezone UTC 2>/dev/null || ln -sf /usr/share/zoneinfo/UTC /etc/localtime
  ok "Timezone set to UTC"

  apt_retry update
  apt_retry upgrade -y
  apt_retry install -y \
    sudo ca-certificates curl gnupg jq nftables dnsutils apparmor \
    unbound dns-root-data chrony systemd-zram-generator unattended-upgrades \
    apt-listchanges debsums e2fsprogs iproute2 logrotate \
    ssh-audit xz-utils

  if [[ -f /var/run/reboot-required ]]; then
    warn "Kernel or core library upgraded (/var/run/reboot-required exists). Reboot after Batch 00."
  fi
  ok "System base packages, cloud-init freeze, and UTC baseline complete"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local os_id="unknown" os_ver="unknown" tz="unknown"
  local cloud_disabled="no" qga_state="inactive" qga_conf="absent"

  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    os_id="${ID:-unknown}"
    os_ver="${VERSION_ID:-unknown}"
  fi
  tz="$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo unknown)"
  [[ -f /etc/cloud/cloud-init.disabled ]] && cloud_disabled="yes"
  qga_state="$(svc_state qemu-guest-agent.service)"
  [[ -f /etc/qemu/qemu-ga.conf ]] && qga_conf="present"

  if [[ "$os_id" != "debian" || "$os_ver" != "13" ]]; then
    status="FAIL"
    notes+=("os=${os_id}:${os_ver}")
  elif [[ "$cloud_disabled" != "yes" ]]; then
    status="NOT_APPLIED"
    notes+=("missing:/etc/cloud/cloud-init.disabled")
    if [[ "$tz" != "UTC" && "$tz" != "Etc/UTC" ]]; then
      notes+=("tz=${tz}")
    fi
  else
    if [[ "$tz" != "UTC" && "$tz" != "Etc/UTC" ]]; then
      status="FAIL"
      notes+=("tz=${tz}")
    fi
    local bin
    for bin in nft unbound chronyd jq xz aa-status apparmor_parser; do
      if ! command -v "$bin" >/dev/null 2>&1; then
        status="FAIL"
        notes+=("missing:${bin}")
      fi
    done
    if [[ "$qga_state" == "active" ]]; then
      if [[ "$qga_conf" != "present" ]] || ! grep -q 'block-rpcs=.*guest-exec' /etc/qemu/qemu-ga.conf 2>/dev/null; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("qemu-ga-untightened")
      fi
    fi
  fi

  local summary="os=${os_id}${os_ver}, tz=${tz}, cloud_disabled=${cloud_disabled}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'OS=%s %s\n' "$os_id" "$os_ver"
    printf 'TIMEZONE=%s\n' "$tz"
    printf 'CLOUD_INIT_DISABLED=%s\n' "$cloud_disabled"
    printf 'QEMU_GUEST_AGENT=%s (conf=%s)\n' "$qga_state" "$qga_conf"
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
