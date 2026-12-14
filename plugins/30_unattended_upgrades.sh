#!/usr/bin/env bash
# ==============================================================================
# plugins/30_unattended_upgrades.sh - Batch 30 | required
# Unattended security upgrades, APT health check hook, journald retention limits
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="30_unattended_upgrades"
PLUGIN_BATCH="30"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="Automatic security upgrades, Docker origin, APT health hook, journald limits"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cmd_apply() {
  cat <<'EOF' > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

  cat <<'EOF' > /etc/apt/apt.conf.d/51-custom-reboot
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF

  cat <<'EOF' > /etc/apt/apt.conf.d/52-docker-origin
Unattended-Upgrade::Origins-Pattern {
    "origin=Docker,label=Docker CE";
};
EOF

  cat <<'EOF' > /usr/local/sbin/check-apt-upgrade.sh
#!/usr/bin/env bash
set -euo pipefail
STAMP="/var/lib/apt/periodic/unattended-upgrades-stamp"
LOG="/var/log/unattended-upgrades/unattended-upgrades.log"

notify_if_present() {
  if [[ -x /usr/local/sbin/vps-notify.sh ]]; then
    /usr/local/sbin/vps-notify.sh "$1" "$2" || true
  fi
}

if [[ ! -f "$STAMP" ]] || [[ -n "$(find "$STAMP" -mtime +2)" ]]; then
  notify_if_present "APT Upgrade Stale on $(hostname)" "No successful unattended-upgrade in >48h."
  exit 1
fi

TODAY="$(date -u +%Y-%m-%d)"
YESTERDAY="$(date -u -d 'yesterday' +%Y-%m-%d)"
if [[ -f "$LOG" ]] && grep -E "^(${TODAY}|${YESTERDAY}).* ERROR " "$LOG" >/dev/null; then
  ERR_LINE="$(grep -E "^(${TODAY}|${YESTERDAY}).* ERROR " "$LOG" | tail -n 1)"
  notify_if_present "APT Upgrade Error on $(hostname)" "$ERR_LINE"
  exit 1
fi
EOF
  chmod 0700 /usr/local/sbin/check-apt-upgrade.sh

  install -d -m 0755 /etc/systemd/system/apt-daily-upgrade.service.d
  cat <<'EOF' > /etc/systemd/system/apt-daily-upgrade.service.d/notify.conf
[Unit]
OnFailure=notify-failure@%n.service
[Service]
ExecStartPost=/usr/local/sbin/check-apt-upgrade.sh
EOF

  install -d -m 0755 /etc/systemd/journald.conf.d
  cat <<'EOF' > /etc/systemd/journald.conf.d/00-limits.conf
[Journal]
Storage=persistent
SystemMaxUse=300M
SystemKeepFree=2G
SystemMaxFileSize=50M
EOF

  systemctl daemon-reload
  systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
  systemctl restart systemd-journald
  ok "Unattended upgrades and journald retention limits configured"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local apt_cfg_dump="" apt_cfg_status="skipped"

  if [[ ! -f /etc/apt/apt.conf.d/20auto-upgrades || ! -f /etc/systemd/journald.conf.d/00-limits.conf ]]; then
    status="NOT_APPLIED"
    notes+=("missing:auto-upgrades-or-journald")
  else
    if [[ ! -f /etc/apt/apt.conf.d/51-custom-reboot ]]; then
      status="FAIL"; notes+=("missing:51-custom-reboot")
    fi
    if [[ ! -f /etc/apt/apt.conf.d/52-docker-origin ]]; then
      status="FAIL"; notes+=("missing:52-docker-origin")
    fi
    if [[ "$(svc_state apt-daily.timer)" != "active" ]]; then
      status="FAIL"; notes+=("apt-daily.timer!=active")
    fi
    if [[ "$(svc_state apt-daily-upgrade.timer)" != "active" ]]; then
      status="FAIL"; notes+=("apt-daily-upgrade.timer!=active")
    fi
    # Strictly read-only effective APT config check (zero stamp/log/lock writes)
    if command -v apt-config >/dev/null 2>&1; then
      if apt_cfg_dump="$(apt-config dump 2>/dev/null)"; then
        apt_cfg_status="ok"
        if ! grep -q '^APT::Periodic::Unattended-Upgrade "1";' <<< "$apt_cfg_dump"; then
          status="FAIL"; notes+=("apt-config:unattended!=1")
        fi
        if ! grep -q '^Unattended-Upgrade::Automatic-Reboot "true";' <<< "$apt_cfg_dump"; then
          status="FAIL"; notes+=("apt-config:auto-reboot!=true")
        fi
        if ! grep -q 'origin=Docker,label=Docker CE' <<< "$apt_cfg_dump"; then
          status="FAIL"; notes+=("apt-config:docker-origin-missing")
        fi
      else
        apt_cfg_status="fail"
        status="FAIL"; notes+=("apt-config-dump-failed")
      fi
    fi
  fi

  local summary="unattended_upgrades=${status} (apt_cfg=${apt_cfg_status})"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'APT_DAILY_TIMER=%s\n' "$(svc_state apt-daily.timer)"
    printf 'APT_DAILY_UPGRADE_TIMER=%s\n' "$(svc_state apt-daily-upgrade.timer)"
    printf 'APT_CONFIG_CHECK=%s\n' "$apt_cfg_status"
    cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || true
    cat /etc/apt/apt.conf.d/51-custom-reboot 2>/dev/null || true
    cat /etc/apt/apt.conf.d/52-docker-origin 2>/dev/null || true
    cat /etc/systemd/journald.conf.d/00-limits.conf 2>/dev/null || true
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
