#!/usr/bin/env bash
# ==============================================================================
# plugins/30_unattended_upgrades.sh - Batch 30 | required
# Unattended security upgrades, mandatory off-peak auto-reboot with pre-reboot
# notice timer, fast 30s stop timeout, APT health hook, and journald limits.
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="30_unattended_upgrades"
PLUGIN_BATCH="30"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="Automatic security upgrades, mandatory windowed reboot + guard, journald limits"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

calc_guard_time() {
  local hhmm="$1"
  local hh="${hhmm%%:*}"
  local mm="${hhmm#*:}"
  local total=$(( 10#${hh} * 60 + 10#${mm} - 5 ))
  if (( total < 0 )); then
    total=$(( total + 1440 ))
  fi
  printf '%02d:%02d' "$(( total / 60 ))" "$(( total % 60 ))"
}

cmd_apply() {
  local reboot_time="${HARDEN_REBOOT_TIME:-04:30}"
  if [[ ! "$reboot_time" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]; then
    err "Invalid HARDEN_REBOOT_TIME='${reboot_time}' (expected 24h UTC HH:MM, e.g. 04:30)."
    exit 1
  fi
  local journal_retention="${HARDEN_JOURNAL_RETENTION:-7day}"
  if [[ ! "$journal_retention" =~ ^[0-9]+(s|sec|m|min|h|hour|d|day|days|w|week|weeks|month|months|y|year|years)$ ]]; then
    err "Invalid HARDEN_JOURNAL_RETENTION='${journal_retention}' (expected systemd timespan, e.g. 7day, 14d)."
    exit 1
  fi
  local guard_time
  guard_time="$(calc_guard_time "$reboot_time")"

  cat <<'EOF' > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

  # Security-first policy: off-peak automatic reboot is mandatory (no disable toggle).
  cat <<EOF > /etc/apt/apt.conf.d/51-custom-reboot
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "${reboot_time}";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
EOF

  cat <<'EOF' > /etc/apt/apt.conf.d/52-docker-origin
Unattended-Upgrade::Origins-Pattern {
    "origin=Docker,label=Docker CE";
};
EOF

  # Fast shutdown/reboot: cap systemd service stop wait to 30s (vs default 90s)
  install -d -m 0755 /etc/systemd/system.conf.d
  cat <<'EOF' > /etc/systemd/system.conf.d/90-harden-fast-reboot.conf
[Manager]
DefaultTimeoutStopSec=30s
EOF

  # Reboot notice guard: runs 5m before reboot window to emit a best-effort
  # pre-reboot webhook warning (backup decoupling: zero backup unit coupling; P2-1).
  cat <<'EOF' > /usr/local/sbin/harden-reboot-guard.sh
#!/usr/bin/env bash
set -euo pipefail

[[ -f /var/run/reboot-required ]] || exit 0

if [[ -x /usr/local/sbin/vps-notify.sh ]]; then
  PKGS="unknown"
  if [[ -r /var/run/reboot-required.pkgs ]]; then
    PKGS="$(tr '\n' ' ' < /var/run/reboot-required.pkgs | sed 's/[[:space:]]\+/ /g; s/^ //; s/ $//' | cut -c1-200)"
    PKGS="${PKGS:-unknown}"
  fi
  /usr/local/sbin/vps-notify.sh "Scheduled Reboot Pending on $(hostname)" "Unattended reboot window approaching (pkgs: ${PKGS})." >/dev/null 2>&1 || true
fi
exit 0
EOF
  chmod 0700 /usr/local/sbin/harden-reboot-guard.sh

  cat <<'EOF' > /etc/systemd/system/harden-reboot-guard.service
[Unit]
Description=Pre-reboot off-peak webhook notifier
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/harden-reboot-guard.sh
EOF

  cat <<EOF > /etc/systemd/system/harden-reboot-guard.timer
[Unit]
Description=Daily Pre-Reboot Guard at ${guard_time}
[Timer]
OnCalendar=*-*-* ${guard_time}:00
Persistent=false
[Install]
WantedBy=timers.target
EOF

  cat <<'EOF' > /usr/local/sbin/check-apt-upgrade.sh
#!/usr/bin/env bash
set -euo pipefail
STAMP="/var/lib/apt/periodic/unattended-upgrades-stamp"
LOG="/var/log/unattended-upgrades/unattended-upgrades.log"

# Exit non-zero on failure so systemd OnFailure=notify-failure@%n.service sends
# a single consolidated webhook alert (prevents duplicate notifications; F-13).
if [[ ! -f "$STAMP" ]] || [[ -n "$(find "$STAMP" -mmin +2880)" ]]; then
  echo "ERROR: No successful unattended-upgrade in >48h (stamp=${STAMP})." >&2
  exit 1
fi

# Inspect only the most recent unattended-upgrade run to avoid replaying yesterday's resolved errors
if [[ -f "$LOG" ]]; then
  LAST_RUN="$(awk '/Starting unattended upgrades script/{buf=""} {buf=buf $0 ORS} END{printf "%s", buf}' "$LOG")"
  if grep -q ' ERROR ' <<< "$LAST_RUN"; then
    ERR_LINE="$(grep ' ERROR ' <<< "$LAST_RUN" | tail -n 1)"
    echo "ERROR: Unattended-upgrade reported error in latest run: ${ERR_LINE}" >&2
    exit 1
  fi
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
  cat <<EOF > /etc/systemd/journald.conf.d/00-limits.conf
[Journal]
Storage=persistent
SystemMaxUse=300M
SystemKeepFree=2G
SystemMaxFileSize=50M
MaxRetentionSec=${journal_retention}
EOF

  systemctl daemon-reload
  systemctl enable --now apt-daily.timer apt-daily-upgrade.timer harden-reboot-guard.timer
  systemctl restart systemd-journald
  ok "Unattended upgrades, mandatory UTC reboot window (${reboot_time} UTC), guard (${guard_time} UTC), and journald limits (MaxRetentionSec=${journal_retention}) configured"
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
    if [[ ! -f /etc/systemd/system.conf.d/90-harden-fast-reboot.conf ]]; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("missing:90-harden-fast-reboot.conf")
    fi
    if ! grep -Eq '^[[:space:]]*MaxRetentionSec=' /etc/systemd/journald.conf.d/00-limits.conf 2>/dev/null; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("missing:journald-max-retention")
    fi
    if [[ "$(svc_state apt-daily.timer)" != "active" ]]; then
      status="FAIL"; notes+=("apt-daily.timer!=active")
    fi
    if [[ "$(svc_state apt-daily-upgrade.timer)" != "active" ]]; then
      status="FAIL"; notes+=("apt-daily-upgrade.timer!=active")
    fi
    if [[ "$(svc_state harden-reboot-guard.timer)" != "active" ]]; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("reboot-guard.timer!=active")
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
        if ! grep -Eq 'Debian-Security|codename=.*-security' <<< "$apt_cfg_dump"; then
          status="FAIL"; notes+=("apt-config:debian-security-origin-missing")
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
    printf 'REBOOT_GUARD_TIMER=%s\n' "$(svc_state harden-reboot-guard.timer)"
    printf 'APT_CONFIG_CHECK=%s\n' "$apt_cfg_status"
    cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || true
    cat /etc/apt/apt.conf.d/51-custom-reboot 2>/dev/null || true
    cat /etc/apt/apt.conf.d/52-docker-origin 2>/dev/null || true
    cat /etc/systemd/system.conf.d/90-harden-fast-reboot.conf 2>/dev/null || true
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
