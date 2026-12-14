#!/usr/bin/env bash
# ==============================================================================
# plugins/30_debsums.sh - Batch 30 | optional
# Daily Debian package file integrity timer (debsums -s)
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="30_debsums"
PLUGIN_BATCH="30"
PLUGIN_CRITICALITY="optional"
PLUGIN_DESCRIPTION="Daily Debian package integrity check systemd timer (debsums)"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cmd_apply() {
  cat <<'EOF' > /etc/systemd/system/debsums-check.service
[Unit]
Description=Daily Debian Package Integrity Check
OnFailure=notify-failure@%n.service
[Service]
Type=oneshot
ExecStart=/usr/bin/debsums -s
EOF

  cat <<'EOF' > /etc/systemd/system/debsums-check.timer
[Unit]
Description=Run debsums check daily at 03:30 UTC
[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=10m
Persistent=true
[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  systemctl enable --now debsums-check.timer
  ok "debsums-check.timer enabled"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()

  if [[ ! -f /etc/systemd/system/debsums-check.timer ]]; then
    status="NOT_APPLIED"
    notes+=("missing:debsums-check.timer")
  elif [[ "$(svc_state debsums-check.timer)" != "active" ]]; then
    status="FAIL"
    notes+=("timer!=active")
  fi

  local summary="debsums=${status}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'DEBSUMS_TIMER=%s\n' "$(svc_state debsums-check.timer)"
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
