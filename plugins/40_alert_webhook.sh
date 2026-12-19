#!/usr/bin/env bash
# ==============================================================================
# plugins/40_alert_webhook.sh - Batch 40 | optional
# 4-platform webhook alerts (ntfy/telegram/gotify/bark), SSH login PAM hook,
# and post-reboot boot-health notification.
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="40_alert_webhook"
PLUGIN_BATCH="40"
PLUGIN_CRITICALITY="optional"
PLUGIN_DESCRIPTION="Off-host webhook alerts (ntfy/telegram/gotify/bark), SSH PAM and boot-health notify"

# Script-scope state variables for EXIT trap safety under set -u (F-04)
TMP_ENV="/etc/alert-webhook.env.tmp.$$"
BAK_ENV="/run/vps-harden-webhook.$$.bak"
PENDING_COMMIT=0

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cleanup_webhook() {
  local rc=$?
  set +e
  if [[ "${PENDING_COMMIT:-0}" -eq 1 ]]; then
    if [[ -f "${BAK_ENV:-}" ]]; then
      warn "Restoring previous /etc/alert-webhook.env after self-test/interrupt failure..."
      (umask 077; cp -a "$BAK_ENV" /etc/alert-webhook.env) 2>/dev/null || true
    else
      warn "Removing unconfirmed /etc/alert-webhook.env after self-test/interrupt failure..."
      rm -f /etc/alert-webhook.env 2>/dev/null || true
    fi
  fi
  rm -f "${TMP_ENV:-}" "${BAK_ENV:-}" 2>/dev/null || true
  return "$rc"
}

cmd_apply() {
  trap cleanup_webhook EXIT

  local keep_existing=0
  if [[ -s /etc/alert-webhook.env ]]; then
    local existing_url=""
    existing_url="$(bash -c 'source /etc/alert-webhook.env 2>/dev/null || true; printf "%s" "${WEBHOOK_URL:-}"' 2>/dev/null || true)"
    if [[ "$existing_url" =~ ^https?://[^[:space:]]+$ ]]; then
      chown root:root /etc/alert-webhook.env
      chmod 0600 /etc/alert-webhook.env
      info "Existing valid /etc/alert-webhook.env found (URL hidden); enforced 0600 root:root and preserved."
      keep_existing=1
    else
      warn "Existing /etc/alert-webhook.env has invalid URL; backing up and prompting for new config."
      (umask 077; cp -a /etc/alert-webhook.env "$BAK_ENV")
    fi
  fi

  if [[ "$keep_existing" -eq 0 ]]; then
    local mode="" url="" chat_id=""
    while true; do
      tty_read mode "Select alert platform [ntfy / telegram / gotify / bark]: " 0 0 || exit 2
      case "$mode" in
        ntfy|telegram|gotify|bark) break ;;
        *) warn "Invalid choice. Enter ntfy, telegram, gotify, or bark." ;;
      esac
    done

    while true; do
      tty_read url "Paste private Webhook URL (hidden input, must start with https:// or http://): " 1 0 || exit 2
      if [[ "$url" =~ ^https?://[^[:space:]]+$ ]]; then
        break
      fi
      warn "Webhook URL must start with https:// or http:// with no whitespace."
    done

    if [[ "$mode" == "telegram" ]]; then
      while true; do
        tty_read chat_id "Enter TELEGRAM_CHAT_ID: " 0 0 || exit 2
        [[ -n "$chat_id" ]] && break
        warn "TELEGRAM_CHAT_ID cannot be empty."
      done
    fi

    PENDING_COMMIT=1
    (
      umask 077
      printf 'WEBHOOK_MODE=%q\nWEBHOOK_URL=%q\nTELEGRAM_CHAT_ID=%q\n' \
        "$mode" "$url" "$chat_id" > "$TMP_ENV"
      mv -f "$TMP_ENV" /etc/alert-webhook.env
    )
  fi

  cat <<'EOF' > /usr/local/sbin/vps-notify.sh
#!/usr/bin/env bash
set -euo pipefail
source /etc/alert-webhook.env

TITLE="${1:-VPS Alert}"
TITLE="${TITLE//[$'\r\n']/ }"
MSG="${2:-No detail provided}"
MODE="${WEBHOOK_MODE:-ntfy}"

ESC_URL="${WEBHOOK_URL//[$'\r\n']/}"
ESC_URL="${ESC_URL//\\/\\\\}"
ESC_URL="${ESC_URL//\"/\\\"}"

case "$MODE" in
  ntfy)
    printf 'url = "%s"\n' "$ESC_URL" | \
      /usr/bin/curl -fsSg --max-time 15 --config - -X POST \
        -o /dev/null -w '%{http_code}\n' \
        -H "Content-Type: text/plain; charset=utf-8" \
        -H "Title: ${TITLE}" \
        --data-raw "$MSG"
    ;;
  telegram)
    PAYLOAD="$(/usr/bin/jq -nc --arg cid "${TELEGRAM_CHAT_ID:?TELEGRAM_CHAT_ID missing}" --arg txt "[${TITLE}] ${MSG}" '{chat_id: $cid, text: $txt}')"
    printf 'url = "%s"\n' "$ESC_URL" | \
      /usr/bin/curl -fsSg --max-time 15 --config - -X POST \
        -o /dev/null -w '%{http_code}\n' \
        -H "Content-Type: application/json" \
        --data-raw "$PAYLOAD"
    ;;
  gotify)
    PAYLOAD="$(/usr/bin/jq -nc --arg t "$TITLE" --arg m "$MSG" '{title: $t, message: $m, priority: 8}')"
    printf 'url = "%s"\n' "$ESC_URL" | \
      /usr/bin/curl -fsSg --max-time 15 --config - -X POST \
        -o /dev/null -w '%{http_code}\n' \
        -H "Content-Type: application/json" \
        --data-raw "$PAYLOAD"
    ;;
  bark)
    PAYLOAD="$(/usr/bin/jq -nc --arg t "$TITLE" --arg b "$MSG" '{title: $t, body: $b}')"
    printf 'url = "%s"\n' "$ESC_URL" | \
      /usr/bin/curl -fsSg --max-time 15 --config - -X POST \
        -o /dev/null -w '%{http_code}\n' \
        -H "Content-Type: application/json" \
        --data-raw "$PAYLOAD"
    ;;
  *)
    echo "ERROR: Unsupported WEBHOOK_MODE=${MODE}" >&2
    exit 2
    ;;
esac
EOF
  chmod 0700 /usr/local/sbin/vps-notify.sh

  info "Sending self-test webhook notification..."
  local self_test_http="" self_test_rc=0
  set +e
  self_test_http="$(/usr/local/sbin/vps-notify.sh "VPS Self-Test on $(hostname)" "Alert pipeline verified at $(date -u +%FT%TZ)")"
  self_test_rc=$?
  set -e
  self_test_http="${self_test_http//[^0-9]/}"
  if (( self_test_rc != 0 )) || [[ ! "$self_test_http" =~ ^2[0-9][0-9]$ ]]; then
    err "Webhook self-test delivery failed or non-2xx response (rc=${self_test_rc}, http_status=${self_test_http:-000})."
    exit 1
  fi
  ok "Webhook self-test endpoint accepted request (HTTP ${self_test_http})"

  if [[ "${HARDEN_WEBHOOK_ASSUME_RECEIVED:-0}" == "1" ]]; then
    warn "HARDEN_WEBHOOK_ASSUME_RECEIVED=1 set; skipping interactive alert receipt confirmation."
  else
    if ! tty_confirm "Did you actually receive the self-test alert on your device?"; then
      err "Self-test alert receipt not confirmed by operator; aborting and rolling back webhook config."
      exit 1
    fi
    ok "Operator confirmed self-test alert receipt on target device"
  fi
  PENDING_COMMIT=0

  cat <<'EOF' > /etc/systemd/system/notify-failure@.service
[Unit]
Description=Failure Notification for %i
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vps-notify.sh "VPS Service Failure on %H" "systemd unit %i entered failed state."
EOF

  cat <<'EOF' > /usr/local/sbin/ssh-login-notify.sh
#!/usr/bin/env bash
set -euo pipefail
[[ "${PAM_TYPE:-}" == "open_session" ]] || exit 0
MSG="user=${PAM_USER:-unknown} from=${PAM_RHOST:-local} tty=${PAM_TTY:-unknown} at=$(date -u +%FT%TZ)"
/usr/bin/systemd-run --no-block --quiet --collect \
  /usr/local/sbin/vps-notify.sh "SSH Login on $(hostname)" "$MSG" >/dev/null 2>&1 || true
exit 0
EOF
  chmod 0700 /usr/local/sbin/ssh-login-notify.sh

  if [[ -f /etc/pam.d/sshd ]] && ! grep -q 'ssh-login-notify.sh' /etc/pam.d/sshd; then
    echo 'session optional pam_exec.so /usr/local/sbin/ssh-login-notify.sh' >> /etc/pam.d/sshd
  fi

  # Post-reboot boot-health notification (best-effort, non-blocking)
  cat <<'EOF' > /usr/local/sbin/harden-boot-notify.sh
#!/usr/bin/env bash
set -euo pipefail
[[ -x /usr/local/sbin/vps-notify.sh ]] || exit 0

st() {
  local s
  s="$(systemctl is-active "$1" 2>/dev/null || true)"
  printf '%s' "${s%%$'\n'*}"
}

FAILED_CNT="$(systemctl --failed --no-legend --no-pager 2>/dev/null | wc -l | tr -d ' ')"
MSG="kernel=$(uname -r) nft=$(st nftables.service) ssh=$(st ssh.service) unbound=$(st unbound.service) docker=$(st docker.service) failed_units=${FAILED_CNT} at=$(date -u +%FT%TZ)"
/usr/local/sbin/vps-notify.sh "VPS Boot Health on $(hostname)" "$MSG" >/dev/null 2>&1 || true
exit 0
EOF
  chmod 0700 /usr/local/sbin/harden-boot-notify.sh

  cat <<'EOF' > /etc/systemd/system/harden-boot-notify.service
[Unit]
Description=Post-Reboot Boot Health Webhook Notification
After=network-online.target nftables.service ssh.service unbound.service
Wants=network-online.target
[Service]
Type=oneshot
ExecStartPre=/bin/sleep 20
ExecStart=/usr/local/sbin/harden-boot-notify.sh
[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable harden-boot-notify.service
  ok "Webhook alerting, SSH login PAM hook, and post-reboot health notification configured"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()

  if [[ ! -f /etc/alert-webhook.env || ! -x /usr/local/sbin/vps-notify.sh ]]; then
    status="NOT_APPLIED"
    notes+=("missing:webhook-env-or-script")
  else
    local env_meta
    env_meta="$(stat -c '%a:%U:%G' /etc/alert-webhook.env 2>/dev/null || echo invalid)"
    if [[ "$env_meta" != "600:root:root" ]]; then
      status="FAIL"; notes+=("env-perm-owner=${env_meta}")
    fi
    local s s_meta
    for s in /usr/local/sbin/vps-notify.sh /usr/local/sbin/ssh-login-notify.sh /usr/local/sbin/harden-boot-notify.sh; do
      if [[ -f "$s" ]]; then
        s_meta="$(stat -c '%a:%U:%G' "$s" 2>/dev/null || echo invalid)"
        if [[ "$s_meta" != "700:root:root" ]]; then
          if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
          notes+=("script-perm-owner:${s##*/}=${s_meta}")
        fi
      fi
    done
    if ! grep -q 'ssh-login-notify.sh' /etc/pam.d/sshd 2>/dev/null; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("pam-hook-missing")
    fi
    if command -v systemctl >/dev/null 2>&1 && ! systemctl is-enabled --quiet harden-boot-notify.service 2>/dev/null; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("boot-notify-not-enabled")
    fi
  fi

  local summary="alert_webhook=${status}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  local wh_mode="unknown"
  if [[ -f /etc/alert-webhook.env ]]; then
    wh_mode="$(bash -c 'source /etc/alert-webhook.env 2>/dev/null || true; printf "%s" "${WEBHOOK_MODE:-unknown}"' 2>/dev/null || echo unknown)"
  fi
  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'WEBHOOK_MODE=%s\n' "$wh_mode"
    ls -la /etc/alert-webhook.env /usr/local/sbin/vps-notify.sh /usr/local/sbin/ssh-login-notify.sh /usr/local/sbin/harden-boot-notify.sh 2>&1 || true
    printf 'BOOT_NOTIFY_ENABLED=%s\n' "$(systemctl is-enabled harden-boot-notify.service 2>/dev/null || echo unknown)"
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
