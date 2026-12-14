#!/usr/bin/env bash
# ==============================================================================
# plugins/02_openssh_pq.sh - Batch 00 | required
# OpenSSH 10.0+ PQ KEX hardening with 10-minute auto-rollback safety timer
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="02_openssh_pq"
PLUGIN_BATCH="00"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="OpenSSH 10.0+ PQ KEX (mlkem768x25519-sha256), PermitRootLogin no, 10m rollback gate"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

arm_ssh_rollback() {
  local backup_dir="$1"
  systemctl stop ssh-rollback.timer 2>/dev/null || true
  systemctl reset-failed ssh-rollback.timer ssh-rollback.service 2>/dev/null || true
  systemd-run --unit=ssh-rollback --on-active=600s "${backup_dir}/rollback.sh" >/dev/null
}

cmd_apply() {
  local allow_users="${HARDEN_ALLOW_USERS:-}"
  if [[ -z "$allow_users" && -f /var/lib/vps-hardening/admin_user ]]; then
    allow_users="$(cat /var/lib/vps-hardening/admin_user)"
  fi
  if [[ -z "$allow_users" ]]; then
    err "No admin user found in /var/lib/vps-hardening/admin_user. Run 01_admin_sudo first or set HARDEN_ALLOW_USERS."
    exit 1
  fi

  local ssh_backup_dir="/root/.ssh-hardening-backup"
  rm -rf "$ssh_backup_dir"
  install -d -m 0700 "${ssh_backup_dir}/sshd_config.d" "${ssh_backup_dir}/host_keys"
  cp -a /etc/ssh/sshd_config.d/. "${ssh_backup_dir}/sshd_config.d/" 2>/dev/null || true
  cp -a /etc/ssh/ssh_host_* "${ssh_backup_dir}/host_keys/" 2>/dev/null || true
  local socket_was_enabled="no"
  systemctl is-enabled --quiet ssh.socket 2>/dev/null && socket_was_enabled="yes"

  cat <<EOF > "${ssh_backup_dir}/rollback.sh"
#!/usr/bin/env bash
set -euo pipefail
rm -f /etc/ssh/sshd_config.d/00-hardening.conf
cp -a "${ssh_backup_dir}/sshd_config.d/." /etc/ssh/sshd_config.d/ 2>/dev/null || true
cp -a "${ssh_backup_dir}/host_keys/." /etc/ssh/ 2>/dev/null || true
if [[ "${socket_was_enabled}" == "yes" ]]; then
  systemctl unmask ssh.socket 2>/dev/null || true
  systemctl enable --now ssh.socket 2>/dev/null || true
fi
systemctl restart ssh.service 2>/dev/null || true
EOF
  chmod 0700 "${ssh_backup_dir}/rollback.sh"

  # Arm 10-minute rollback timer BEFORE modifying ssh.socket or keys
  arm_ssh_rollback "$ssh_backup_dir"
  ok "Armed 10-minute SSH rollback timer"

  systemctl disable --now ssh.socket 2>/dev/null || true
  systemctl mask ssh.socket 2>/dev/null || true
  systemctl enable --now ssh.service

  [[ -f /etc/ssh/ssh_host_ed25519_key ]] || ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" -q
  [[ -f /etc/ssh/ssh_host_rsa_key ]]     || ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N "" -q

  if [[ -f /etc/ssh/moduli ]]; then
    awk '$5 >= 3071' /etc/ssh/moduli > /etc/ssh/moduli.safe
    chmod 0644 /etc/ssh/moduli.safe
    test -s /etc/ssh/moduli.safe && mv /etc/ssh/moduli.safe /etc/ssh/moduli
  fi

  # Refresh 10-minute rollback timer for Gate 2
  arm_ssh_rollback "$ssh_backup_dir"

  cat <<EOF > /etc/ssh/sshd_config.d/00-hardening.conf
# 1. Authentication and Access Control
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthenticationMethods publickey
GSSAPIAuthentication no
AllowUsers ${allow_users}
MaxAuthTries 3
LoginGraceTime 45
UsePAM yes

# 2. Attack Surface Reduction
AllowTcpForwarding local
PermitOpen 127.0.0.1:*
PermitListen none
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
PermitUserEnvironment no
HostbasedAuthentication no
IgnoreRhosts yes
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE

# 3. Modern Host Keys and Hybrid Post-Quantum KEX (Debian 13 OpenSSH 10.0+)
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
RequiredRSASize 3072
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
EOF
  chmod 0600 /etc/ssh/sshd_config.d/00-hardening.conf

  if ! sshd -t; then
    err "sshd -t validation failed; rolling back immediately."
    "${ssh_backup_dir}/rollback.sh"
    exit 1
  fi

  systemctl restart ssh.service
  ok "OpenSSH restarted with PQ hardening (10m rollback timer active)"

  warn "[GATE 2] Open a NEW terminal and test SSH login as '${allow_users}' with PQ KEX (mlkem768x25519-sha256) and sudo."
  if tty_confirm "[GATE 2] Confirm new SSH login + sudo succeeded? (Y cancels rollback; N/timeout triggers rollback)" 480; then
    systemctl stop ssh-rollback.timer 2>/dev/null || true
    rm -rf "$ssh_backup_dir"
    ok "SSH PQ hardening finalized and rollback timer disarmed"
  else
    err "Gate 2 not confirmed; executing immediate SSH rollback."
    "${ssh_backup_dir}/rollback.sh"
    systemctl stop ssh-rollback.timer 2>/dev/null || true
    exit 1
  fi
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()

  if [[ ! -f /etc/ssh/sshd_config.d/00-hardening.conf ]]; then
    status="NOT_APPLIED"
    notes+=("missing:00-hardening.conf")
  else
    local sshd_out=""
    if command -v sshd >/dev/null 2>&1; then
      sshd_out="$(sshd -T 2>/dev/null || true)"
    fi
    if ! grep -qi '^permitrootlogin no$' <<< "$sshd_out"; then
      status="FAIL"; notes+=("permitrootlogin!=no")
    fi
    if ! grep -qi '^passwordauthentication no$' <<< "$sshd_out"; then
      status="FAIL"; notes+=("passwordauth!=no")
    fi
    if ! grep -qi '^kexalgorithms .*mlkem768x25519-sha256' <<< "$sshd_out"; then
      status="FAIL"; notes+=("missing:mlkem768x25519-sha256")
    fi
    if [[ "$(svc_state ssh.service)" != "active" ]]; then
      status="FAIL"; notes+=("ssh.service!=active")
    fi
  fi

  local summary="sshd_pq=${status}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'SSH_SERVICE=%s\n' "$(svc_state ssh.service)"
    if command -v sshd >/dev/null 2>&1; then
      sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication|authenticationmethods|kexalgorithms|allowusers|allowtcpforwarding) ' || true
    fi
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
