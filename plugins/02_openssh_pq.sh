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
PLUGIN_DESCRIPTION="OpenSSH 10.0+ PQ KEX (mlkem768x25519-sha256), explicit algos/penalties, 10m rollback"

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

resolve_allow_users() {
  local allow_users="${HARDEN_ALLOW_USERS:-}"
  if [[ -z "$allow_users" && -r /var/lib/vps-hardening/admin_user ]]; then
    allow_users="$(cat /var/lib/vps-hardening/admin_user)"
  fi
  # Self-contained fallback: derive from existing non-root sudo/wheel group members
  if [[ -z "$allow_users" ]]; then
    local derived=""
    derived="$({
      getent group sudo 2>/dev/null | awk -F: '{print $4}' | tr ',' '\n'
      getent group wheel 2>/dev/null | awk -F: '{print $4}' | tr ',' '\n'
    } | awk 'NF>0 && $0!="root"' | sort -u | tr '\n' ' ' | xargs || true)"
    if [[ -n "$derived" ]]; then
      warn "Derived AllowUsers from existing sudo/wheel members: ${derived}"
      if tty_confirm "Proceed with AllowUsers='${derived}'?"; then
        allow_users="$derived"
      else
        err "Aborted by operator; set HARDEN_ALLOW_USERS explicitly to override."
        exit 1
      fi
    fi
  fi

  if [[ -z "$allow_users" ]]; then
    err "No non-root admin user found (checked HARDEN_ALLOW_USERS, /var/lib/vps-hardening/admin_user, and sudo/wheel groups)."
    exit 1
  fi

  # Validate every user in allow_users is non-root and exists
  local u
  for u in $allow_users; do
    if ! validate_admin_username "$u"; then
      err "Invalid username '${u}' in AllowUsers (root and malformed usernames are forbidden)."
      exit 1
    fi
    if ! id "$u" >/dev/null 2>&1; then
      err "AllowUsers entry '${u}' does not exist on this system."
      exit 1
    fi
  done

  printf '%s' "$allow_users"
}

cmd_apply() {
  local allow_users
  allow_users="$(resolve_allow_users)"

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
PermitOpen 127.0.0.1:* [::1]:*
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
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
HostKeyAlgorithms sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256
PubkeyAcceptedAlgorithms sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256
CASignatureAlgorithms sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256

# 4. Pre-auth PerSourcePenalties (exempt loopback for local tunnels)
PerSourcePenalties authfail:10s noauth:2s grace-exceeded:30s min:15s max:5m overflow:permissive
PerSourceNetBlockSize 32:64
PerSourcePenaltyExemptList 127.0.0.0/8,::1/128
EOF
  chmod 0644 /etc/ssh/sshd_config.d/00-hardening.conf
  chown root:root /etc/ssh/sshd_config.d/00-hardening.conf

  if ! sshd -t; then
    err "sshd -t validation failed; rolling back immediately."
    systemctl stop ssh-rollback.timer 2>/dev/null || true
    "${ssh_backup_dir}/rollback.sh"
    exit 1
  fi

  systemctl restart ssh.service
  ok "OpenSSH restarted with PQ hardening (10m rollback timer active)"

  warn "[GATE 2] Open a NEW terminal and test SSH login as '${allow_users}' with PQ KEX (mlkem768x25519-sha256) and sudo."
  if tty_confirm "[GATE 2] Confirm new SSH login + sudo succeeded? (Y cancels rollback; N/timeout triggers rollback)" 480; then
    systemctl stop ssh-rollback.timer 2>/dev/null || true
    rm -rf "$ssh_backup_dir"
    # Safely remove residual /root/.ssh/authorized_keys AFTER admin SSH + sudo is confirmed (F-04/N-02)
    if [[ -e /root/.ssh/authorized_keys ]]; then
      local u="" u_home="" any_admin_key=0
      for u in $allow_users; do
        u_home="$(getent passwd "$u" 2>/dev/null | cut -d: -f6 || true)"
        if [[ -n "$u_home" && -s "${u_home}/.ssh/authorized_keys" ]]; then
          any_admin_key=1
          break
        fi
      done
      if [[ "$any_admin_key" -eq 1 ]]; then
        rm -f /root/.ssh/authorized_keys
        ok "Removed residual /root/.ssh/authorized_keys after Gate 2 confirmation"
      else
        warn "No non-empty authorized_keys found for AllowUsers (${allow_users}); keeping /root/.ssh/authorized_keys."
      fi
    fi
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
    if ! grep -qi '^hostkeyalgorithms .*ssh-ed25519' <<< "$sshd_out"; then
      status="FAIL"; notes+=("hostkeyalgorithms-missing")
    fi
    if ! grep -qi '^pubkeyacceptedalgorithms .*ssh-ed25519' <<< "$sshd_out"; then
      status="FAIL"; notes+=("pubkeyacceptedalgorithms-missing")
    fi
    if ! grep -qi '^casignaturealgorithms .*ssh-ed25519' <<< "$sshd_out"; then
      status="FAIL"; notes+=("casignaturealgorithms-missing")
    fi
    if ! grep -qi '^persourcepenalties ' <<< "$sshd_out"; then
      status="FAIL"; notes+=("persourcepenalties-missing")
    fi
    if ! grep -qi '^persourcenetblocksize 32:64$' <<< "$sshd_out"; then
      status="FAIL"; notes+=("persourcenetblocksize!=32:64")
    fi
    if ! grep -qi '^persourcepenaltyexemptlist .*127\.0\.0\.0/8' <<< "$sshd_out" \
       || ! grep -qi '^persourcepenaltyexemptlist .*::1/128' <<< "$sshd_out"; then
      status="FAIL"; notes+=("persourcepenaltyexemptlist-incomplete")
    fi
    if ! grep -qi '^authenticationmethods publickey$' <<< "$sshd_out"; then
      status="FAIL"; notes+=("authenticationmethods!=publickey")
    fi
    if ! grep -qi '^permitopen .*127\.0\.0\.1:\*' <<< "$sshd_out" \
       || ! grep -qi '^permitopen .*\[::1\]:\*' <<< "$sshd_out"; then
      status="FAIL"; notes+=("permitopen-incomplete")
    fi
    if ! grep -qi '^allowusers [^[:space:]]' <<< "$sshd_out"; then
      status="FAIL"; notes+=("allowusers-missing")
    fi
    if [[ -e /root/.ssh/authorized_keys ]]; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("root-authorized-keys-present")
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
      sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication|authenticationmethods|kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms|casignaturealgorithms|persourcepenalties|persourcenetblocksize|persourcepenaltyexemptlist|allowusers|allowtcpforwarding) ' || true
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
