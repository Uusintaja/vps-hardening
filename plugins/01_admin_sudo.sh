#!/usr/bin/env bash
# ==============================================================================
# plugins/01_admin_sudo.sh - Batch 00 | required
# Non-root admin account, SSH pubkey, cloud-user cleanup, sudoers, pam_wheel,
# and strict draining of all extra sudo/wheel group members.
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="01_admin_sudo"
PLUGIN_BATCH="00"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="Non-root admin user, strict sudo/wheel drain, hardened sudoers and pam_wheel"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cmd_apply() {
  local admin_user="${HARDEN_ADMIN_USER:-}"
  if [[ -n "$admin_user" ]]; then
    if ! validate_admin_username "$admin_user"; then
      err "Invalid HARDEN_ADMIN_USER='${admin_user}'. Must be lowercase [a-z_][a-z0-9_-]{0,31} and not 'root'."
      exit 1
    fi
  else
    while true; do
      tty_read admin_user "Enter non-root admin username to create/configure: " 0 0 || exit 2
      if validate_admin_username "$admin_user"; then
        break
      fi
      warn "Invalid username '${admin_user}'. Use lowercase letters/digits/_/- and not 'root'."
    done
  fi

  if ! id "$admin_user" >/dev/null 2>&1; then
    adduser --gecos "" "$admin_user" </dev/tty >/dev/tty 2>&1
    ok "Created admin user: ${admin_user}"
  else
    info "User ${admin_user} already exists; ensuring sudo/wheel memberships."
  fi

  groupadd -f wheel
  usermod -aG sudo,wheel "$admin_user"

  local home_dir
  home_dir="$(getent passwd "$admin_user" | cut -d: -f6)"
  install -d -o "$admin_user" -g "$admin_user" -m 0700 "${home_dir}/.ssh"

  if [[ ! -s "${home_dir}/.ssh/authorized_keys" ]]; then
    if [[ -s /root/.ssh/authorized_keys ]]; then
      if tty_confirm "Copy existing /root/.ssh/authorized_keys to ${admin_user}?"; then
        install -o "$admin_user" -g "$admin_user" -m 0600 /root/.ssh/authorized_keys "${home_dir}/.ssh/authorized_keys"
        ok "Copied SSH authorized_keys to ${admin_user}"
      fi
    fi
  fi

  if [[ ! -s "${home_dir}/.ssh/authorized_keys" ]]; then
    local pubkey=""
    while true; do
      tty_read pubkey "Paste SSH public key (ssh-ed25519 ...) for ${admin_user}: " 0 0 || exit 2
      if [[ "$pubkey" =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ssh-rsa)[[:space:]]+[^[:space:]]+ ]]; then
        (umask 077; printf '%s\n' "$pubkey" > "${home_dir}/.ssh/authorized_keys")
        chown "${admin_user}:${admin_user}" "${home_dir}/.ssh/authorized_keys"
        chmod 0600 "${home_dir}/.ssh/authorized_keys"
        ok "Installed SSH public key for ${admin_user}"
        break
      fi
      warn "Unrecognized SSH public key format. Expected ssh-ed25519 / sk-ssh-ed25519 / ssh-rsa."
    done
  fi

  # Interactive cleanup of default cloud account 'debian' and 90-cloud-init-users
  if id debian >/dev/null 2>&1 && [[ "$admin_user" != "debian" ]]; then
    if tty_confirm "Detected default cloud user 'debian'. Remove user 'debian' and /etc/sudoers.d/90-cloud-init-users?"; then
      userdel -r debian || true
      rm -f /etc/sudoers.d/90-cloud-init-users
      ok "Removed default cloud user 'debian' and 90-cloud-init-users"
    fi
  elif [[ -f /etc/sudoers.d/90-cloud-init-users ]]; then
    if tty_confirm "Detected /etc/sudoers.d/90-cloud-init-users. Remove it now?"; then
      rm -f /etc/sudoers.d/90-cloud-init-users
      ok "Removed /etc/sudoers.d/90-cloud-init-users"
    fi
  fi

  # Persist chosen admin username for Batch 00 SSH plugin default AllowUsers
  install -d -m 0700 /var/lib/vps-hardening
  printf '%s\n' "$admin_user" > /var/lib/vps-hardening/admin_user
  chmod 0600 /var/lib/vps-hardening/admin_user

  # Warn on NOPASSWD entries
  if grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -qv '^[[:space:]]*#'; then
    warn "Detected existing NOPASSWD rule in /etc/sudoers*; review and remove manually."
  fi

  local tmp_sudoers
  tmp_sudoers="$(mktemp)"
  cat <<'EOF' > "$tmp_sudoers"
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=5
Defaults !visiblepw
Defaults env_reset
EOF
  if visudo -cf "$tmp_sudoers" >/dev/null 2>&1; then
    install -o root -g root -m 0440 "$tmp_sudoers" /etc/sudoers.d/99-hardening
  else
    rm -f "$tmp_sudoers"
    err "visudo syntax validation failed."
    exit 1
  fi
  rm -f "$tmp_sudoers"
  visudo -c >/dev/null

  # Security-first: immediately drain all non-admin_user members from sudo and wheel
  # AFTER admin_user, SSH key, and visudo validation succeed (F-06).
  local grp member
  local -a drained=()
  for grp in sudo wheel; do
    if getent group "$grp" >/dev/null 2>&1; then
      while IFS= read -r member; do
        [[ -z "$member" || "$member" == "$admin_user" || "$member" == "root" ]] && continue
        if gpasswd -d "$member" "$grp" >/dev/null 2>&1 || deluser "$member" "$grp" >/dev/null 2>&1; then
          drained+=("${member}:${grp}")
        else
          err "Failed to remove extra privileged user '${member}' from group '${grp}'."
          exit 1
        fi
      done < <(getent group "$grp" 2>/dev/null | awk -F: '{print $4}' | tr ',' '\n')
    fi
  done
  if (( ${#drained[@]} > 0 )); then
    ok "Drained extra sudo/wheel group members: ${drained[*]}"
    warn "If you ran this via sudo from a drained account, switch to '${admin_user}' for subsequent SSH/sudo sessions."
  fi

  cat <<'EOF' > /etc/logrotate.d/sudo
/var/log/sudo.log {
    weekly
    rotate 4
    compress
    delaycompress
    missingok
    notifempty
    maxsize 20M
    create 0600 root root
}
EOF
  chmod 0644 /etc/logrotate.d/sudo && chown root:root /etc/logrotate.d/sudo
  touch /var/log/sudo.log && chmod 0600 /var/log/sudo.log && chown root:root /var/log/sudo.log

  if [[ -f /etc/pam.d/su ]] && ! grep -Eq '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' /etc/pam.d/su; then
    sed -i -E 's/^#[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]*$/auth       required   pam_wheel.so use_uid group=wheel/' /etc/pam.d/su
  fi
  ok "Hardened sudoers, logrotate, pam_wheel, and exclusive admin_user sudo membership configured"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local recorded_admin=""

  if [[ ! -f /etc/sudoers.d/99-hardening ]]; then
    status="NOT_APPLIED"
    notes+=("missing:/etc/sudoers.d/99-hardening")
  else
    if ! visudo -cf /etc/sudoers.d/99-hardening >/dev/null 2>&1; then
      status="FAIL"
      notes+=("visudo-invalid")
    fi
    if ! grep -Eq '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' /etc/pam.d/su 2>/dev/null; then
      status="FAIL"
      notes+=("pam_wheel-missing")
    fi
    if [[ -f /var/lib/vps-hardening/admin_user ]]; then
      recorded_admin="$(cat /var/lib/vps-hardening/admin_user)"
      if ! validate_admin_username "$recorded_admin" || ! id "$recorded_admin" >/dev/null 2>&1; then
        status="FAIL"
        notes+=("admin-invalid-or-missing:${recorded_admin}")
      else
        # Strictly verify no extra users remain in sudo or wheel groups (F-06)
        local grp m
        local -a extra_members=()
        for grp in sudo wheel; do
          if getent group "$grp" >/dev/null 2>&1; then
            while IFS= read -r m; do
              [[ -z "$m" || "$m" == "$recorded_admin" || "$m" == "root" ]] && continue
              extra_members+=("${m}:${grp}")
            done < <(getent group "$grp" 2>/dev/null | awk -F: '{print $4}' | tr ',' '\n')
          fi
        done
        if (( ${#extra_members[@]} > 0 )); then
          status="FAIL"
          notes+=("extra-sudo-members:${extra_members[*]}")
        fi
      fi
    fi
    if [[ -f /etc/sudoers.d/90-cloud-init-users ]]; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("90-cloud-init-users-present")
    fi
  fi

  local summary="sudoers+pam_wheel=${status}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    ls -la /etc/sudoers.d/99-hardening /var/log/sudo.log 2>&1 || true
    grep -E 'pam_wheel' /etc/pam.d/su 2>/dev/null || true
    printf 'RECORDED_ADMIN=%s\n' "${recorded_admin:-none}"
    printf 'SUDO_GROUP=%s\n' "$(getent group sudo 2>/dev/null || echo unknown)"
    printf 'WHEEL_GROUP=%s\n' "$(getent group wheel 2>/dev/null || echo unknown)"
    printf 'CLOUD_INIT_SUDOERS=%s\n' "$(test -f /etc/sudoers.d/90-cloud-init-users && echo present || echo absent)"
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
