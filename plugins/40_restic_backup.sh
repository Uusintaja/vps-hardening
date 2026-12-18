#!/usr/bin/env bash
# ==============================================================================
# plugins/40_restic_backup.sh - Batch 40 | optional
# Zero-knowledge Restic backup + timers with fail-closed rclone & A10/R-01 probe
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="40_restic_backup"
PLUGIN_BATCH="40"
PLUGIN_CRITICALITY="optional"
PLUGIN_DESCRIPTION="Zero-knowledge Restic encrypted backup and weekly check timers"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

validate_restic_pass() {
  local pass_file="${1:-/etc/restic/pass}"
  if [[ ! -f "$pass_file" || -L "$pass_file" ]]; then
    err "Missing pre-seeded Restic master password file: ${pass_file}"
    err "Create it manually before running this plugin (never generated/printed by scripts):"
    err "  sudo install -d -m 0700 /etc/restic && sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/restic/pass'"
    return 1
  fi
  local st mode owner size
  st="$(stat -c '%a %u:%g %s' "$pass_file" 2>/dev/null || echo '777 1:1 0')"
  read -r mode owner size <<< "$st"
  if [[ "$owner" != "0:0" || "$mode" != "600" || ! "$size" =~ ^[0-9]+$ || "$size" -le 0 ]]; then
    err "Invalid ${pass_file} metadata (mode=${mode} owner=${owner} size=${size}; require 600 0:0 non-empty)."
    return 1
  fi
  return 0
}

validate_rclone_conf() {
  local conf_file="${1:-/etc/restic/rclone.conf}"
  if [[ ! -e "$conf_file" && ! -L "$conf_file" ]]; then
    err "Missing ${conf_file}. Upload rclone.conf (0600 root:root) and re-run: sudo ./harden.sh apply --only 40_restic_backup --force"
    return 1
  fi
  if [[ ! -f "$conf_file" || -L "$conf_file" ]]; then
    err "${conf_file} must be a regular non-symlink file."
    return 1
  fi
  local st mode owner size
  st="$(stat -c '%a %u:%g %s' "$conf_file" 2>/dev/null || echo '777 1:1 0')"
  read -r mode owner size <<< "$st"
  if [[ "$owner" != "0:0" || ! "$mode" =~ ^[0-7]+$ ]] || (( (8#${mode} & 8#077) != 0 )) || [[ ! "$size" =~ ^[0-9]+$ || "$size" -le 0 ]]; then
    err "Invalid ${conf_file} metadata (mode=${mode} owner=${owner} size=${size}; require 0600 0:0 non-empty)."
    return 1
  fi
  local env_file="${2:-/etc/restic/env}"
  local repo_val="" remote_name="gdrive_bak"
  if [[ -r "$env_file" ]]; then
    repo_val="$(awk -F= '$1=="RESTIC_REPOSITORY"{sub(/^RESTIC_REPOSITORY=/,""); gsub(/^"|"$|^'"'"'|'"'"'$/,""); print; exit}' "$env_file" 2>/dev/null || true)"
    if [[ "$repo_val" == rclone:* ]]; then
      local after_rclone="${repo_val#rclone:}"
      remote_name="${after_rclone%%:*}"
    fi
  fi
  if [[ -n "$remote_name" ]] && ! grep -Eq "^\[${remote_name}\][[:space:]]*$" "$conf_file"; then
    err "Invalid ${conf_file}: missing required [${remote_name}] remote section (expected by RESTIC_REPOSITORY)."
    return 1
  fi
  return 0
}

cmd_apply() {
  install -d -m 0700 /etc/restic

  # Fail-closed BEFORE enabling timers: both /etc/restic/pass and /etc/restic/rclone.conf must be valid (V4-P1-06)
  validate_restic_pass /etc/restic/pass
  validate_rclone_conf /etc/restic/rclone.conf

  if [[ ! -f /etc/restic/env ]]; then
    (
      umask 077
      cat <<'EOF' > /etc/restic/env
RESTIC_REPOSITORY="rclone:gdrive_bak:vps-restic-repo"
RESTIC_PASSWORD_FILE="/etc/restic/pass"
RCLONE_CONFIG="/etc/restic/rclone.conf"
EOF
    )
    ok "Created default /etc/restic/env"
  else
    info "Preserving existing /etc/restic/env"
  fi

  cat <<'EOF' > /usr/local/sbin/vps-backup.sh
#!/usr/bin/env bash
set -euo pipefail
umask 077

set -a
source /etc/restic/env
set +a

DOCKER_ROOT="$(docker info -f '{{.DockerRootDir}}')"
if [[ -z "$DOCKER_ROOT" || ! -d "${DOCKER_ROOT}/volumes" ]]; then
  echo "ERROR: Docker volumes dir (${DOCKER_ROOT:-empty}/volumes) unavailable! Aborting backup." >&2
  exit 1
fi

BACKUP_PATHS=(/etc /srv/compose /srv/data /srv/backups "${DOCKER_ROOT}/volumes")
/usr/bin/restic backup --one-file-system --exclude-caches "${BACKUP_PATHS[@]}"
EOF
  chmod 0700 /usr/local/sbin/vps-backup.sh

  cat <<'EOF' > /etc/systemd/system/restic-backup.service
[Unit]
Description=Restic Encrypted Backup to Remote
After=network-online.target docker.service
Wants=network-online.target docker.service
OnFailure=notify-failure@%n.service
[Service]
Type=oneshot
CacheDirectory=restic
CacheDirectoryMode=0700
Environment=XDG_CACHE_HOME=/var/cache/restic
ExecStart=/usr/local/sbin/vps-backup.sh
NoNewPrivileges=yes
PrivateTmp=yes
EOF

  cat <<'EOF' > /etc/systemd/system/restic-backup.timer
[Unit]
Description=Daily Restic Backup at 02:00 UTC
[Timer]
OnCalendar=*-*-* 02:00:00
RandomizedDelaySec=15m
Persistent=true
[Install]
WantedBy=timers.target
EOF

  cat <<'EOF' > /etc/systemd/system/restic-check.service
[Unit]
Description=Weekly Restic Repository Integrity Check
After=network-online.target
Wants=network-online.target
OnFailure=notify-failure@%n.service
[Service]
Type=oneshot
CacheDirectory=restic
CacheDirectoryMode=0700
Environment=XDG_CACHE_HOME=/var/cache/restic
EnvironmentFile=/etc/restic/env
ExecStart=/usr/bin/restic check --read-data-subset=5%
NoNewPrivileges=yes
PrivateTmp=yes
EOF

  cat <<'EOF' > /etc/systemd/system/restic-check.timer
[Unit]
Description=Weekly Restic Check on Sunday at 03:00 UTC
[Timer]
OnCalendar=Sun *-*-* 03:00:00
Persistent=true
[Install]
WantedBy=timers.target
EOF

  local restic_timeout="${HARDEN_RESTIC_TIMEOUT:-30}"
  if [[ "${SKIP_NET_PREFLIGHT:-0}" -ne 1 ]]; then
    # A10 + R-01 probe (--no-cache --no-lock):
    #   rc=0 (initialized), rc=10 (uninitialized), rc=12 (wrong password), rc=1 (net/timeout/auth)
    local probe_rc=0
    if probe_restic_repo /etc/restic/env "$restic_timeout"; then
      probe_rc=0
    else
      probe_rc=$?
    fi

    if [[ "$probe_rc" -eq 0 ]]; then
      ok "Remote Restic repository is reachable and already initialized."
    elif [[ "$probe_rc" -eq 10 ]]; then
      info "Remote storage reachable and repository not yet initialized (rc=10)."
      if [[ "${HARDEN_RESTIC_INIT:-0}" -eq 1 ]] || tty_confirm "Initialize remote Restic repository now (restic init)?"; then
        bash -c 'set -a && source /etc/restic/env && restic init'
        ok "Remote Restic repository initialized successfully"
      else
        err "Repository not initialized; aborting fail-closed without enabling broken timers."
        exit 1
      fi
    elif [[ "$probe_rc" -eq 12 ]]; then
      err "Remote Restic repository is reachable, but /etc/restic/pass does not match repository keys (wrong password or no key found, rc=12)."
      [[ -n "${RESTIC_PROBE_LAST_ERR:-}" ]] && err "Restic detail: ${RESTIC_PROBE_LAST_ERR}"
      err "Either restore the original /etc/restic/pass or point RESTIC_REPOSITORY in /etc/restic/env to a new repository path."
      exit 1
    elif [[ "$probe_rc" -eq 13 ]]; then
      err "Local/rclone configuration error during Restic probe (rc=13); verify remote section in /etc/restic/rclone.conf and /etc/restic/env."
      [[ -n "${RESTIC_PROBE_LAST_ERR:-}" ]] && err "Restic detail: ${RESTIC_PROBE_LAST_ERR}"
      exit 1
    else
      err "Remote Restic repository probe failed (network/timeout/auth error; timeout=${restic_timeout}s); check HARDEN_HTTPS_PROXY and /etc/restic/rclone.conf."
      [[ -n "${RESTIC_PROBE_LAST_ERR:-}" ]] && err "Restic detail: ${RESTIC_PROBE_LAST_ERR}"
      exit 1
    fi
  else
    warn "SKIP_NET_PREFLIGHT=1; skipping remote Restic repository probe/init."
  fi

  systemctl daemon-reload
  systemctl enable --now restic-backup.timer restic-check.timer
  ok "Restic backup and weekly check timers enabled"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local repo_probe="skipped"
  local restic_timeout="${HARDEN_RESTIC_TIMEOUT:-30}"

  if [[ ! -f /etc/systemd/system/restic-backup.timer || ! -x /usr/local/sbin/vps-backup.sh ]]; then
    status="NOT_APPLIED"
    notes+=("missing:restic-units")
  else
    if [[ ! -f /etc/restic/pass ]]; then
      status="FAIL"; notes+=("missing:/etc/restic/pass")
    fi
    if [[ ! -f /etc/restic/rclone.conf ]]; then
      status="FAIL"; notes+=("missing:/etc/restic/rclone.conf")
    fi
    if [[ "$(svc_state restic-backup.timer)" != "active" ]]; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("backup-timer!=active")
    fi
    if [[ "$(svc_state restic-check.timer)" != "active" ]]; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("check-timer!=active")
    fi
    if [[ -f /etc/restic/env && -f /etc/restic/pass && -f /etc/restic/rclone.conf && "${SKIP_NET_PREFLIGHT:-0}" -ne 1 ]]; then
      local prc=0
      if probe_restic_repo /etc/restic/env "$restic_timeout"; then
        prc=0
      else
        prc=$?
      fi
      case "$prc" in
        0)  repo_probe="reachable-initialized" ;;
        10) repo_probe="reachable-uninitialized"
            if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
            notes+=("repo-uninitialized") ;;
        12) repo_probe="wrong-password-or-key-mismatch"
            status="FAIL"
            notes+=("repo-wrong-password") ;;
        13) repo_probe="rclone-config-error"
            status="FAIL"
            notes+=("repo-config-error") ;;
        *)  repo_probe="unreachable-or-auth-error"
            status="FAIL"
            notes+=("repo-probe-failed") ;;
      esac
    fi
  fi

  local summary="restic_backup=${status} (repo=${repo_probe})"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'BACKUP_TIMER=%s\n' "$(svc_state restic-backup.timer)"
    printf 'CHECK_TIMER=%s\n' "$(svc_state restic-check.timer)"
    printf 'REPO_PROBE=%s\n' "$repo_probe"
    printf 'RESTIC_TIMEOUT=%s\n' "$restic_timeout"
    [[ -n "${RESTIC_PROBE_LAST_ERR:-}" ]] && printf 'PROBE_ERR=%s\n' "$RESTIC_PROBE_LAST_ERR"
    ls -la /etc/restic/pass /etc/restic/env /etc/restic/rclone.conf 2>&1 || true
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
