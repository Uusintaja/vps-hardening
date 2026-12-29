#!/usr/bin/env bash
# ==============================================================================
# commands/bundle.sh (v4.4.2) - Agent deep-audit runner and atomic .tar.xz log packager
# Sourced on demand by harden.sh (no execution priority ordering)
# ==============================================================================

cmd_bundle() {
  local skip_deep=0
  local allow_degraded=0
  local out_dir=""
  while (( $# > 0 )); do
    case "$1" in
      --skip-deep)      skip_deep=1; shift ;;
      --allow-degraded) allow_degraded=1; shift ;;
      --out)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          err "Option --out requires a target directory path."
          return 2
        fi
        out_dir="$2"; shift 2 ;;
      -h|--help) usage; return 0 ;;
      *) err "Unknown bundle option: $1"; return 2 ;;
    esac
  done

  if [[ "$ALLOW_NONROOT" -ne 1 && "${EUID}" -ne 0 ]]; then
    err "Run 'bundle' as root or via sudo: sudo ./harden.sh bundle"
    return 1
  fi

  local _bundle_verify_tmp=""
  local _bundle_tmp_archive=""
  local _ssh_audit_lock=""
  trap 'rm -f "${_bundle_verify_tmp:-}" "${_bundle_tmp_archive:-}" "${_ssh_audit_lock:-}"' RETURN

  if ! command -v tar >/dev/null 2>&1 || ! command -v xz >/dev/null 2>&1; then
    err "Both 'tar' and 'xz' (package xz-utils) are required to build a .tar.xz audit bundle."
    return 1
  fi

  install -d -m 0700 "$LOG_BASE" 2>/dev/null || true
  if [[ ! -d "$LOG_BASE" || ! -r "$LOG_BASE" ]]; then
    err "Log directory ${LOG_BASE} is missing or unreadable. Run with sudo: sudo ./harden.sh bundle"
    return 1
  fi

  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  local deep_dir=""
  local verify_rc=0
  local ssh_audit_rc="skipped"
  local ssh_audit_status="SKIPPED"
  local debsums_rc="skipped"
  local docker_dns_rc="skipped"
  local deep_overall="SKIPPED"
  local bundle_exit_rc=0

  if [[ "$skip_deep" -eq 0 ]]; then
    if ! declare -F cmd_verify >/dev/null 2>&1; then
      if [[ -r "${COMMAND_DIR}/verify.sh" ]]; then
        # shellcheck disable=SC1091
        source "${COMMAND_DIR}/verify.sh"
      else
        err "Required command module missing: ${COMMAND_DIR}/verify.sh"
        return 1
      fi
    fi

    info "Running fresh strict verification before deep audit..."
    _bundle_verify_tmp="$(umask 077; mktemp "${TMPDIR:-/tmp}/harden-bundle-verify.XXXXXX.raw")"
    if cmd_verify --strict > "$_bundle_verify_tmp" 2>&1; then
      verify_rc=0
    else
      verify_rc=$?
    fi

    init_log_dir "deep-audit" "latest-deep-audit"
    deep_dir="$RUN_DIR"
    (umask 077; sanitize_stream < "$_bundle_verify_tmp" > "${deep_dir}/00_verify_strict.txt")
    rm -f "$_bundle_verify_tmp"
    _bundle_verify_tmp=""
    info "Running heavy deep-audit checks into ${deep_dir}..."

    # 1. ssh-audit 127.0.0.1 (single-pass full capture + rc classification + 1 retry on CONNECTION_ERROR; P1-2/F-05/P3-1)
    if command -v ssh-audit >/dev/null 2>&1; then
      local sa_ver sa_rc=0 sa_raw="${deep_dir}/01_ssh_audit.raw"
      _ssh_audit_lock="/run/vps-harden-ssh-audit.lock"
      (umask 077; printf '%s\n' "$$" > "$_ssh_audit_lock") 2>/dev/null || _ssh_audit_lock=""
      sa_ver="$(ssh-audit --version 2>&1 | sanitize_stream | head -n 1 | sed 's/^#[[:space:]]*//' || true)"; sa_ver="${sa_ver:-UNKNOWN}"
      if safe_timeout 25 ssh-audit -n 127.0.0.1 > "$sa_raw" 2>&1; then
        sa_rc=0
      else
        sa_rc=$?
      fi
      if [[ "$sa_rc" -eq 1 ]]; then
        # rc=1 is CONNECTION_ERROR in ssh-audit (e.g. transient or PerSourcePenalties); retry once and keep both logs
        sleep 2
        {
          printf '\n=== RETRY ATTEMPT 2 (after rc=1 CONNECTION_ERROR) ===\n'
        } >> "$sa_raw"
        if safe_timeout 25 ssh-audit -n 127.0.0.1 >> "$sa_raw" 2>&1; then
          sa_rc=0
        else
          sa_rc=$?
        fi
      fi
      ssh_audit_rc="$sa_rc"
      case "$sa_rc" in
        0) ssh_audit_status="PASS" ;;
        2) ssh_audit_status="WARN" ;;
        3) ssh_audit_status="FAIL" ;;
        1) ssh_audit_status="CONNECTION_ERROR" ;;
        *) ssh_audit_status="UNKNOWN" ;;
      esac
      (
        umask 077
        {
          printf 'SSH_AUDIT_VERSION=%s\n' "$sa_ver"
          printf 'SSH_AUDIT_RC=%s\n' "$ssh_audit_rc"
          printf 'SSH_AUDIT_STATUS=%s\n' "$ssh_audit_status"
          printf 'SSH_AUDIT_RATE_NOTE=loopback-exempt-public-protected-by-nftables\n'
          printf -- '--- OUTPUT ---\n'
          sanitize_stream < "$sa_raw"
        } > "${deep_dir}/01_ssh_audit.txt"
      )
      if [[ -f /var/lib/vps-hardening/ssh-auth-watch.cursor ]] && command -v journalctl >/dev/null 2>&1; then
        sleep 1
        journalctl -u ssh.service --cursor-file=/var/lib/vps-hardening/ssh-auth-watch.cursor -o cat --no-pager >/dev/null 2>&1 || true
      fi
      if [[ -n "$_ssh_audit_lock" ]]; then
        rm -f "$_ssh_audit_lock"
        _ssh_audit_lock=""
      fi
      rm -f "$sa_raw"
    else
      ssh_audit_rc="skipped"
      ssh_audit_status="SKIPPED"
      (umask 077; printf 'ssh-audit not installed\n' > "${deep_dir}/01_ssh_audit.txt")
    fi

    # 2. debsums -s (package binary integrity)
    if command -v debsums >/dev/null 2>&1; then
      local ds_rc=0
      (
        umask 077
        if safe_timeout 180 debsums -s > "${deep_dir}/02_debsums.raw" 2>&1; then
          printf 'DEBSUMS_OK=1 (zero modified package files)\n' > "${deep_dir}/02_debsums.txt"
        else
          ds_rc=$?
          {
            printf 'DEBSUMS_RC=%s\n' "$ds_rc"
            sanitize_stream < "${deep_dir}/02_debsums.raw"
          } > "${deep_dir}/02_debsums.txt"
          exit "$ds_rc"
        fi
      ) && debsums_rc="0" || debsums_rc="$?"
      rm -f "${deep_dir}/02_debsums.raw"
    else
      (umask 077; printf 'debsums not installed\n' > "${deep_dir}/02_debsums.txt")
    fi

    # 3. Container-to-host Unbound DNS resolution test (alpine nslookup; P1-3 diagnostics)
    if command -v docker >/dev/null 2>&1 && [[ "$(svc_state docker.service)" == "active" ]]; then
      local has_alpine=0 pull_err="" pull_rc=0 pull_t0 pull_t1 pull_sec=0
      if docker image inspect alpine >/dev/null 2>&1; then
        has_alpine=1
      elif [[ "${HARDEN_BUNDLE_OFFLINE:-0}" -ne 1 ]]; then
        pull_t0="$(date -u +%s)"
        if pull_err="$(safe_timeout 60 docker pull alpine 2>&1)"; then
          has_alpine=1
          pull_rc=0
        else
          pull_rc=$?
        fi
        pull_t1="$(date -u +%s)"
        pull_sec=$(( pull_t1 - pull_t0 ))
      fi
      if [[ "$has_alpine" -eq 1 ]]; then
        local dd_rc=0
        if safe_timeout 30 docker run --rm --pull=never alpine nslookup example.com > "${deep_dir}/03_docker_dns.raw" 2>&1; then
          dd_rc=0
        else
          dd_rc=$?
        fi
        (umask 077; sanitize_stream < "${deep_dir}/03_docker_dns.raw" > "${deep_dir}/03_docker_dns.txt")
        rm -f "${deep_dir}/03_docker_dns.raw"
        docker_dns_rc="$dd_rc"
      else
        (
          umask 077
          {
            printf 'DOCKER_DNS_STATUS=SKIPPED\n'
            if [[ "${HARDEN_BUNDLE_OFFLINE:-0}" -eq 1 ]]; then
              printf 'REASON=HARDEN_BUNDLE_OFFLINE=1 and alpine image not cached locally\n'
            else
              printf 'REASON=alpine image unavailable (docker pull rc=%s elapsed=%ss)\n' "$pull_rc" "$pull_sec"
              printf 'HINT=HARDEN_HTTPS_PROXY does NOT apply to dockerd; configure a docker.service systemd drop-in proxy, pre-pull alpine, or set HARDEN_BUNDLE_OFFLINE=1\n'
              if [[ -n "$pull_err" ]]; then
                printf -- '--- DOCKER PULL OUTPUT ---\n'
                printf '%s\n' "$pull_err" | sanitize_stream
              fi
            fi
          } > "${deep_dir}/03_docker_dns.txt"
        )
        docker_dns_rc="skipped"
      fi
    else
      (umask 077; printf 'DOCKER_DNS_STATUS=SKIPPED\nREASON=docker.service not active\n' > "${deep_dir}/03_docker_dns.txt")
    fi

    # 4. Full sanitized host posture snapshot for Agent grep
    (
      umask 077
      {
        printf '=== UNAME ===\n'; uname -a 2>&1 || true
        printf '\n=== APPARMOR ===\n'; aa-status 2>&1 || echo "aa-status unavailable"
        printf '\n=== LISTENING SOCKETS ===\n'; ss -tulnp 2>&1 || true
        printf '\n=== NFTABLES host_fw ===\n'; nft list table inet host_fw 2>&1 || true
        printf '\n=== SYSTEMD TIMERS ===\n'; systemctl list-timers --all --no-pager 2>&1 || true
        printf '\n=== FAILED UNITS ===\n'; systemctl --failed --no-pager 2>&1 || true
        printf '\n=== JOURNAL DISK USAGE ===\n'; journalctl --disk-usage 2>&1 || true
        printf '\n=== SWAP ===\n'; swapon --show 2>&1 || true
        printf '\n=== CHRONY ===\n'; chronyc -N authdata 2>&1 || true; chronyc sources -v 2>&1 || true
        printf '\n=== BASELINE FILES ===\n'
        printf 'LD_SO_PRELOAD=%s\n' "$(test -s /etc/ld.so.preload && echo non-empty || echo absent)"
        printf 'ROOT_AUTH_KEYS=%s\n' "$(test -e /root/.ssh/authorized_keys && echo present || echo absent)"
        printf 'UID0_USERS=%s\n' "$(awk -F: '$3 == 0 {print $1}' /etc/passwd 2>/dev/null | tr '\n' ' ' || true)"
      } | sanitize_stream > "${deep_dir}/04_system_snapshot.txt"
    )

    # 5. Compute machine-readable DEEP_AUDIT_OVERALL and exit code (P1-1)
    deep_overall="PASS"
    bundle_exit_rc=0
    if [[ "$verify_rc" -ne 0 && "$verify_rc" -ne 2 ]] \
       || [[ "$debsums_rc" != "0" && "$debsums_rc" != "skipped" ]] \
       || [[ "$ssh_audit_status" == "FAIL" ]] \
       || [[ "$docker_dns_rc" != "0" && "$docker_dns_rc" != "skipped" ]]; then
      deep_overall="FAIL"
      bundle_exit_rc=1
    elif [[ "$verify_rc" -eq 2 || "$ssh_audit_status" != "PASS" || "$debsums_rc" == "skipped" || "$docker_dns_rc" == "skipped" ]]; then
      deep_overall="DEGRADED"
      if [[ "$allow_degraded" -eq 1 ]]; then
        bundle_exit_rc=0
      else
        bundle_exit_rc=2
      fi
    fi

    (
      umask 077
      {
        printf 'HARDEN_VERSION=%s\n' "$HARDEN_VERSION"
        printf 'DEEP_AUDIT_ID=%s\n' "$RUN_ID"
        printf 'UTC=%s\n' "$(date -u +%FT%TZ)"
        printf 'DEEP_AUDIT_OVERALL=%s\n' "$deep_overall"
        printf 'BUNDLE_EXIT_CODE=%s\n' "$bundle_exit_rc"
        printf 'VERIFY_STRICT_RC=%s\n' "$verify_rc"
        printf 'SSH_AUDIT_RC=%s\n' "$ssh_audit_rc"
        printf 'SSH_AUDIT_STATUS=%s\n' "$ssh_audit_status"
        printf 'DEBSUMS_RC=%s\n' "$debsums_rc"
        printf 'DOCKER_DNS_RC=%s\n' "$docker_dns_rc"
        printf 'DEEP_AUDIT_DIR=%s\n' "$deep_dir"
      } > "${deep_dir}/summary.env"
    )

    local msg="Deep audit finished: OVERALL=${deep_overall} (verify_strict_rc=${verify_rc} ssh_audit=${ssh_audit_status}/${ssh_audit_rc} debsums_rc=${debsums_rc} docker_dns_rc=${docker_dns_rc})"
    case "$deep_overall" in
      PASS)     ok "$msg" ;;
      DEGRADED) warn "$msg" ;;
      *)        err "$msg" ;;
    esac
  fi

  local target_dir="${out_dir:-$LOG_BASE}"
  # Never chmod an existing target directory (e.g. /tmp 1777); only create if absent (F-01)
  if [[ ! -d "$target_dir" ]]; then
    install -d -m 0700 "$target_dir" 2>/dev/null || true
  fi
  if [[ ! -w "$target_dir" ]]; then
    err "Output directory is not writable: ${target_dir}"
    return 1
  fi
  target_dir="$(cd -- "$target_dir" && pwd)"

  local log_parent log_name archive_path
  log_parent="$(cd -- "$(dirname -- "$LOG_BASE")" && pwd)"
  log_name="$(basename -- "$LOG_BASE")"
  archive_path="${target_dir}/vps-hardening-bundle-${ts}.tar.xz"
  # Stage archive outside LOG_BASE so GNU tar never sees LOG_BASE mutate while reading it
  _bundle_tmp_archive="$(umask 077; mktemp "${TMPDIR:-/tmp}/vps-hardening-bundle-${ts}.XXXXXX.tar.xz")"

  # Pack entire log directory into .tar.xz while excluding any prior .tar.xz / .tar archives (P2-5)
  if ! (
    umask 077
    tar --exclude='*.tar.xz' --exclude='*.tar' -cJf "$_bundle_tmp_archive" -C "$log_parent" "$log_name"
  ); then
    rm -f "$_bundle_tmp_archive"
    _bundle_tmp_archive=""
    err "Failed to create tar.xz bundle."
    return 1
  fi
  mv -f "$_bundle_tmp_archive" "$archive_path"
  _bundle_tmp_archive=""
  chmod 0600 "$archive_path" 2>/dev/null || true

  local sha size_h
  sha="$(sha256sum "$archive_path" | awk '{print $1}')"
  size_h="$(du -h "$archive_path" | awk '{print $1}')"

  printf '\n=== Agent Audit Bundle Ready ===\n'
  printf 'BUNDLE_COMPLETE=1\n'
  printf 'DEEP_AUDIT_OVERALL=%s\n' "$deep_overall"
  printf 'BUNDLE_PATH=%s\n' "$archive_path"
  printf 'BUNDLE_SIZE=%s\n' "$size_h"
  printf 'BUNDLE_SHA256=%s\n' "$sha"
  [[ -n "$deep_dir" ]] && printf 'DEEP_AUDIT_DIR=%s\n' "$deep_dir"
  printf 'Download example: scp <admin>@<vps>:%s .\n' "$archive_path"
  if [[ -n "${SUDO_USER:-}" && "$target_dir" == "$LOG_BASE" ]]; then
    printf 'Note: %s is root-only (0700). To download via scp as %s, copy via: sudo install -m 0600 -o %s %s /home/%s/\n' \
      "$LOG_BASE" "$SUDO_USER" "$SUDO_USER" "$archive_path" "$SUDO_USER"
  fi
  return "$bundle_exit_rc"
}
