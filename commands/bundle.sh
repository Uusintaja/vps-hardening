#!/usr/bin/env bash
# ==============================================================================
# commands/bundle.sh (v4.2.0) - Agent deep-audit runner and atomic .tar.xz log packager
# Sourced on demand by harden.sh (no execution priority ordering)
# ==============================================================================

cmd_bundle() {
  local skip_deep=0
  local out_dir=""
  while (( $# > 0 )); do
    case "$1" in
      --skip-deep) skip_deep=1; shift ;;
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
  local verify_rc=0 ssh_audit_rc="skipped" debsums_rc="skipped" docker_dns_rc="skipped"

  if [[ "$skip_deep" -eq 0 ]]; then
    info "Running fresh strict verification before deep audit..."
    if cmd_verify --strict >/dev/null 2>&1; then
      verify_rc=0
    else
      verify_rc=$?
    fi

    init_log_dir "deep-audit" "latest-deep-audit"
    deep_dir="$RUN_DIR"
    info "Running heavy deep-audit checks into ${deep_dir}..."

    # 1. ssh-audit localhost
    (
      umask 077
      if command -v ssh-audit >/dev/null 2>&1; then
        ssh-audit -n localhost 2>&1 | sanitize_stream > "${deep_dir}/01_ssh_audit.txt" || true
      else
        printf 'ssh-audit not installed\n' > "${deep_dir}/01_ssh_audit.txt"
      fi
    )
    if command -v ssh-audit >/dev/null 2>&1; then
      if safe_timeout 20 ssh-audit -l fail localhost >/dev/null 2>&1; then
        ssh_audit_rc="0"
      else
        ssh_audit_rc="$?"
      fi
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

    # 3. Container-to-host Unbound DNS resolution test (alpine nslookup)
    if command -v docker >/dev/null 2>&1 && [[ "$(svc_state docker.service)" == "active" ]]; then
      local has_alpine=0
      if docker image inspect alpine >/dev/null 2>&1; then
        has_alpine=1
      elif [[ "${HARDEN_BUNDLE_OFFLINE:-0}" -ne 1 ]]; then
        safe_timeout 60 docker pull alpine >/dev/null 2>&1 && has_alpine=1 || true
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
        (umask 077; printf 'alpine image unavailable (set HARDEN_HTTPS_PROXY or pre-pull alpine)\n' > "${deep_dir}/03_docker_dns.txt")
        docker_dns_rc="skipped"
      fi
    else
      (umask 077; printf 'docker not active; skipped container DNS check\n' > "${deep_dir}/03_docker_dns.txt")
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

    (
      umask 077
      {
        printf 'HARDEN_VERSION=%s\n' "$HARDEN_VERSION"
        printf 'DEEP_AUDIT_ID=%s\n' "$RUN_ID"
        printf 'UTC=%s\n' "$(date -u +%FT%TZ)"
        printf 'VERIFY_STRICT_RC=%s\n' "$verify_rc"
        printf 'SSH_AUDIT_RC=%s\n' "$ssh_audit_rc"
        printf 'DEBSUMS_RC=%s\n' "$debsums_rc"
        printf 'DOCKER_DNS_RC=%s\n' "$docker_dns_rc"
        printf 'DEEP_AUDIT_DIR=%s\n' "$deep_dir"
      } > "${deep_dir}/summary.env"
    )
    ok "Deep audit completed (verify_strict_rc=${verify_rc} ssh_audit_rc=${ssh_audit_rc} debsums_rc=${debsums_rc} docker_dns_rc=${docker_dns_rc})"
  fi

  local target_dir="${out_dir:-$LOG_BASE}"
  install -d -m 0700 "$target_dir" 2>/dev/null || true
  if [[ ! -w "$target_dir" ]]; then
    err "Output directory is not writable: ${target_dir}"
    return 1
  fi
  target_dir="$(cd -- "$target_dir" && pwd)"

  local log_parent log_name archive_path tmp_archive
  log_parent="$(cd -- "$(dirname -- "$LOG_BASE")" && pwd)"
  log_name="$(basename -- "$LOG_BASE")"
  archive_path="${target_dir}/vps-hardening-bundle-${ts}.tar.xz"
  # Stage archive outside LOG_BASE so GNU tar never sees LOG_BASE mutate while reading it
  tmp_archive="$(umask 077; mktemp "${TMPDIR:-/tmp}/vps-hardening-bundle-${ts}.XXXXXX.tar.xz")"

  # Pack entire log directory into .tar.xz while excluding any prior .tar.xz archives
  if ! (
    umask 077
    tar --exclude='*.tar.xz' -cJf "$tmp_archive" -C "$log_parent" "$log_name"
  ); then
    rm -f "$tmp_archive"
    err "Failed to create tar.xz bundle."
    return 1
  fi
  mv -f "$tmp_archive" "$archive_path"
  chmod 0600 "$archive_path" 2>/dev/null || true

  local sha size_h
  sha="$(sha256sum "$archive_path" | awk '{print $1}')"
  size_h="$(du -h "$archive_path" | awk '{print $1}')"

  printf '\n=== Agent Audit Bundle Ready ===\n'
  printf 'BUNDLE_COMPLETE=1\n'
  printf 'BUNDLE_PATH=%s\n' "$archive_path"
  printf 'BUNDLE_SIZE=%s\n' "$size_h"
  printf 'BUNDLE_SHA256=%s\n' "$sha"
  [[ -n "$deep_dir" ]] && printf 'DEEP_AUDIT_DIR=%s\n' "$deep_dir"
  printf 'Download example: scp <admin>@<vps>:%s .\n' "$archive_path"
  if [[ -n "${SUDO_USER:-}" && "$target_dir" == "$LOG_BASE" ]]; then
    printf 'Note: %s is root-only (0700). To download via scp as %s, re-run with --out /tmp or copy via: sudo install -m 0600 -o %s %s /tmp/\n' \
      "$LOG_BASE" "$SUDO_USER" "$SUDO_USER" "$archive_path"
  fi
  return 0
}
