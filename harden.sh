#!/usr/bin/env bash
# ==============================================================================
# harden.sh (v4.1.0) - Thin Orchestrator for Plugin-Based VPS Hardening System
# Pure ASCII English CLI | Subprocess Plugin Isolation | Independent Verify
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_DIR="${HARDEN_PLUGIN_DIR:-${SCRIPT_DIR}/plugins}"
STATE_DIR="${HARDEN_STATE_DIR:-/var/lib/vps-hardening/state}"
LOG_BASE="${HARDEN_LOG_BASE:-/var/log/vps-hardening}"
LOCK_FILE="${HARDEN_LOCK_FILE:-/run/vps-hardening.lock}"
ALLOW_NONROOT="${HARDEN_ALLOW_NONROOT:-0}"

LOCK_ACQUIRED=0
RUN_DIR=""
RUN_ID=""
RUN_OUTCOME="FAILED"
CAUGHT_SIGNAL="NONE"
FAILED_PLUGIN="NONE"
REQUIRED_PASS=0
REQUIRED_FAIL=0
OPTIONAL_PASS=0
OPTIONAL_FAIL=0
SKIPPED_COUNT=0

usage() {
  cat <<'EOF'
Usage: harden.sh <command> [options]

Commands:
  apply     Run hardening plugins in strict numeric batch order (00 -> 10 -> 20 -> 30 -> 40)
  verify    Run independent read-only live verification (writes isolated evidence bundle only)
  status    Show saved plugin execution states and latest run summaries (zero disk writes, no lock)
  list      List all discovered plugins with batch and criticality metadata (zero disk writes, no lock)
  netcheck  Run read-only network preflight (HTTPS repos, DoT TCP/853, NTS TCP/4460, proxy)

Options for 'apply':
  --batch <NN>      Run only plugins in numeric batch NN (e.g. 00, 10, 20, 30, 40)
  --only <id>       Run only a single plugin by PLUGIN_ID (e.g. 40_restic_backup)
  --force           Re-run plugins even if state is already DONE (clears old state fail-closed first)
  --dry-run         Print execution plan without mutating system state

Options for 'verify':
  --strict          Final sign-off gate: required NOT_APPLIED -> FAIL (rc=1); required DEGRADED -> rc=2
  --only <id>       Verify only a single plugin by PLUGIN_ID

Network / Tuning Environment Variables:
  HARDEN_HTTP_PROXY / HARDEN_HTTPS_PROXY / HARDEN_NO_PROXY   Proxy propagated to apt/curl/rclone
  HARDEN_DOT_UPSTREAMS       Comma-separated ip@port#sni list for Unbound DoT (default: Quad9+CF)
  HARDEN_RESTIC_TIMEOUT      Restic repo probe timeout in seconds (default: 30)
  HARDEN_RESTIC_INIT=1       Non-interactive approval for initial 'restic init'
  HARDEN_SSH_ALLOWLIST       Comma-separated IPs/CIDRs exempt from SSH rate limit
  HARDEN_REBOOT_TIME         Daily off-peak reboot window HH:MM (default: 04:30)

General:
  -h, --help        Show this help
EOF
}

# Discover and validate plugin metadata safely in a subshell
# Outputs tab-separated: BATCH \t FILE \t FPATH \t ID \t CRITICALITY \t DESCRIPTION
discover_plugins() {
  local f=""
  local meta_out=""
  local p_id="" p_batch="" p_crit="" p_desc=""
  local -a rows=()

  if [[ ! -d "$PLUGIN_DIR" ]]; then
    err "Plugin directory not found: ${PLUGIN_DIR}"
    return 1
  fi

  shopt -s nullglob
  for f in "${PLUGIN_DIR}"/*.sh; do
    [[ -f "$f" ]] || continue
    p_id="" p_batch="" p_crit="" p_desc=""
    if ! meta_out="$("$f" meta 2>/dev/null)"; then
      err "Plugin failed 'meta' query: ${f}"
      return 1
    fi
    while IFS='=' read -r k v; do
      case "$k" in
        PLUGIN_ID)          p_id="$v" ;;
        PLUGIN_BATCH)       p_batch="$v" ;;
        PLUGIN_CRITICALITY) p_crit="$v" ;;
        PLUGIN_DESCRIPTION) p_desc="$v" ;;
      esac
    done <<< "$meta_out"

    if [[ -z "$p_id" || ! "$p_batch" =~ ^[0-9]{2}$ ]]; then
      err "Invalid plugin metadata in ${f} (PLUGIN_ID='${p_id}', PLUGIN_BATCH='${p_batch}')."
      return 1
    fi

    # Fail-closed default criticality: anything other than explicit 'optional' is 'required'
    if [[ "$p_crit" != "optional" && "$p_crit" != "required" ]]; then
      warn "Plugin ${p_id} declared invalid/missing PLUGIN_CRITICALITY='${p_crit}'; defaulting to 'required' (fail-closed)."
      p_crit="required"
    fi

    rows+=("${p_batch}"$'\t'"$(basename "$f")"$'\t'"${f}"$'\t'"${p_id}"$'\t'"${p_crit}"$'\t'"${p_desc}")
  done
  shopt -u nullglob

  if (( ${#rows[@]} == 0 )); then
    return 0
  fi

  printf '%s\n' "${rows[@]}" | LC_ALL=C sort -t $'\t' -k1,1n -k2,2
}

init_log_dir() {
  local prefix="$1"
  local link_name="$2"
  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  RUN_ID="${prefix}-${ts}-pid$$"
  RUN_DIR="${LOG_BASE}/${RUN_ID}"

  if ! install -d -m 0700 "$LOG_BASE" "$RUN_DIR" 2>/dev/null || [[ ! -w "$RUN_DIR" ]]; then
    warn "Cannot create persistent log directory ${RUN_DIR}; falling back to /run..."
    RUN_DIR="/run/vps-hardening-${RUN_ID}"
    if ! install -d -m 0700 "$RUN_DIR" 2>/dev/null || [[ ! -w "$RUN_DIR" ]]; then
      err "Cannot create any writable log directory; aborting fail-closed."
      return 1
    fi
    warn "Logs degraded to temporary dir ${RUN_DIR}; persistent symlink ${LOG_BASE}/${link_name} not updated."
  else
    ln -sfn "$RUN_DIR" "${LOG_BASE}/${link_name}" 2>/dev/null || true
  fi
}

cmd_list() {
  local plugins_tsv
  plugins_tsv="$(discover_plugins)"
  printf '%-6s %-26s %-10s %s\n' "BATCH" "PLUGIN_ID" "LEVEL" "DESCRIPTION"
  printf '%-6s %-26s %-10s %s\n' "-----" "-------------------------" "---------" "-----------"
  while IFS=$'\t' read -r batch fname fpath pid crit desc; do
    [[ -z "$pid" ]] && continue
    printf '%-6s %-26s %-10s %s\n' "$batch" "$pid" "$crit" "$desc"
  done <<< "$plugins_tsv"
}

cmd_netcheck() {
  if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    return 0
  fi
  if (( $# > 0 )); then
    err "Unknown netcheck option: $1"
    return 2
  fi

  local https_fail=0
  local dot_ok=0
  local dot_total=0
  local nts_ok=0

  printf '=== VPS Hardening Network Preflight (%s) ===\n' "$HARDEN_VERSION"
  if [[ -n "${http_proxy:-}" || -n "${https_proxy:-}" ]]; then
    printf 'PROXY_HTTP=%s\n' "$(printf '%s' "${http_proxy:-unset}" | sanitize_stream)"
    printf 'PROXY_HTTPS=%s\n' "$(printf '%s' "${https_proxy:-unset}" | sanitize_stream)"
    printf 'NO_PROXY=%s\n' "${no_proxy:-unset}"
  else
    printf 'PROXY=direct (set HARDEN_HTTP_PROXY / HARDEN_HTTPS_PROXY if behind proxy)\n'
  fi

  # 1. HTTPS repository endpoints
  if command -v curl >/dev/null 2>&1; then
    local name url
    for pair in \
      "debian-repo|https://deb.debian.org/debian/dists/trixie/Release" \
      "docker-gpg|https://download.docker.com/linux/debian/gpg"; do
      name="${pair%%|*}"
      url="${pair#*|}"
      if safe_timeout 15 curl -fsSI --connect-timeout 8 --max-time 12 "$url" >/dev/null 2>&1; then
        ok "HTTPS ${name} reachable (${url})"
      else
        warn "HTTPS ${name} UNREACHABLE (${url})"
        https_fail=$((https_fail + 1))
      fi
    done
  else
    warn "curl not installed; skipping HTTPS repo reachability checks."
    https_fail=$((https_fail + 1))
  fi

  # 2. DoT TCP/853 reachability (respects HARDEN_DOT_UPSTREAMS)
  local upstreams_csv="${HARDEN_DOT_UPSTREAMS:-9.9.9.9@853#dns.quad9.net,1.1.1.1@853#cloudflare-dns.com}"
  local entry hostport host port
  IFS=',' read -r -a dot_arr <<< "$upstreams_csv"
  for entry in "${dot_arr[@]}"; do
    entry="${entry//[[:space:]]/}"
    [[ -z "$entry" ]] && continue
    dot_total=$((dot_total + 1))
    hostport="${entry%%#*}"
    host="${hostport%%@*}"
    port="${hostport#*@}"
    [[ "$port" == "$hostport" || -z "$port" ]] && port="853"
    if safe_timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null; then
      ok "DoT TCP/${port} reachable (${entry})"
      dot_ok=$((dot_ok + 1))
    else
      warn "DoT TCP/${port} BLOCKED or timed out (${entry})"
    fi
  done

  # 3. Chrony NTS-KE TCP/4460 reachability
  if safe_timeout 5 bash -c 'exec 3<>"/dev/tcp/time.cloudflare.com/4460"' 2>/dev/null; then
    ok "NTS-KE TCP/4460 reachable (time.cloudflare.com:4460)"
    nts_ok=1
  else
    warn "NTS-KE TCP/4460 BLOCKED or timed out (time.cloudflare.com:4460)"
  fi

  printf 'NETCHECK_SUMMARY: https_fail=%d dot_ok=%d/%d nts_ok=%d\n' "$https_fail" "$dot_ok" "$dot_total" "$nts_ok"
  if (( dot_ok == 0 )); then
    warn "Hint: All DoT TCP/853 upstreams failed. 20_unbound_dot will fail until TCP/853 is reachable or HARDEN_DOT_UPSTREAMS is set to a reachable DoT server."
  fi
  if (( https_fail > 0 )); then
    warn "Hint: HTTPS repos failed. Export HARDEN_HTTP_PROXY and HARDEN_HTTPS_PROXY if this host requires a proxy."
    return 1
  fi
  return 0
}

cmd_status() {
  # Fail-closed if state directory exists but cannot be traversed/read (e.g. non-root reading 0700 dir)
  if [[ -e "$STATE_DIR" && ( ! -r "$STATE_DIR" || ! -x "$STATE_DIR" ) ]]; then
    err "Cannot read state directory ${STATE_DIR} (permission denied). Run with sudo: sudo ./harden.sh status"
    return 1
  fi

  local plugins_tsv
  plugins_tsv="$(discover_plugins)"

  # Pre-check readability of any existing state files before printing misleading PENDING
  local unreadable=0
  while IFS=$'\t' read -r batch fname fpath pid crit desc; do
    [[ -z "$pid" ]] && continue
    if [[ -e "${STATE_DIR}/${pid}.env" && ! -r "${STATE_DIR}/${pid}.env" ]]; then
      err "Cannot read state file ${STATE_DIR}/${pid}.env (permission denied). Run with sudo: sudo ./harden.sh status"
      unreadable=1
    fi
  done <<< "$plugins_tsv"
  if [[ "$unreadable" -ne 0 ]]; then
    return 1
  fi

  printf '=== Plugin Execution State (%s) ===\n' "$STATE_DIR"
  printf '%-6s %-26s %-10s %-10s %s\n' "BATCH" "PLUGIN_ID" "LEVEL" "STATUS" "UPDATED_UTC"
  printf '%-6s %-26s %-10s %-10s %s\n' "-----" "-------------------------" "---------" "---------" "-----------"
  while IFS=$'\t' read -r batch fname fpath pid crit desc; do
    [[ -z "$pid" ]] && continue
    local st="PENDING" upd="-"
    if [[ -f "${STATE_DIR}/${pid}.env" ]]; then
      st="$(awk -F= '$1=="STATUS"{print $2}' "${STATE_DIR}/${pid}.env" 2>/dev/null || echo UNKNOWN)"
      upd="$(awk -F= '$1=="UPDATED_UTC"{print $2}' "${STATE_DIR}/${pid}.env" 2>/dev/null || echo -)"
      st="${st:-UNKNOWN}"
      upd="${upd:--}"
    fi
    printf '%-6s %-26s %-10s %-10s %s\n' "$batch" "$pid" "$crit" "$st" "$upd"
  done <<< "$plugins_tsv"

  if [[ -r "${LOG_BASE}/latest-apply/summary.env" ]]; then
    printf '\n=== Latest Apply Summary (%s/latest-apply/summary.env) ===\n' "$LOG_BASE"
    cat "${LOG_BASE}/latest-apply/summary.env"
  fi
  if [[ -r "${LOG_BASE}/latest-verify/summary.env" ]]; then
    printf '\n=== Latest Verify Summary (%s/latest-verify/summary.env) ===\n' "$LOG_BASE"
    cat "${LOG_BASE}/latest-verify/summary.env"
  fi
}

# Built-in cross-cutting host posture check for verify subsystem
run_system_posture_check() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local ports=""
  local reboot_flag="no"

  if [[ -f /var/run/reboot-required ]]; then
    reboot_flag="yes"
    status="DEGRADED"
    notes+=("reboot-required")
  fi

  if command -v ss >/dev/null 2>&1; then
    ports="$(ss -tulnp 2>/dev/null || true)"
  else
    ports="(ss not installed)"
  fi

  local summary="kernel=$(uname -r), reboot_required=${reboot_flag}"
  if (( ${#notes[@]} > 0 )); then
    summary="${summary} (${notes[*]})"
  fi

  write_detail_header "$detail_file" "system_posture" "$status" "$summary"
  {
    printf 'KERNEL=%s\n' "$(uname -r)"
    printf 'UPTIME=%s\n' "$(uptime -p 2>/dev/null || echo unknown)"
    printf 'REBOOT_REQUIRED=%s\n' "$reboot_flag"
    printf '%s\n' '--- LISTENING_SOCKETS ---'
    printf '%s\n' "$ports" | sanitize_stream
  } >> "$detail_file"

  printf '%s\t%s\n' "$status" "$summary"
}

cmd_verify() {
  local strict=0
  local only_id=""
  while (( $# > 0 )); do
    case "$1" in
      --strict) strict=1; shift ;;
      --only)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          err "Option --only requires a plugin ID."
          return 2
        fi
        only_id="$2"; shift 2 ;;
      -h|--help) usage; return 0 ;;
      *) err "Unknown verify option: $1"; return 2 ;;
    esac
  done

  local plugins_tsv
  plugins_tsv="$(discover_plugins)"

  init_log_dir "verify" "latest-verify"
  install -d -m 0700 "${RUN_DIR}/details"
  local checks_tsv="${RUN_DIR}/checks.tsv"
  local summary_env="${RUN_DIR}/summary.env"
  (umask 077; printf 'id\tcriticality\tstatus\tsummary\tdetail_file\n' > "$checks_tsv")

  local req_pass=0 req_fail=0 req_deg=0 req_na=0
  local opt_pass=0 opt_fail=0 opt_deg=0 opt_na=0
  local matched=0
  local -a human_req_rows=()
  local -a human_opt_rows=()

  while IFS=$'\t' read -r -u 3 batch fname fpath pid crit desc; do
    [[ -z "$pid" ]] && continue
    if [[ -n "$only_id" && "$pid" != "$only_id" ]]; then
      continue
    fi
    matched=1
    local raw_detail="${RUN_DIR}/details/${pid}.raw"
    local clean_detail="${RUN_DIR}/details/${pid}.txt"
    local vrc=0
    local vstatus="FAIL"
    local vsummary=""

    if "$fpath" verify "$raw_detail" >/dev/null 2>&1; then
      vrc=0
    else
      vrc=$?
    fi

    if [[ -f "$raw_detail" ]]; then
      (umask 077; sanitize_stream < "$raw_detail" > "$clean_detail")
      rm -f "$raw_detail"
      vsummary="$(awk -F= '$1=="SUMMARY"{sub(/^SUMMARY=/,""); print; exit}' "$clean_detail" 2>/dev/null || true)"
    else
      write_detail_header "$clean_detail" "$pid" "FAIL" "verify produced no detail file"
    fi

    case "$vrc" in
      0) vstatus="PASS" ;;
      2) vstatus="DEGRADED" ;;
      3) vstatus="NOT_APPLIED" ;;
      *) vstatus="FAIL" ;;
    esac

    if [[ "$strict" -eq 1 && "$crit" == "required" && "$vstatus" == "NOT_APPLIED" ]]; then
      vstatus="FAIL"
      vsummary="${vsummary:-not applied} (strict mode)"
    fi
    vsummary="${vsummary:-rc=${vrc}}"
    vsummary="${vsummary//$'\t'/ }"
    vsummary="${vsummary//$'\n'/ }"

    printf '%s\t%s\t%s\t%s\t%s\n' "$pid" "$crit" "$vstatus" "$vsummary" "details/${pid}.txt" >> "$checks_tsv"

    if [[ "$crit" == "required" ]]; then
      case "$vstatus" in
        PASS)        req_pass=$((req_pass + 1)) ;;
        DEGRADED)    req_deg=$((req_deg + 1)) ;;
        NOT_APPLIED) req_na=$((req_na + 1)) ;;
        *)           req_fail=$((req_fail + 1)) ;;
      esac
      human_req_rows+=("$(printf '  %-24s %-11s %s' "$pid" "$vstatus" "$vsummary")")
    else
      case "$vstatus" in
        PASS)        opt_pass=$((opt_pass + 1)) ;;
        DEGRADED)    opt_deg=$((opt_deg + 1)) ;;
        NOT_APPLIED) opt_na=$((opt_na + 1)) ;;
        *)           opt_fail=$((opt_fail + 1)) ;;
      esac
      human_opt_rows+=("$(printf '  %-24s %-11s %s' "$pid" "$vstatus" "$vsummary")")
    fi
  done 3<<< "$plugins_tsv"

  if [[ -n "$only_id" && "$matched" -eq 0 ]]; then
    err "Plugin not found: ${only_id}"
    return 2
  fi

  # Built-in cross-cutting host posture check (when not filtered to a single plugin)
  if [[ -z "$only_id" ]]; then
    local posture_out p_st p_sum
    posture_out="$(run_system_posture_check "${RUN_DIR}/details/system_posture.txt")"
    IFS=$'\t' read -r p_st p_sum <<< "$posture_out"
    printf '%s\t%s\t%s\t%s\t%s\n' "system_posture" "optional" "$p_st" "$p_sum" "details/system_posture.txt" >> "$checks_tsv"
    if [[ "$p_st" == "PASS" ]]; then
      opt_pass=$((opt_pass + 1))
    else
      opt_deg=$((opt_deg + 1))
    fi
    human_opt_rows+=("$(printf '  %-24s %-11s %s' "system_posture" "$p_st" "$p_sum")")
  fi

  local overall="PASS"
  local exit_rc=0
  if (( req_fail > 0 )); then
    overall="FAIL"
    exit_rc=1
  elif (( strict == 1 && req_deg > 0 )); then
    overall="FAIL_DEGRADED"
    exit_rc=2
  elif (( req_na > 0 )); then
    overall="INCOMPLETE"
    exit_rc=0
  elif (( req_deg > 0 || opt_fail > 0 || opt_deg > 0 )); then
    overall="PASS_DEGRADED"
    exit_rc=0
  fi

  local latest_apply_id="NONE"
  if [[ -r "${LOG_BASE}/latest-apply/summary.env" ]]; then
    latest_apply_id="$(awk -F= '$1=="RUN_ID"{print $2}' "${LOG_BASE}/latest-apply/summary.env" 2>/dev/null || echo NONE)"
  fi

  (
    umask 077
    {
      printf 'HARDEN_VERSION=%s\n' "$HARDEN_VERSION"
      printf 'VERIFY_ID=%s\n' "$RUN_ID"
      printf 'UTC=%s\n' "$(date -u +%FT%TZ)"
      printf 'STRICT_MODE=%s\n' "$strict"
      printf 'OVERALL=%s\n' "$overall"
      printf 'REQUIRED_PASS=%s\n' "$req_pass"
      printf 'REQUIRED_FAIL=%s\n' "$req_fail"
      printf 'REQUIRED_DEGRADED=%s\n' "$req_deg"
      printf 'REQUIRED_NOT_APPLIED=%s\n' "$req_na"
      printf 'OPTIONAL_PASS=%s\n' "$opt_pass"
      printf 'OPTIONAL_FAIL=%s\n' "$opt_fail"
      printf 'OPTIONAL_DEGRADED=%s\n' "$opt_deg"
      printf 'OPTIONAL_NOT_APPLIED=%s\n' "$opt_na"
      printf 'KERNEL=%s\n' "$(uname -r)"
      printf 'LATEST_APPLY_ID=%s\n' "$latest_apply_id"
      printf 'CHECKS_TSV=%s\n' "$checks_tsv"
      printf 'DETAILS_DIR=%s/details\n' "$RUN_DIR"
    } > "$summary_env"
  )

  # Compact Human-Readable Output
  printf '=== VPS Hardening Verification (%s | strict=%s) ===\n' "$HARDEN_VERSION" "$strict"
  if (( ${#human_req_rows[@]} > 0 )); then
    printf '[REQUIRED]\n'
    printf '%s\n' "${human_req_rows[@]}"
  fi
  if (( ${#human_opt_rows[@]} > 0 )); then
    printf '[OPTIONAL]\n'
    printf '%s\n' "${human_opt_rows[@]}"
  fi
  printf 'OVERALL: %s (req: %d pass / %d fail / %d degraded / %d not_applied; opt: %d pass / %d fail / %d degraded)\n' \
    "$overall" "$req_pass" "$req_fail" "$req_deg" "$req_na" "$opt_pass" "$opt_fail" "$opt_deg"
  printf 'AGENT_EVIDENCE_DIR: %s\n' "$RUN_DIR"

  return "$exit_rc"
}

write_apply_summary() {
  local rc="$1"
  [[ -n "${RUN_DIR:-}" && -d "${RUN_DIR:-}" ]] || return 0
  (
    umask 077
    {
      printf 'HARDEN_VERSION=%s\n' "$HARDEN_VERSION"
      printf 'RUN_ID=%s\n' "$RUN_ID"
      printf 'ENDED_UTC=%s\n' "$(date -u +%FT%TZ)"
      printf 'OUTCOME=%s\n' "$RUN_OUTCOME"
      printf 'EXIT_CODE=%s\n' "$rc"
      printf 'SIGNAL=%s\n' "$CAUGHT_SIGNAL"
      printf 'FAILED_PLUGIN=%s\n' "$FAILED_PLUGIN"
      printf 'REQUIRED_PASS=%s\n' "$REQUIRED_PASS"
      printf 'REQUIRED_FAIL=%s\n' "$REQUIRED_FAIL"
      printf 'OPTIONAL_PASS=%s\n' "$OPTIONAL_PASS"
      printf 'OPTIONAL_FAIL=%s\n' "$OPTIONAL_FAIL"
      printf 'SKIPPED_COUNT=%s\n' "$SKIPPED_COUNT"
      printf 'RUN_DIR=%s\n' "$RUN_DIR"
    } > "${RUN_DIR}/summary.env"
  )
}

on_apply_signal() {
  CAUGHT_SIGNAL="$1"
  RUN_OUTCOME="SIGNALED"
  warn "Received SIG${CAUGHT_SIGNAL}; stopping orchestrator cleanly."
  exit "$2"
}

on_apply_exit() {
  local rc=$?
  trap - ERR
  set +e
  if [[ "$LOCK_ACQUIRED" -ne 1 ]]; then
    return "$rc"
  fi
  if [[ "$CAUGHT_SIGNAL" != "NONE" ]]; then
    RUN_OUTCOME="SIGNALED"
  elif [[ "$rc" -ne 0 && "$RUN_OUTCOME" != "FAILED" && "$RUN_OUTCOME" != "CANCELLED" ]]; then
    RUN_OUTCOME="FAILED"
  fi
  write_apply_summary "$rc"
  printf 'APPLY_OUTCOME=%s APPLY_RC=%s\n' "$RUN_OUTCOME" "$rc"
  [[ -n "${RUN_DIR:-}" ]] && printf 'APPLY_LOG_DIR=%s\n' "$RUN_DIR"
  return "$rc"
}

print_batch00_handoff() {
  printf '\n'
  warn "Batch 00 (root bootstrap & SSH hardening) is complete."
  warn "Recommended next step: verify SSH login as your new admin user in a second terminal, reboot if kernel was upgraded, then run: sudo ./harden.sh apply"
}

cmd_apply() {
  local filter_batch=""
  local only_id=""
  local force=0
  local dry_run=0

  while (( $# > 0 )); do
    case "$1" in
      --batch)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          err "Option --batch requires a two-digit batch number (e.g. 00, 10)."
          return 2
        fi
        filter_batch="$2"; shift 2 ;;
      --only)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          err "Option --only requires a plugin ID."
          return 2
        fi
        only_id="$2"; shift 2 ;;
      --force)   force=1; shift ;;
      --dry-run) dry_run=1; shift ;;
      -h|--help) usage; return 0 ;;
      *) err "Unknown apply option: $1"; return 2 ;;
    esac
  done

  if [[ "$ALLOW_NONROOT" -ne 1 && "${EUID}" -ne 0 ]]; then
    err "Run 'apply' as root (Batch 00) or via sudo (Batch 10+)."
    return 1
  fi

  local plugins_tsv
  plugins_tsv="$(discover_plugins)"

  if [[ "$dry_run" -eq 1 ]]; then
    local dry_matched=0
    printf '=== Dry-Run Execution Plan ===\n'
    while IFS=$'\t' read -r batch fname fpath pid crit desc; do
      [[ -z "$pid" ]] && continue
      [[ -n "$filter_batch" && "$batch" != "$filter_batch" ]] && continue
      [[ -n "$only_id" && "$pid" != "$only_id" ]] && continue
      dry_matched=1
      local cur_st="PENDING"
      if [[ -r "${STATE_DIR}/${pid}.env" ]]; then
        cur_st="$(awk -F= '$1=="STATUS"{print $2}' "${STATE_DIR}/${pid}.env" 2>/dev/null || echo PENDING)"
      fi
      local action="RUN"
      if [[ "$cur_st" == "DONE" && "$force" -eq 0 ]]; then
        action="SKIP(DONE)"
      fi
      printf '  [Batch %s] %-24s %-9s %-10s %s\n' "$batch" "$pid" "$crit" "$action" "$desc"
    done <<< "$plugins_tsv"
    if [[ "$dry_matched" -eq 0 ]]; then
      err "No plugins matched the requested filter."
      return 2
    fi
    return 0
  fi

  # Acquire exclusive lock BEFORE creating log dir or touching latest-apply
  install -d -m 0755 "$(dirname "$LOCK_FILE")" 2>/dev/null || true
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    err "Another harden.sh apply instance is already running (lock: ${LOCK_FILE}). Refusing concurrent execution."
    return 1
  fi
  LOCK_ACQUIRED=1

  trap 'on_apply_signal INT 130' INT
  trap 'on_apply_signal TERM 143' TERM
  trap on_apply_exit EXIT

  init_log_dir "apply" "latest-apply"
  install -d -m 0700 "${RUN_DIR}/plugins"
  [[ -d "$STATE_DIR" ]] || install -d -m 0700 "$STATE_DIR"

  local matched=0
  local batch00_ran=0
  local prev_batch=""

  # Read plugin manifest via FD 3 so child plugins preserve real stdin (F-05)
  while IFS=$'\t' read -r -u 3 batch fname fpath pid crit desc; do
    [[ -z "$pid" ]] && continue
    [[ -n "$filter_batch" && "$batch" != "$filter_batch" ]] && continue
    [[ -n "$only_id" && "$pid" != "$only_id" ]] && continue
    matched=1

    # Batch 00 -> Batch 10 handoff check during full run
    if [[ -z "$filter_batch" && -z "$only_id" && "$batch00_ran" -eq 1 && "$batch" != "00" && "$prev_batch" == "00" ]]; then
      print_batch00_handoff
      RUN_OUTCOME="PASS"
      return 0
    fi
    prev_batch="$batch"

    local state_file="${STATE_DIR}/${pid}.env"
    local cur_st=""
    if [[ -f "$state_file" ]]; then
      cur_st="$(awk -F= '$1=="STATUS"{print $2}' "$state_file" 2>/dev/null || true)"
    fi

    if [[ "$cur_st" == "DONE" && "$force" -eq 0 ]]; then
      printf '[Batch %s] %-24s -> SKIP (already DONE)\n' "$batch" "$pid"
      SKIPPED_COUNT=$((SKIPPED_COUNT + 1))
      continue
    fi

    # Fail-closed removal of old state before forced/retry execution
    if [[ -e "$state_file" ]]; then
      if ! rm -f "$state_file"; then
        err "Cannot remove stale state file ${state_file}; aborting fail-closed."
        FAILED_PLUGIN="$pid"
        RUN_OUTCOME="FAILED"
        return 1
      fi
    fi

    local start_ts end_ts elapsed raw_log clean_log prc=0
    start_ts="$(date -u +%s)"
    raw_log="${RUN_DIR}/plugins/${pid}.raw"
    clean_log="${RUN_DIR}/plugins/${pid}.log"

    printf '[Batch %s] %-24s (%s) RUNNING...\n' "$batch" "$pid" "$crit"
    if HARDEN_RUN_DIR="$RUN_DIR" HARDEN_STATE_DIR="$STATE_DIR" "$fpath" apply >"$raw_log" 2>&1; then
      prc=0
    else
      prc=$?
    fi
    end_ts="$(date -u +%s)"
    elapsed=$(( end_ts - start_ts ))

    if [[ -f "$raw_log" ]]; then
      (umask 077; sanitize_stream < "$raw_log" > "$clean_log")
      rm -f "$raw_log"
    fi

    if [[ "$prc" -eq 0 ]]; then
      (
        umask 077
        {
          printf 'PLUGIN_ID=%s\n' "$pid"
          printf 'BATCH=%s\n' "$batch"
          printf 'CRITICALITY=%s\n' "$crit"
          printf 'STATUS=DONE\n'
          printf 'EXIT_CODE=0\n'
          printf 'UPDATED_UTC=%s\n' "$(date -u +%FT%TZ)"
          printf 'RUN_ID=%s\n' "$RUN_ID"
        } > "$state_file"
      )
      printf '[Batch %s] %-24s -> PASS (%ss)\n' "$batch" "$pid" "$elapsed"
      if [[ "$crit" == "required" ]]; then
        REQUIRED_PASS=$((REQUIRED_PASS + 1))
      else
        OPTIONAL_PASS=$((OPTIONAL_PASS + 1))
      fi
      [[ "$batch" == "00" ]] && batch00_ran=1
    else
      (
        umask 077
        {
          printf 'PLUGIN_ID=%s\n' "$pid"
          printf 'BATCH=%s\n' "$batch"
          printf 'CRITICALITY=%s\n' "$crit"
          printf 'STATUS=FAILED\n'
          printf 'EXIT_CODE=%s\n' "$prc"
          printf 'UPDATED_UTC=%s\n' "$(date -u +%FT%TZ)"
          printf 'RUN_ID=%s\n' "$RUN_ID"
        } > "$state_file"
      )
      if [[ "$crit" == "required" ]]; then
        REQUIRED_FAIL=$((REQUIRED_FAIL + 1))
        FAILED_PLUGIN="$pid"
        RUN_OUTCOME="FAILED"
        err "[Batch ${batch}] ${pid} (required) FAILED (rc=${prc}, ${elapsed}s). See ${clean_log}"
        return "$prc"
      else
        OPTIONAL_FAIL=$((OPTIONAL_FAIL + 1))
        warn "[Batch ${batch}] ${pid} (optional) FAILED (rc=${prc}, ${elapsed}s); continuing in degraded mode. See ${clean_log}"
      fi
    fi
  done 3<<< "$plugins_tsv"

  if [[ "$matched" -eq 0 ]]; then
    err "No plugins matched the requested filter."
    RUN_OUTCOME="FAILED"
    return 2
  fi

  # Also print Batch 00 handoff reminder when invoked explicitly via --batch 00
  if [[ "$filter_batch" == "00" && "$batch00_ran" -eq 1 ]]; then
    print_batch00_handoff
  fi

  if (( OPTIONAL_FAIL > 0 )); then
    RUN_OUTCOME="PASS_DEGRADED"
  else
    RUN_OUTCOME="PASS"
  fi
  return 0
}

case "${1:-}" in
  apply)    shift; cmd_apply "$@" ;;
  verify)   shift; cmd_verify "$@" ;;
  status)   shift; cmd_status "$@" ;;
  list)     shift; cmd_list "$@" ;;
  netcheck) shift; cmd_netcheck "$@" ;;
  -h|--help|"") usage; exit 0 ;;
  *) err "Unknown command: $1"; usage; exit 2 ;;
esac
