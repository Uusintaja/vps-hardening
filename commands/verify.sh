#!/usr/bin/env bash
# ==============================================================================
# commands/verify.sh (v4.3.2) - Independent read-only live verification and system posture audit
# Sourced on demand by harden.sh (no execution priority ordering)
# ==============================================================================

run_system_posture_check() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local ports=""
  local reboot_flag="no"
  local ld_preload_st="absent"
  local uid0_users=""
  local apparmor_st="unavailable"

  if [[ -f /var/run/reboot-required ]]; then
    reboot_flag="yes"
    status="DEGRADED"
    notes+=("reboot-required")
  fi

  # Zero-cost SOP v2.6 baseline checks: /etc/ld.so.preload, UID 0, AppArmor (F-07/P2-5)
  if [[ -s /etc/ld.so.preload ]]; then
    ld_preload_st="non-empty"
    status="FAIL"
    notes+=("ld-so-preload-present")
  fi

  if [[ -r /etc/passwd ]]; then
    uid0_users="$(awk -F: '$3 == 0 {print $1}' /etc/passwd | tr '\n' ' ' | xargs || true)"
    if [[ -n "$uid0_users" && "$uid0_users" != "root" ]]; then
      status="FAIL"
      notes+=("extra-uid0:${uid0_users}")
    fi
  fi

  if command -v aa-status >/dev/null 2>&1; then
    if aa-status --enabled 2>/dev/null; then
      apparmor_st="enabled"
    else
      apparmor_st="disabled"
    fi
  fi
  if [[ "$apparmor_st" != "enabled" ]]; then
    if [[ "$status" == "PASS" ]]; then
      status="DEGRADED"
    fi
    notes+=("apparmor=${apparmor_st}")
  fi

  if command -v ss >/dev/null 2>&1; then
    ports="$(ss -tulnp 2>/dev/null || true)"
  else
    ports="(ss not installed)"
  fi

  local summary="kernel=$(uname -r), reboot_required=${reboot_flag}, apparmor=${apparmor_st}"
  if (( ${#notes[@]} > 0 )); then
    summary="${summary} (${notes[*]})"
  fi

  write_detail_header "$detail_file" "system_posture" "$status" "$summary"
  {
    printf 'KERNEL=%s\n' "$(uname -r)"
    printf 'UPTIME=%s\n' "$(uptime -p 2>/dev/null || echo unknown)"
    printf 'REBOOT_REQUIRED=%s\n' "$reboot_flag"
    printf 'LD_SO_PRELOAD=%s\n' "$ld_preload_st"
    printf 'UID0_USERS=%s\n' "${uid0_users:-unknown}"
    printf 'APPARMOR=%s\n' "$apparmor_st"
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

  if [[ "$ALLOW_NONROOT" -ne 1 && "${EUID}" -ne 0 ]]; then
    err "Run 'verify' as root or via sudo: sudo ./harden.sh verify"
    return 1
  fi

  local plugins_tsv
  plugins_tsv="$(discover_plugins)"

  # Pre-check --only match BEFORE creating log dir or touching latest-verify (F-12)
  if [[ -n "$only_id" ]]; then
    local pre_matched=0
    while IFS=$'\t' read -r _b _f _fp _pid _c _d; do
      [[ -n "$_pid" && "$_pid" == "$only_id" ]] && { pre_matched=1; break; }
    done <<< "$plugins_tsv"
    if [[ "$pre_matched" -eq 0 ]]; then
      err "Plugin not found: ${only_id}"
      return 2
    fi
  fi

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
      if [[ -f "$clean_detail" ]]; then
        local tmp_detail="${clean_detail}.strict.$$"
        (
          umask 077
          awk '
            /^STATUS=NOT_APPLIED$/ && !done_status {
              print "STATUS=FAIL"
              print "ORIGINAL_STATUS=NOT_APPLIED"
              print "STRICT_OVERRIDE=1"
              done_status=1
              next
            }
            { print }
          ' "$clean_detail" > "$tmp_detail"
        ) && mv -f "$tmp_detail" "$clean_detail" || rm -f "$tmp_detail"
      fi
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

  # Built-in cross-cutting host posture check (required criticality; F-07/P2-5)
  if [[ -z "$only_id" ]]; then
    local posture_out p_st p_sum
    posture_out="$(run_system_posture_check "${RUN_DIR}/details/system_posture.txt")"
    IFS=$'\t' read -r p_st p_sum <<< "$posture_out"
    printf '%s\t%s\t%s\t%s\t%s\n' "system_posture" "required" "$p_st" "$p_sum" "details/system_posture.txt" >> "$checks_tsv"
    case "$p_st" in
      PASS)     req_pass=$((req_pass + 1)) ;;
      DEGRADED) req_deg=$((req_deg + 1)) ;;
      *)        req_fail=$((req_fail + 1)) ;;
    esac
    human_req_rows+=("$(printf '  %-24s %-11s %s' "system_posture" "$p_st" "$p_sum")")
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
      printf 'EXIT_CODE=%s\n' "$exit_rc"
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
  printf 'OVERALL: %s (req: %d pass / %d fail / %d degraded / %d not_applied; opt: %d pass / %d fail / %d degraded / %d not_applied)\n' \
    "$overall" "$req_pass" "$req_fail" "$req_deg" "$req_na" "$opt_pass" "$opt_fail" "$opt_deg" "$opt_na"
  printf 'AGENT_EVIDENCE_DIR: %s\n' "$RUN_DIR"

  return "$exit_rc"
}

