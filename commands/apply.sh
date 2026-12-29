#!/usr/bin/env bash
# ==============================================================================
# commands/apply.sh (v4.4.2) - Batch-ordered plugin execution engine with flock, state, and signal traps
# Sourced on demand by harden.sh (no execution priority ordering)
# ==============================================================================

LOCK_ACQUIRED=0
RUN_OUTCOME="FAILED"
CAUGHT_SIGNAL="NONE"
FAILED_PLUGIN="NONE"
REQUIRED_PASS=0
REQUIRED_FAIL=0
OPTIONAL_PASS=0
OPTIONAL_FAIL=0
SKIPPED_COUNT=0
TOTAL_PLUGINS=0
TOTAL_PLANNED=0
OPTIONAL_FAILED_PLUGINS=""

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
      local opt_failed_str="${OPTIONAL_FAILED_PLUGINS:-NONE}"
      local processed=$(( REQUIRED_PASS + REQUIRED_FAIL + OPTIONAL_PASS + OPTIONAL_FAIL + SKIPPED_COUNT ))
      local not_run=$(( TOTAL_PLANNED - processed ))
      (( not_run < 0 )) && not_run=0
      local filtered_out=$(( TOTAL_PLUGINS - TOTAL_PLANNED ))
      (( filtered_out < 0 )) && filtered_out=0
      printf 'SUMMARY_SCOPE=RUN_ONLY\n'
      printf 'TOTAL_PLUGINS=%s\n' "$TOTAL_PLUGINS"
      printf 'PLANNED_COUNT=%s\n' "$TOTAL_PLANNED"
      printf 'FILTERED_OUT_COUNT=%s\n' "$filtered_out"
      printf 'FAILED_PLUGIN=%s\n' "$FAILED_PLUGIN"
      printf 'OPTIONAL_FAILED_PLUGINS=%s\n' "$opt_failed_str"
      printf 'REQUIRED_PASS=%s\n' "$REQUIRED_PASS"
      printf 'REQUIRED_FAIL=%s\n' "$REQUIRED_FAIL"
      printf 'OPTIONAL_PASS=%s\n' "$OPTIONAL_PASS"
      printf 'OPTIONAL_FAIL=%s\n' "$OPTIONAL_FAIL"
      printf 'SKIPPED_COUNT=%s\n' "$SKIPPED_COUNT"
      printf 'NOT_RUN_COUNT=%s\n' "$not_run"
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
  if [[ -f /var/run/reboot-required ]]; then
    warn "NEED REBOOT: /var/run/reboot-required exists. Run 'sudo reboot' before Batch 10+."
  else
    info "NO REBOOT NEEDED: /var/run/reboot-required is absent."
  fi
  warn "Recommended next step: verify SSH login as your new admin user in a second terminal, reboot if required above, then run: cd /opt/vps-hardening && sudo ./harden.sh apply"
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

  # Pre-validate filter matches BEFORE locking or touching latest-apply (F-12)
  TOTAL_PLUGINS=0
  TOTAL_PLANNED=0
  while IFS=$'\t' read -r _b _f _fp _pid _c _d; do
    [[ -z "$_pid" ]] && continue
    TOTAL_PLUGINS=$((TOTAL_PLUGINS + 1))
    [[ -n "$filter_batch" && "$_b" != "$filter_batch" ]] && continue
    [[ -n "$only_id" && "$_pid" != "$only_id" ]] && continue
    TOTAL_PLANNED=$((TOTAL_PLANNED + 1))
  done <<< "$plugins_tsv"
  if [[ "$TOTAL_PLANNED" -eq 0 ]]; then
    err "No plugins matched the requested filter."
    return 2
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
    elif [[ "$prc" -eq 75 ]]; then
      (
        umask 077
        {
          printf 'PLUGIN_ID=%s\n' "$pid"
          printf 'BATCH=%s\n' "$batch"
          printf 'CRITICALITY=%s\n' "$crit"
          printf 'STATUS=DONE\n'
          printf 'EXIT_CODE=75\n'
          printf 'GUARDED_SKIP=1\n'
          printf 'UPDATED_UTC=%s\n' "$(date -u +%FT%TZ)"
          printf 'RUN_ID=%s\n' "$RUN_ID"
        } > "$state_file"
      )
      printf '[Batch %s] %-24s -> GUARDED_SKIP (externally managed config preserved; %ss)\n' "$batch" "$pid" "$elapsed"
      SKIPPED_COUNT=$((SKIPPED_COUNT + 1))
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
        OPTIONAL_FAILED_PLUGINS="${OPTIONAL_FAILED_PLUGINS:+${OPTIONAL_FAILED_PLUGINS},}${pid}"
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
