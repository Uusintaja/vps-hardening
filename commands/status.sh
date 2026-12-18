#!/usr/bin/env bash
# ==============================================================================
# commands/status.sh (v4.3.1) - Show saved plugin states and latest run summaries (lockless, zero writes)
# Sourced on demand by harden.sh (no execution priority ordering)
# ==============================================================================

cmd_status() {
  # Fail-closed if STATE_DIR or any existing ancestor directory (e.g. /var/lib/vps-hardening 0700)
  # cannot be read/traversed by the current user, preventing silent all-PENDING misreads.
  local check_path="$STATE_DIR"
  while true; do
    if [[ -e "$check_path" ]]; then
      if [[ ! -r "$check_path" || ! -x "$check_path" ]]; then
        err "Cannot access state directory ${STATE_DIR} (permission denied on ${check_path}). Run with sudo: sudo ./harden.sh status"
        return 1
      fi
      break
    fi
    local parent
    parent="$(dirname -- "$check_path")"
    [[ "$parent" == "$check_path" ]] && break
    check_path="$parent"
  done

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
