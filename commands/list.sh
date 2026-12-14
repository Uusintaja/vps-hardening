#!/usr/bin/env bash
# ==============================================================================
# commands/list.sh (v4.2.0) - List discovered plugins and metadata (lockless, zero writes)
# Sourced on demand by harden.sh (no execution priority ordering)
# ==============================================================================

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
