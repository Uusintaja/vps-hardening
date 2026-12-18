#!/usr/bin/env bash
# ==============================================================================
# harden.sh (v4.3.0) - Thin Orchestrator for Plugin-Based VPS Hardening System
# Pure ASCII English CLI | Subprocess Plugin Isolation | Verify & Agent Bundle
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

COMMAND_DIR="${SCRIPT_DIR}/commands"
RUN_DIR=""
RUN_ID=""

usage() {
  cat <<'EOF'
Usage: harden.sh <command> [options]

Commands:
  apply     Run hardening plugins in strict numeric batch order (00 -> 10 -> 20 -> 30 -> 40)
  verify    Run independent read-only live verification (writes isolated evidence bundle only)
  bundle    Run heavy Agent deep-audit checks (ssh-audit, debsums, container DNS, snapshot)
            and pack the entire log directory into a downloadable .tar.xz archive
  status    Show saved plugin execution states and latest run summaries (zero disk writes, no lock)
  list      List all discovered plugins with batch and criticality metadata (zero disk writes, no lock)
  netcheck  Run read-only network preflight (HTTPS repos, DoT TCP/853, NTS IPv4/IPv6, proxy)

Options for 'apply':
  --batch <NN>      Run only plugins in numeric batch NN (e.g. 00, 10, 20, 30, 40)
  --only <id>       Run only a single plugin by PLUGIN_ID (e.g. 40_restic_backup)
  --force           Re-run plugins even if state is already DONE (clears old state fail-closed first)
  --dry-run         Print execution plan without mutating system state

Options for 'verify':
  --strict          Final sign-off gate: required NOT_APPLIED -> FAIL (rc=1); required DEGRADED -> rc=2
  --only <id>       Verify only a single plugin by PLUGIN_ID

Options for 'bundle':
  --skip-deep       Pack existing logs into .tar.xz without running heavy deep-audit checks
  --allow-degraded  Return rc=0 instead of rc=2 when DEEP_AUDIT_OVERALL=DEGRADED
  --out <dir>       Output directory for the .tar.xz archive (default: $HARDEN_LOG_BASE)

Network / Tuning Environment Variables:
  HARDEN_HTTP_PROXY / HARDEN_HTTPS_PROXY / HARDEN_NO_PROXY   Proxy propagated to apt/curl/rclone
  HARDEN_DOT_UPSTREAMS       Comma-separated ip@port#sni list for Unbound DoT (default: Quad9+CF)
  HARDEN_RESTIC_TIMEOUT      Restic repo probe timeout in seconds (default: 30)
  HARDEN_RESTIC_INIT=1       Non-interactive approval for initial 'restic init'
  HARDEN_SSH_ALLOWLIST       Comma-separated IPs/CIDRs exempt from SSH rate limit
  HARDEN_REBOOT_TIME         Daily off-peak reboot window HH:MM (default: 04:30)
  HARDEN_BUNDLE_OFFLINE=1    Do not pull 'alpine' image during bundle container DNS check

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

dispatch_command() {
  local cmd="$1"
  shift
  local mod="${COMMAND_DIR}/${cmd}.sh"
  if [[ ! -r "$mod" ]]; then
    err "Command module not found: ${mod}"
    return 1
  fi
  # shellcheck disable=SC1090
  source "$mod"
  "cmd_${cmd}" "$@"
}

case "${1:-}" in
  apply|verify|bundle|status|list|netcheck)
    cmd="$1"; shift
    dispatch_command "$cmd" "$@"
    ;;
  -h|--help|"") usage; exit 0 ;;
  *) err "Unknown command: $1"; usage; exit 2 ;;
esac
