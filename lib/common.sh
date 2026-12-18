#!/usr/bin/env bash
# ==============================================================================
# lib/common.sh - Shared pure-ASCII utilities for VPS Hardening System (v4.3.0)
# ==============================================================================

# Guard against double-sourcing
[[ -n "${_VPS_HARDEN_COMMON_LOADED:-}" ]] && return 0
_VPS_HARDEN_COMMON_LOADED=1

HARDEN_VERSION="v4.3.0"
RESTIC_PROBE_LAST_ERR=""

# Pure ASCII logging helpers
info() { printf '[INFO] %s\n' "$*"; }
ok()   { printf '[OK]   %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }
err()  { printf '[ERROR] %s\n' "$*" >&2; }

# harden_export_proxy_env: propagates explicit HARDEN_*_PROXY settings to standard
# proxy env vars while guaranteeing loopback addresses stay in NO_PROXY.
harden_export_proxy_env() {
  local has_proxy=0
  if [[ -n "${HARDEN_HTTP_PROXY:-}" ]]; then
    export http_proxy="$HARDEN_HTTP_PROXY"
    export HTTP_PROXY="$HARDEN_HTTP_PROXY"
    has_proxy=1
  fi
  if [[ -n "${HARDEN_HTTPS_PROXY:-}" ]]; then
    export https_proxy="$HARDEN_HTTPS_PROXY"
    export HTTPS_PROXY="$HARDEN_HTTPS_PROXY"
    has_proxy=1
  fi
  if [[ -n "${HARDEN_NO_PROXY:-}" || "$has_proxy" -eq 1 ]]; then
    local base_np="${HARDEN_NO_PROXY:-${NO_PROXY:-${no_proxy:-}}}"
    local item
    for item in 127.0.0.1 localhost ::1; do
      if [[ ",${base_np}," != *",${item},"* ]]; then
        base_np="${base_np:+${base_np},}${item}"
      fi
    done
    export no_proxy="$base_np"
    export NO_PROXY="$base_np"
  fi
}

harden_export_proxy_env

# safe_timeout: prevents timeout(1) from breaking script(1) PTY foreground pgrp
safe_timeout() {
  timeout --foreground "$@" </dev/null
}

# validate_admin_username: strict non-root Linux username validator
validate_admin_username() {
  local user="${1:-}"
  if [[ -z "$user" || "$user" == "root" ]]; then
    return 1
  fi
  if [[ ! "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    return 1
  fi
  return 0
}

# sanitize_stream: strips ANSI escapes and redacts URL credentials, webhook URLs,
# Bearer tokens, and common key-value secrets.
sanitize_stream() {
  sed -E \
    -e $'s/\x1b\\[[0-9;]*[a-zA-Z]//g' \
    -e 's#((https?|socks5h?)://)[^/@[:space:]]+:[^/@[:space:]]+@#\1***:***@#g' \
    -e 's#https?://[^[:space:]"'"'"']*(webhook|hook|bot|token|key)[^[:space:]"'"'"']*#[REDACTED_URL]#Ig' \
    -e 's#([?&](token|key|api_key|apikey|sig|signature|secret|auth|access_token|X-Amz-Signature)=)[^&[:space:]"'"'"']+#\1[REDACTED]#Ig' \
    -e 's#(Authorization[[:space:]]*:[[:space:]]*Bearer)[[:space:]]+[^[:space:]]+#\1 [REDACTED]#Ig' \
    -e 's#([[:alnum:]_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|WEBHOOK_URL)[[:space:]]*[:=][[:space:]]*)"[^"]*"#\1"[REDACTED]"#Ig' \
    -e 's#([[:alnum:]_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|WEBHOOK_URL)[[:space:]]*[:=][[:space:]]*)[^[:space:]"'"'"']+#\1[REDACTED]#Ig'
}

# tty_read: reads a line from /dev/tty when interactive, or stdin when piped/tested.
# Usage: tty_read <varname> <prompt> [silent:0|1] [timeout_sec:0]
tty_read() {
  local __var="$1"
  local __prompt="$2"
  local __silent="${3:-0}"
  local __timeout="${4:-0}"
  local __val=""
  local __rc=0
  local -a __opts=(-r)

  if [[ "$__silent" -eq 1 ]]; then
    __opts+=(-s)
  fi
  if (( __timeout > 0 )); then
    __opts+=(-t "$__timeout")
  fi

  if [[ -r /dev/tty && -w /dev/tty && "${HARDEN_FORCE_STDIN:-0}" -ne 1 ]]; then
    printf '%s' "$__prompt" >/dev/tty
    if read "${__opts[@]}" __val </dev/tty; then
      __rc=0
    else
      __rc=$?
    fi
    if [[ "$__silent" -eq 1 ]]; then
      printf '\n' >/dev/tty
    fi
  else
    if read "${__opts[@]}" -p "$__prompt" __val; then
      __rc=0
    else
      __rc=$?
    fi
    if [[ "$__silent" -eq 1 ]]; then
      printf '\n'
    fi
  fi

  printf -v "$__var" '%s' "$__val"
  return "$__rc"
}

# tty_confirm: returns 0 (yes), 1 (no or timeout), 2 (EOF)
tty_confirm() {
  local prompt="${1:-Continue?}"
  local timeout_sec="${2:-0}"
  local ans=""
  local rc=0
  local full_prompt="${prompt} [y/N]: "
  if (( timeout_sec > 0 )); then
    full_prompt="${prompt} [y/N] (${timeout_sec}s timeout): "
  fi

  if tty_read ans "$full_prompt" 0 "$timeout_sec"; then
    rc=0
  else
    rc=$?
  fi

  if (( rc != 0 )); then
    if (( timeout_sec > 0 && rc > 128 )); then
      warn "Confirmation timed out after ${timeout_sec}s; treating as No."
      return 1
    fi
    err "Confirmation read failed (EOF): ${prompt}"
    return 2
  fi

  if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
    return 0
  fi
  return 1
}

# apt_retry: retries apt-get with backoff against transient 502/network errors
apt_retry() {
  local attempt=1
  local max_attempts=3
  local delay=5
  local -a apt_opts=()
  if [[ -n "${http_proxy:-}" ]]; then
    apt_opts+=(-o "Acquire::http::Proxy=${http_proxy}")
  fi
  if [[ -n "${https_proxy:-}" ]]; then
    apt_opts+=(-o "Acquire::https::Proxy=${https_proxy}")
  fi
  while true; do
    if DEBIAN_FRONTEND=noninteractive apt-get "${apt_opts[@]}" "$@"; then
      return 0
    fi
    if (( attempt >= max_attempts )); then
      err "apt-get $* failed after ${max_attempts} attempts."
      return 1
    fi
    warn "apt-get $* failed (attempt ${attempt}/${max_attempts}); retrying in ${delay}s..."
    sleep "$delay"
    attempt=$((attempt + 1))
    delay=$((delay * 2))
  done
}

# svc_state: single-line systemd unit active state
svc_state() {
  local unit="$1"
  local st=""
  if command -v systemctl >/dev/null 2>&1; then
    st="$(systemctl is-active "$unit" 2>/dev/null || true)"
    st="${st%%$'\n'*}"
  fi
  printf '%s' "${st:-unknown}"
}

# probe_restic_repo: read-only Restic repo reachability probe (A10 + --no-lock + R-01 rc=12).
# Returns:
#   0  = reachable & initialized
#   10 = reachable & uninitialized (ONLY rc=10 + explicit missing-repo message, no net/auth error)
#   12 = reachable & wrong password / no matching key in repository (R-01)
#   13 = local/rclone configuration error (e.g. missing remote section in rclone.conf; P2-2)
#   1  = unreachable / timeout / network / remote auth failure / error
probe_restic_repo() {
  local env_file="${1:-/etc/restic/env}"
  local timeout_sec="${2:-${HARDEN_RESTIC_TIMEOUT:-30}}"
  local out=""
  local rc=0
  RESTIC_PROBE_LAST_ERR=""

  if out="$(safe_timeout "$timeout_sec" bash -c 'set -a && source "$1" && restic --no-cache --no-lock cat config' _ "$env_file" 2>&1 >/dev/null)"; then
    return 0
  else
    rc=$?
  fi

  RESTIC_PROBE_LAST_ERR="$(printf '%s' "$out" | tr '\n' ' ' | sed 's/[[:space:]]\+/ /g' | cut -c1-240 | sanitize_stream)"

  # Timeout is ALWAYS a failure
  if (( rc == 124 )); then
    return 1
  fi

  # Explicit wrong password / key mismatch (rc=12) separated from network/timeout errors (R-01)
  if (( rc == 12 )) || grep -qiE 'wrong password or no key found' <<< "$out"; then
    return 12
  fi

  # Local/rclone configuration errors (rc=13) separated from network/timeout errors (P2-2)
  if grep -qiE "didn't find section|failed to create file system|config file.*not found" <<< "$out"; then
    return 13
  fi

  # Non-10 exit codes are failures
  if (( rc != 10 )); then
    return 1
  fi

  # Explicit network/auth/cancel indicators are ALWAYS failures even if rc==10
  if grep -qiE 'connection refused|dial tcp|401|403|unauthorized|forbidden|context canceled|i/o timeout|timed out|no such host|tls:' <<< "$out"; then
    return 1
  fi

  # Only rc=10 with explicit repository-does-not-exist counts as uninitialized
  if grep -qiE 'repository does not exist|config: no such file or directory' <<< "$out"; then
    return 10
  fi

  return 1
}

# write_detail_header: helper for plugin verify detail files
write_detail_header() {
  local detail_file="$1"
  local plugin_id="$2"
  local status="$3"
  local summary="$4"
  (
    umask 077
    {
      printf 'PLUGIN_ID=%s\n' "$plugin_id"
      printf 'UTC=%s\n' "$(date -u +%FT%TZ)"
      printf 'STATUS=%s\n' "$status"
      printf 'SUMMARY=%s\n' "$summary"
      printf '%s\n' '--- EVIDENCE ---'
    } > "$detail_file"
  )
}
