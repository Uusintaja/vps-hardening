#!/usr/bin/env bash
# ==============================================================================
# plugins/20_unbound_dot.sh - Batch 20 | required
# Local Unbound DoT + DNSSEC on 127.0.0.1:53 with PID-scoped atomic rollback
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="20_unbound_dot"
PLUGIN_BATCH="20"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="Local Unbound DoT + DNSSEC resolver with immutable /etc/resolv.conf and rollback"

# Script-scope state variables for EXIT trap safety under set -u (F-03)
RESOLV_BAK="/run/vps-harden-resolv.$$.bak"
UNBOUND_BAK="/run/vps-harden-unbound.$$.bak"
RESOLVED_WAS_ACTIVE=0
RESOLVED_WAS_ENABLED=0
UNBOUND_PREEXISTING=0
UNBOUND_HAD_CONF=0
RESOLV_WAS_IMMUTABLE=0
RESOLV_REWRITTEN=0
RESOLV_LOCKED=0
TRANSITION_ACTIVE=0

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cleanup_dns() {
  local rc=$?
  set +e
  if [[ "${TRANSITION_ACTIVE:-0}" -eq 1 ]]; then
    if [[ "${RESOLV_REWRITTEN:-0}" -eq 1 && "${RESOLV_LOCKED:-0}" -eq 0 ]]; then
      chattr -i /etc/resolv.conf 2>/dev/null || true
      if [[ -e "${RESOLV_BAK:-}" || -L "${RESOLV_BAK:-}" ]]; then
        warn "Restoring original /etc/resolv.conf after DNS transition failure..."
        rm -f /etc/resolv.conf 2>/dev/null || true
        cp -a "$RESOLV_BAK" /etc/resolv.conf 2>/dev/null || true
        [[ "${RESOLV_WAS_IMMUTABLE:-0}" -eq 1 ]] && chattr +i /etc/resolv.conf 2>/dev/null || true
      fi
    fi
    if [[ "${UNBOUND_PREEXISTING:-0}" -eq 1 ]]; then
      if [[ "${UNBOUND_HAD_CONF:-0}" -eq 1 && -f "${UNBOUND_BAK:-}" ]]; then
        cp -a "$UNBOUND_BAK" /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true
      else
        rm -f /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true
      fi
      systemctl restart unbound 2>/dev/null || true
    else
      warn "Rolling back newly staged unbound configuration and service..."
      systemctl disable --now unbound 2>/dev/null || true
      if [[ "${UNBOUND_HAD_CONF:-0}" -eq 0 ]]; then
        rm -f /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true
      elif [[ -f "${UNBOUND_BAK:-}" ]]; then
        cp -a "$UNBOUND_BAK" /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true
      fi
      if [[ "${UNBOUND_LIMITS_CREATED:-0}" -eq 1 ]]; then
        rm -f /etc/systemd/system/unbound.service.d/limits.conf 2>/dev/null || true
        rmdir /etc/systemd/system/unbound.service.d 2>/dev/null || true
      fi
      systemctl daemon-reload 2>/dev/null || true
      if [[ "${RESOLVED_WAS_ENABLED:-0}" -eq 1 ]]; then
        systemctl enable systemd-resolved 2>/dev/null || true
      fi
      if [[ "${RESOLVED_WAS_ACTIVE:-0}" -eq 1 ]]; then
        systemctl start systemd-resolved 2>/dev/null || true
      fi
    fi
  fi
  rm -f "${RESOLV_BAK:-}" "${UNBOUND_BAK:-}" 2>/dev/null || true
  return "$rc"
}

emit_unbound_diag() {
  local probe_label="${1:-}"
  local probe_rc="${2:-}"
  local probe_out="${3:-}"
  if [[ -n "$probe_label" ]]; then
    warn "Unbound probe '${probe_label}' failed (rc=${probe_rc}):"
    if [[ -n "$probe_out" ]]; then
      printf '%s\n' "$probe_out" | head -n 25 | sanitize_stream | sed 's/^/[dig] /' >&2 || true
    else
      warn "[dig] (empty output)"
    fi
  fi
  if command -v journalctl >/dev/null 2>&1; then
    warn "Recent unbound journal entries (since ${UNBOUND_START_UTC:-start}):"
    if [[ -n "${UNBOUND_START_UTC:-}" ]]; then
      journalctl -u unbound --since "$UNBOUND_START_UTC" -n 20 --no-pager 2>/dev/null | sed 's/^/[unbound] /' >&2 || true
    else
      journalctl -u unbound -n 15 --no-pager 2>/dev/null | sed 's/^/[unbound] /' >&2 || true
    fi
  fi
}

cmd_apply() {
  local -a dot_upstreams=()
  local upstreams_nl=""
  upstreams_nl="$(resolve_dot_upstreams)"
  mapfile -t dot_upstreams <<< "$upstreams_nl"

  # Automatically allow loopback upstream queries ONLY when HARDEN_DOT_UPSTREAMS
  # explicitly targets 127.x or ::1 (e.g. local test DoT relay; R-03).
  local dnq_localhost="yes"
  local upstream
  for upstream in "${dot_upstreams[@]}"; do
    if [[ "$upstream" =~ ^(127\.|::1@) ]]; then
      dnq_localhost="no"
      info "Loopback DoT upstream detected (${upstream}); setting do-not-query-localhost: no"
      break
    fi
  done

  local upstreams_csv=""
  upstreams_csv="$(IFS=','; printf '%s' "${dot_upstreams[*]}")"
  info "Configuring Unbound DoT upstreams=${upstreams_csv} (do-not-query-localhost=${dnq_localhost})"

  trap cleanup_dns EXIT

  systemctl is-active --quiet systemd-resolved 2>/dev/null && RESOLVED_WAS_ACTIVE=1
  systemctl is-enabled --quiet systemd-resolved 2>/dev/null && RESOLVED_WAS_ENABLED=1
  if systemctl is-active --quiet unbound 2>/dev/null && grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.1([[:space:]]|$)' /etc/resolv.conf 2>/dev/null; then
    UNBOUND_PREEXISTING=1
    info "Detected preexisting local Unbound DNS; preserving rollback snapshot."
  fi
  if [[ "$(lsattr -d /etc/resolv.conf 2>/dev/null | awk '{print $1}' || true)" == *i* ]]; then
    RESOLV_WAS_IMMUTABLE=1
  fi
  if [[ -f /etc/unbound/unbound.conf.d/00-hardening.conf ]]; then
    cp -a /etc/unbound/unbound.conf.d/00-hardening.conf "$UNBOUND_BAK"
    UNBOUND_HAD_CONF=1
  fi

  TRANSITION_ACTIVE=1

  if [[ "$RESOLVED_WAS_ACTIVE" -eq 1 || "$RESOLVED_WAS_ENABLED" -eq 1 ]]; then
    systemctl disable --now systemd-resolved
  fi

  install -d -m 0755 /etc/unbound/unbound.conf.d
  {
    cat <<EOF
server:
    interface: 127.0.0.1
    interface: ::1
    interface: 172.17.0.1
    ip-freebind: yes
    port: 53
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
    access-control: 172.16.0.0/12 allow
    access-control: 0.0.0.0/0 refuse
    access-control: ::/0 refuse

    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"

    val-clean-additional: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-referral-path: yes
    harden-algo-downgrade: yes
    harden-below-nxdomain: yes
    harden-large-queries: yes
    use-caps-for-id: yes
    do-not-query-localhost: ${dnq_localhost}

    num-threads: 2
    so-sndbuf: 0
    so-rcvbuf: 0
    msg-cache-size: 32m
    rrset-cache-size: 64m
    cache-min-ttl: 60
    cache-max-ttl: 86400
    prefetch: yes
    serve-expired: yes
    serve-expired-ttl: 259200
    serve-expired-client-timeout: 1800

    verbosity: 0
    log-queries: no
    log-replies: no
    log-servfail: yes

forward-zone:
    name: "."
    forward-tls-upstream: yes
EOF
    for upstream in "${dot_upstreams[@]}"; do
      printf '    forward-addr: %s\n' "$upstream"
    done
  } > /etc/unbound/unbound.conf.d/00-hardening.conf

  UNBOUND_LIMITS_CREATED=0
  [[ ! -e /etc/systemd/system/unbound.service.d/limits.conf ]] && UNBOUND_LIMITS_CREATED=1
  install -d -m 0755 /etc/systemd/system/unbound.service.d
  cat <<'EOF' > /etc/systemd/system/unbound.service.d/limits.conf
[Service]
MemoryMax=256M
Restart=on-failure
EOF

  UNBOUND_START_UTC="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  if [[ -x /usr/libexec/unbound-helper ]]; then
    /usr/libexec/unbound-helper root_trust_anchor_update 2>/dev/null || true
  fi
  unbound-checkconf
  systemctl daemon-reload
  systemctl enable --now unbound
  systemctl restart unbound

  # Mandatory DNSSEC AD + critical domain probe BEFORE locking /etc/resolv.conf
  local dig_ad="" dig_rc=0
  if dig_ad="$(dig @127.0.0.1 example.com +dnssec +time=5 +tries=3 2>&1)"; then
    dig_rc=0
  else
    dig_rc=$?
  fi
  if [[ "$dig_rc" -ne 0 ]] || ! grep -q 'flags:.* ad' <<< "$dig_ad"; then
    err "Local Unbound did not return DNSSEC AD flag for example.com; refusing to touch /etc/resolv.conf."
    emit_unbound_diag "example.com +dnssec" "$dig_rc" "$dig_ad"
    exit 1
  fi

  local domain dig_res="" dom_rc=0
  for domain in example.com deb.debian.org download.docker.com registry-1.docker.io; do
    if dig_res="$(dig @127.0.0.1 "$domain" +dnssec +short +time=5 +tries=3 2>&1)"; then
      dom_rc=0
    else
      dom_rc=$?
    fi
    if [[ "$dom_rc" -ne 0 || -z "$dig_res" ]]; then
      err "Local Unbound failed to resolve ${domain}; refusing to touch /etc/resolv.conf."
      emit_unbound_diag "${domain} +short" "$dom_rc" "$dig_res"
      exit 1
    fi
  done
  ok "DNSSEC AD and critical domain probes passed"

  # Prevent dhcpcd from fighting chattr +i on /etc/resolv.conf (F-08)
  if [[ -f /etc/dhcpcd.conf ]] && ! grep -Eq '^[[:space:]]*nohook[[:space:]]+.*resolv\.conf' /etc/dhcpcd.conf; then
    printf '\n# Added by vps-hardening (20_unbound_dot) to prevent dhcpcd overwriting immutable resolv.conf\nnohook resolv.conf\n' >> /etc/dhcpcd.conf
    ok "Added 'nohook resolv.conf' to /etc/dhcpcd.conf"
  fi

  if [[ -e /etc/resolv.conf || -L /etc/resolv.conf ]]; then
    cp -a /etc/resolv.conf "$RESOLV_BAK"
  fi
  RESOLV_REWRITTEN=1
  chattr -i /etc/resolv.conf 2>/dev/null || true
  rm -f /etc/resolv.conf
  printf 'nameserver 127.0.0.1\noptions edns0 trust-ad\n' > /etc/resolv.conf
  chmod 0644 /etc/resolv.conf
  chattr +i /etc/resolv.conf
  RESOLV_LOCKED=1
  TRANSITION_ACTIVE=0
  ok "Unbound DoT+DNSSEC active and /etc/resolv.conf locked immutable"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local dig_ad="" dig_bad="" dig_reg="" resolv_attrs=""

  if [[ ! -f /etc/unbound/unbound.conf.d/00-hardening.conf ]]; then
    status="NOT_APPLIED"
    notes+=("missing:00-hardening.conf")
  else
    if ! grep -q 'forward-tls-upstream: yes' /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null; then
      status="FAIL"; notes+=("dot-upstream-missing")
    fi
    if [[ "$(svc_state unbound.service)" != "active" ]]; then
      status="FAIL"; notes+=("unbound!=active")
    fi
    if ! grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.1([[:space:]]|$)' /etc/resolv.conf 2>/dev/null; then
      status="FAIL"; notes+=("resolv!=127.0.0.1")
    fi
    resolv_attrs="$(lsattr -d /etc/resolv.conf 2>/dev/null | awk '{print $1}' || true)"
    if [[ "$resolv_attrs" != *i* ]]; then
      status="FAIL"; notes+=("resolv-not-immutable")
    fi
    if command -v dig >/dev/null 2>&1; then
      dig_ad="$(dig @127.0.0.1 example.com +dnssec +time=4 +tries=2 2>/dev/null | grep -E 'flags:|status:' || true)"
      if ! grep -q 'flags:.* ad' <<< "$dig_ad"; then
        status="FAIL"; notes+=("dnssec-ad-missing")
      fi
      dig_bad="$(dig @127.0.0.1 dnssec-failed.org +time=4 +tries=2 2>/dev/null | grep -E 'status:' || true)"
      if ! grep -q 'status: SERVFAIL' <<< "$dig_bad"; then
        status="FAIL"; notes+=("dnssec-failed-not-servfail")
      fi
      dig_reg="$(dig @127.0.0.1 registry-1.docker.io +short +time=4 +tries=2 2>/dev/null || true)"
      if [[ -z "$dig_reg" ]]; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("docker-registry-dns-failed")
      fi
    fi
  fi

  local fwd_addrs="" dnq_cfg=""
  if [[ -f /etc/unbound/unbound.conf.d/00-hardening.conf ]]; then
    fwd_addrs="$(awk '/^[[:space:]]*forward-addr:[[:space:]]*/{print $2}' /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null | paste -sd ',' - || true)"
    dnq_cfg="$(awk '/^[[:space:]]*do-not-query-localhost:[[:space:]]*/{print $2; exit}' /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true)"
    if [[ "$status" != "NOT_APPLIED" && -n "$fwd_addrs" ]]; then
      local _u _host _priv_hit=0
      IFS=',' read -r -a _fwd_arr <<< "$fwd_addrs"
      for _u in "${_fwd_arr[@]}"; do
        _host="${_u%%@*}"
        if [[ "$_host" =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.) || "$_host" == "::1" ]]; then
          _priv_hit=1
          break
        fi
      done
      if [[ "$_priv_hit" -eq 1 && "${HARDEN_ALLOW_LAB_DOT:-0}" -ne 1 ]]; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("lab-private-dot-upstream")
      fi
    fi
  fi

  local summary="unbound_dot=${status}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'UNBOUND_SERVICE=%s\n' "$(svc_state unbound.service)"
    printf 'UNBOUND_FORWARD_ADDRS=%s\n' "${fwd_addrs:-unknown}"
    printf 'UNBOUND_DO_NOT_QUERY_LOCALHOST=%s\n' "${dnq_cfg:-unknown}"
    printf 'RESOLV_ATTRS=%s\n' "${resolv_attrs:-unknown}"
    cat /etc/resolv.conf 2>/dev/null || true
    printf 'DIG_AD=%s\n' "$dig_ad"
    printf 'DIG_BAD=%s\n' "$dig_bad"
    printf 'DIG_REGISTRY=%s\n' "${dig_reg//$'\n'/ }"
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
