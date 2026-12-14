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

DOT_UPSTREAMS=(
  "9.9.9.9@853#dns.quad9.net"
  "149.112.112.112@853#dns.quad9.net"
  "1.1.1.1@853#cloudflare-dns.com"
  "1.0.0.1@853#cloudflare-dns.com"
)

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cmd_apply() {
  # PID-scoped backup paths ensure zero cross-process cleanup collision
  local resolv_bak="/run/vps-harden-resolv.$$.bak"
  local unbound_bak="/run/vps-harden-unbound.$$.bak"
  local resolved_was_active=0 resolved_was_enabled=0
  local unbound_preexisting=0 unbound_had_conf=0
  local resolv_was_immutable=0 resolv_rewritten=0 resolv_locked=0
  local transition_active=0

  cleanup_dns() {
    local rc=$?
    set +e
    if [[ "$transition_active" -eq 1 ]]; then
      if [[ "$resolv_rewritten" -eq 1 && "$resolv_locked" -eq 0 ]]; then
        chattr -i /etc/resolv.conf 2>/dev/null || true
        if [[ -e "$resolv_bak" || -L "$resolv_bak" ]]; then
          warn "Restoring original /etc/resolv.conf after DNS transition failure..."
          rm -f /etc/resolv.conf 2>/dev/null || true
          cp -a "$resolv_bak" /etc/resolv.conf 2>/dev/null || true
          [[ "$resolv_was_immutable" -eq 1 ]] && chattr +i /etc/resolv.conf 2>/dev/null || true
        fi
      fi
      if [[ "$unbound_preexisting" -eq 1 ]]; then
        if [[ "$unbound_had_conf" -eq 1 && -f "$unbound_bak" ]]; then
          cp -a "$unbound_bak" /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true
        else
          rm -f /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true
        fi
        systemctl restart unbound 2>/dev/null || true
      else
        systemctl stop unbound 2>/dev/null || true
        if [[ "$resolved_was_enabled" -eq 1 ]]; then
          systemctl enable systemd-resolved 2>/dev/null || true
        fi
        if [[ "$resolved_was_active" -eq 1 ]]; then
          systemctl start systemd-resolved 2>/dev/null || true
        fi
      fi
    fi
    rm -f "$resolv_bak" "$unbound_bak" 2>/dev/null || true
    return "$rc"
  }
  trap cleanup_dns EXIT

  systemctl is-active --quiet systemd-resolved 2>/dev/null && resolved_was_active=1
  systemctl is-enabled --quiet systemd-resolved 2>/dev/null && resolved_was_enabled=1
  if systemctl is-active --quiet unbound 2>/dev/null && grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.1([[:space:]]|$)' /etc/resolv.conf 2>/dev/null; then
    unbound_preexisting=1
    info "Detected preexisting local Unbound DNS; preserving rollback snapshot."
  fi
  if [[ "$(lsattr -d /etc/resolv.conf 2>/dev/null | awk '{print $1}' || true)" == *i* ]]; then
    resolv_was_immutable=1
  fi
  if [[ -f /etc/unbound/unbound.conf.d/00-hardening.conf ]]; then
    cp -a /etc/unbound/unbound.conf.d/00-hardening.conf "$unbound_bak"
    unbound_had_conf=1
  fi

  transition_active=1

  if [[ "$resolved_was_active" -eq 1 || "$resolved_was_enabled" -eq 1 ]]; then
    systemctl disable --now systemd-resolved
  fi

  install -d -m 0755 /etc/unbound/unbound.conf.d
  {
    cat <<'EOF'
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
    do-not-query-localhost: yes

    num-threads: 2
    msg-cache-size: 32m
    rrset-cache-size: 64m
    cache-min-ttl: 60
    cache-max-ttl: 86400
    prefetch: yes

    verbosity: 0
    log-queries: no
    log-replies: no
    log-servfail: yes

forward-zone:
    name: "."
    forward-tls-upstream: yes
EOF
    local upstream
    for upstream in "${DOT_UPSTREAMS[@]}"; do
      printf '    forward-addr: %s\n' "$upstream"
    done
  } > /etc/unbound/unbound.conf.d/00-hardening.conf

  install -d -m 0755 /etc/systemd/system/unbound.service.d
  cat <<'EOF' > /etc/systemd/system/unbound.service.d/limits.conf
[Service]
MemoryMax=256M
Restart=on-failure
EOF

  unbound-checkconf
  systemctl daemon-reload
  systemctl enable --now unbound
  systemctl restart unbound

  # Mandatory DNSSEC AD + critical domain probe BEFORE locking /etc/resolv.conf
  local dig_ad
  dig_ad="$(dig @127.0.0.1 example.com +dnssec +time=5 +tries=3 2>/dev/null || true)"
  if ! grep -q 'flags:.* ad' <<< "$dig_ad"; then
    err "Local Unbound did not return DNSSEC AD flag for example.com; refusing to touch /etc/resolv.conf."
    exit 1
  fi

  local domain dig_res
  for domain in example.com deb.debian.org download.docker.com registry-1.docker.io; do
    dig_res="$(dig @127.0.0.1 "$domain" +dnssec +short +time=5 +tries=3 2>/dev/null || true)"
    if [[ -z "$dig_res" ]]; then
      err "Local Unbound failed to resolve ${domain}; refusing to touch /etc/resolv.conf."
      exit 1
    fi
  done
  ok "DNSSEC AD and critical domain probes passed"

  if [[ -e /etc/resolv.conf || -L /etc/resolv.conf ]]; then
    cp -a /etc/resolv.conf "$resolv_bak"
  fi
  resolv_rewritten=1
  chattr -i /etc/resolv.conf 2>/dev/null || true
  rm -f /etc/resolv.conf
  printf 'nameserver 127.0.0.1\noptions edns0 trust-ad\n' > /etc/resolv.conf
  chmod 0644 /etc/resolv.conf
  chattr +i /etc/resolv.conf
  resolv_locked=1
  transition_active=0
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

  local summary="unbound_dot=${status}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'UNBOUND_SERVICE=%s\n' "$(svc_state unbound.service)"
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
