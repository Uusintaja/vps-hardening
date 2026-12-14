#!/usr/bin/env bash
# ==============================================================================
# plugins/20_chrony_nts.sh - Batch 20 | optional
# Multi-source Chrony NTS with dual-source IPv6 4460/TCP safe_timeout probe
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="20_chrony_nts"
PLUGIN_BATCH="20"
PLUGIN_CRITICALITY="optional"
PLUGIN_DESCRIPTION="Multi-source Chrony NTS time synchronization with IPv6 NTS-KE probe"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cmd_apply() {
  rm -f /etc/chrony/sources.d/*.sources 2>/dev/null || true
  sed -i 's/^\(pool\|server\) /# \1 /g' /etc/chrony/chrony.conf
  sed -i 's|^sourcedir /run/chrony-dhcp|# &|' /etc/chrony/chrony.conf

  grep -q 'time.cloudflare.com' /etc/hosts || echo '162.159.200.1 time.cloudflare.com' >> /etc/hosts
  grep -q 'ptbtime1.ptb.de' /etc/hosts     || echo '192.53.103.108 ptbtime1.ptb.de' >> /etc/hosts
  grep -q 'ptbtime2.ptb.de' /etc/hosts     || echo '192.53.103.104 ptbtime2.ptb.de' >> /etc/hosts

  local ipv6_nts_ok=1
  if ! safe_timeout 4 bash -c 'exec 3<>/dev/tcp/2606:4700:f1::1/4460' 2>/dev/null; then
    ipv6_nts_ok=0
  else
    local netnod_v6=""
    netnod_v6="$(dig +short AAAA nts.netnod.se +time=4 2>/dev/null | sed -n '1p' || true)"
    if [[ -n "$netnod_v6" ]]; then
      if ! safe_timeout 4 bash -c "exec 3<>/dev/tcp/${netnod_v6}/4460" 2>/dev/null; then
        ipv6_nts_ok=0
      fi
    fi
  fi

  if [[ "$ipv6_nts_ok" -eq 0 ]]; then
    warn "IPv6 outbound NTS-KE (4460/TCP) unreachable; enabling chronyd -4 (IPv4-only)."
    if [[ -f /etc/default/chrony ]]; then
      if grep -q '^DAEMON_OPTS=' /etc/default/chrony; then
        grep -q -- '-4' /etc/default/chrony || sed -i 's/^DAEMON_OPTS="\(.*\)"/DAEMON_OPTS="\1 -4"/' /etc/default/chrony
      else
        echo 'DAEMON_OPTS="-F 1 -4"' >> /etc/default/chrony
      fi
    else
      echo 'DAEMON_OPTS="-F 1 -4"' > /etc/default/chrony
    fi
  fi

  install -d -m 0755 /etc/chrony/conf.d
  cat <<'EOF' > /etc/chrony/conf.d/00-nts.conf
server time.cloudflare.com iburst nts
server ptbtime1.ptb.de iburst nts
server ptbtime2.ptb.de iburst nts
server nts.netnod.se iburst nts
server ntppool1.time.nl iburst nts

authselectmode require
minsources 2
nocerttimecheck 1
ntsdumpdir /var/lib/chrony
EOF

  systemctl enable --now chrony
  systemctl restart chrony
  ok "Chrony NTS configured and running"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local auth_out="" tracking_out="" sources_out=""
  local nts_ok_cnt=0

  if [[ ! -f /etc/chrony/conf.d/00-nts.conf ]]; then
    status="NOT_APPLIED"
    notes+=("missing:00-nts.conf")
  else
    if ! grep -q 'time.cloudflare.com' /etc/hosts 2>/dev/null || ! grep -q 'ptbtime1.ptb.de' /etc/hosts 2>/dev/null; then
      status="DEGRADED"; notes+=("hosts-bootstrap-incomplete")
    fi
    if [[ "$(svc_state chrony.service)" != "active" ]]; then
      status="FAIL"; notes+=("chrony!=active")
    else
      auth_out="$(chronyc -N authdata 2>/dev/null || true)"
      nts_ok_cnt="$(awk '$2 == "NTS" && $3 != "0" {c++} END {print c+0}' <<< "$auth_out")"
      if (( nts_ok_cnt < 2 )); then
        status="FAIL"; notes+=("nts_peers=${nts_ok_cnt}<2")
      fi
      tracking_out="$(chronyc tracking 2>/dev/null || true)"
      sources_out="$(chronyc sources 2>/dev/null || true)"
      if ! grep -q '^\^\*' <<< "$sources_out" || grep -qi 'Not synchronised' <<< "$tracking_out"; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("not-synchronised")
      fi
    fi
  fi

  local summary="chrony_nts=${status} (nts_peers=${nts_ok_cnt})"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'CHRONY_SERVICE=%s\n' "$(svc_state chrony.service)"
    printf 'NTS_OK_PEERS=%s\n' "$nts_ok_cnt"
    printf '%s\n' "$auth_out"
    printf '%s\n' "$tracking_out"
    printf '%s\n' "$sources_out"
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
