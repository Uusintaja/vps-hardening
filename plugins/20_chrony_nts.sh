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
    netnod_v6="$(dig +short AAAA nts.netnod.se +time=4 2>/dev/null | awk '/^[0-9a-fA-F:]+$/ && /:/ {print; exit}' || true)"
    if [[ -n "$netnod_v6" ]]; then
      if ! safe_timeout 4 bash -c 'exec 3<>"/dev/tcp/$1/4460"' _ "$netnod_v6" 2>/dev/null; then
        ipv6_nts_ok=0
      fi
    fi
  fi

  if [[ "$ipv6_nts_ok" -eq 0 ]]; then
    warn "IPv6 outbound NTS-KE (4460/TCP) unreachable; enabling chronyd -4 (IPv4-only)."
    if [[ -f /etc/default/chrony ]]; then
      if grep -q '^DAEMON_OPTS=' /etc/default/chrony; then
        if ! grep -Eq '^DAEMON_OPTS=.*(^|[[:space:]"'"'"'])-4([[:space:]"'"'"']|$)' /etc/default/chrony; then
          if grep -Eq '^DAEMON_OPTS=".*"$' /etc/default/chrony; then
            sed -i 's/^DAEMON_OPTS="\(.*\)"$/DAEMON_OPTS="\1 -4"/' /etc/default/chrony
          else
            sed -i 's/^DAEMON_OPTS=\(.*\)$/DAEMON_OPTS="\1 -4"/' /etc/default/chrony
          fi
        fi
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
  local auth_out="" tracking_out="" sources_out="" sourcestats_out=""
  local nts_ok_cnt=0 usable_sources=0
  local root_disp="" skew_ppm="" leap_status=""

  if [[ ! -f /etc/chrony/conf.d/00-nts.conf ]]; then
    status="NOT_APPLIED"
    notes+=("missing:00-nts.conf")
  else
    if ! grep -q 'time.cloudflare.com' /etc/hosts 2>/dev/null || ! grep -q 'ptbtime1.ptb.de' /etc/hosts 2>/dev/null || ! grep -q 'ptbtime2.ptb.de' /etc/hosts 2>/dev/null; then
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
      sourcestats_out="$(chronyc sourcestats 2>/dev/null || true)"
      usable_sources="$(awk '/^\^[\*\+]/ && $5 != "0" {c++} END {print c+0}' <<< "$sources_out")"
      if ! grep -q '^\^\*' <<< "$sources_out" || grep -qi 'Not synchronised' <<< "$tracking_out"; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("not-synchronised")
      fi
      if (( usable_sources < 2 )); then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("usable_sources=${usable_sources}<2")
      fi
      leap_status="$(awk -F: '/^Leap status/{gsub(/^[[:space:]]+|[[:space:]]+$/,"",$2); print $2; exit}' <<< "$tracking_out")"
      if [[ -n "$leap_status" && "$leap_status" != "Normal" ]]; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("leap=${leap_status}")
      fi
      root_disp="$(awk -F: '/^Root dispersion/{gsub(/^[[:space:]]+/,"",$2); split($2,a," "); print a[1]; exit}' <<< "$tracking_out")"
      if [[ -n "$root_disp" ]] && awk -v v="$root_disp" 'BEGIN{exit !(v+0 > 2.0)}'; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("root_disp=${root_disp}s>2s")
      fi
      skew_ppm="$(awk -F: '/^Skew/{gsub(/^[[:space:]]+/,"",$2); split($2,a," "); print a[1]; exit}' <<< "$tracking_out")"
      if [[ -n "$skew_ppm" ]] && awk -v v="$skew_ppm" 'BEGIN{exit !(v+0 > 100.0)}'; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("skew=${skew_ppm}ppm>100")
      fi
    fi
  fi

  local summary="chrony_nts=${status} (nts_peers=${nts_ok_cnt}, usable=${usable_sources})"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'CHRONY_SERVICE=%s\n' "$(svc_state chrony.service)"
    printf 'NTS_OK_PEERS=%s\n' "$nts_ok_cnt"
    printf 'USABLE_SOURCES=%s\n' "$usable_sources"
    printf 'ROOT_DISPERSION_SEC=%s\n' "${root_disp:-unknown}"
    printf 'SKEW_PPM=%s\n' "${skew_ppm:-unknown}"
    printf '%s\n' "$auth_out"
    printf '%s\n' "$tracking_out"
    printf '%s\n' "$sources_out"
    printf '%s\n' "$sourcestats_out"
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
