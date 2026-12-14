#!/usr/bin/env bash
# ==============================================================================
# commands/netcheck.sh (v4.2.0) - Read-only network/proxy/DoT/NTS preflight
# Sourced on demand by harden.sh (no execution priority ordering)
# ==============================================================================

cmd_netcheck() {
  if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    return 0
  fi
  if (( $# > 0 )); then
    err "Unknown netcheck option: $1"
    return 2
  fi

  local https_fail=0
  local dot_ok=0
  local dot_total=0
  local nts_v4_ok=0
  local nts_v6_ok=0

  printf '=== VPS Hardening Network Preflight (%s) ===\n' "$HARDEN_VERSION"
  if [[ -n "${http_proxy:-}" || -n "${https_proxy:-}" ]]; then
    printf 'PROXY_HTTP=%s\n' "$(printf '%s' "${http_proxy:-unset}" | sanitize_stream)"
    printf 'PROXY_HTTPS=%s\n' "$(printf '%s' "${https_proxy:-unset}" | sanitize_stream)"
    printf 'NO_PROXY=%s\n' "${no_proxy:-unset}"
  else
    printf 'PROXY=direct (set HARDEN_HTTP_PROXY / HARDEN_HTTPS_PROXY if behind proxy)\n'
  fi

  # 1. HTTPS repository endpoints (R-04: fallback TCP/443 check if curl not yet installed)
  if command -v curl >/dev/null 2>&1; then
    local pair name url
    for pair in \
      "debian-repo|https://deb.debian.org/debian/dists/trixie/Release" \
      "docker-gpg|https://download.docker.com/linux/debian/gpg"; do
      name="${pair%%|*}"
      url="${pair#*|}"
      if safe_timeout 15 curl -fsSI --connect-timeout 8 --max-time 12 "$url" >/dev/null 2>&1; then
        ok "HTTPS ${name} reachable (${url})"
      else
        warn "HTTPS ${name} UNREACHABLE (${url})"
        https_fail=$((https_fail + 1))
      fi
    done
  else
    warn "curl is not installed yet (installed by Batch 00); running basic direct TCP/443 check."
    if [[ -n "${https_proxy:-}" ]]; then
      warn "Install curl first ('apt-get install -y curl') to test HTTPS endpoints through proxy."
      https_fail=1
    else
      local host
      for host in deb.debian.org download.docker.com; do
        if safe_timeout 8 bash -c 'exec 3<>"/dev/tcp/$1/443"' _ "$host" 2>/dev/null; then
          ok "TCP/443 reachable (${host}:443)"
        else
          warn "TCP/443 UNREACHABLE (${host}:443)"
          https_fail=$((https_fail + 1))
        fi
      done
    fi
  fi

  # 2. DoT TCP/853 reachability (respects HARDEN_DOT_UPSTREAMS)
  local upstreams_csv="${HARDEN_DOT_UPSTREAMS:-9.9.9.9@853#dns.quad9.net,1.1.1.1@853#cloudflare-dns.com}"
  local entry hostport host port
  IFS=',' read -r -a dot_arr <<< "$upstreams_csv"
  for entry in "${dot_arr[@]}"; do
    entry="${entry//[[:space:]]/}"
    [[ -z "$entry" ]] && continue
    dot_total=$((dot_total + 1))
    hostport="${entry%%#*}"
    host="${hostport%%@*}"
    port="${hostport#*@}"
    [[ "$port" == "$hostport" || -z "$port" ]] && port="853"
    if safe_timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null; then
      ok "DoT TCP/${port} reachable (${entry})"
      dot_ok=$((dot_ok + 1))
    else
      warn "DoT TCP/${port} BLOCKED or timed out (${entry})"
    fi
  done

  # 3. Chrony NTS-KE TCP/4460 reachability: explicit IPv4 first + informational IPv6 (R-02)
  local nts_pair nts_name nts_ip
  for nts_pair in "cloudflare-v4|162.159.200.1" "ptb-v4|192.53.103.108"; do
    nts_name="${nts_pair%%|*}"
    nts_ip="${nts_pair#*|}"
    if safe_timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/4460"' _ "$nts_ip" 2>/dev/null; then
      ok "NTS-KE IPv4 TCP/4460 reachable (${nts_name} ${nts_ip}:4460)"
      nts_v4_ok=$((nts_v4_ok + 1))
    else
      warn "NTS-KE IPv4 TCP/4460 BLOCKED or timed out (${nts_name} ${nts_ip}:4460)"
    fi
  done
  if safe_timeout 4 bash -c 'exec 3<>"/dev/tcp/2606:4700:f1::1/4460"' 2>/dev/null; then
    ok "NTS-KE IPv6 TCP/4460 reachable (cloudflare-v6)"
    nts_v6_ok=1
  else
    info "NTS-KE IPv6 TCP/4460 unavailable (20_chrony_nts will auto-enable chronyd -4 IPv4-only)"
  fi

  printf 'NETCHECK_SUMMARY: https_fail=%d dot_ok=%d/%d nts_v4_ok=%d/2 nts_v6_ok=%d\n' \
    "$https_fail" "$dot_ok" "$dot_total" "$nts_v4_ok" "$nts_v6_ok"
  if (( dot_ok == 0 )); then
    warn "Hint: All DoT TCP/853 upstreams failed. 20_unbound_dot will fail until TCP/853 is reachable or HARDEN_DOT_UPSTREAMS is set."
  fi
  if (( https_fail > 0 )); then
    warn "Hint: HTTPS repos failed. Export HARDEN_HTTP_PROXY and HARDEN_HTTPS_PROXY if this host requires a proxy."
    return 1
  fi
  return 0
}
