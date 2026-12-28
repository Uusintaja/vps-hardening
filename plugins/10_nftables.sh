#!/usr/bin/env bash
# ==============================================================================
# plugins/10_nftables.sh - Batch 10 | required
# Host nftables boundary (table inet host_fw, never flush ruleset) + 5m Gate 3
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="10_nftables"
PLUGIN_BATCH="10"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="Host nftables firewall (inet host_fw, no flush ruleset) with 5m rollback Gate 3"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

install_docker_safe_dropin() {
  # Override Debian nftables.service ExecStop so 'systemctl restart nftables' only deletes table inet host_fw (preserves Docker tables)
  install -d -m 0755 /etc/systemd/system/nftables.service.d
  cat <<'EOF' > /etc/systemd/system/nftables.service.d/no-flush-all.conf
[Service]
ExecStop=
ExecStop=-/usr/sbin/nft delete table inet host_fw
EOF
  chmod 0644 /etc/systemd/system/nftables.service.d/no-flush-all.conf
  systemctl daemon-reload
}

cmd_apply() {
  # Guard against externally managed or custom 443 ruleset overwrite (GUARDED_SKIP rc=75)
  if [[ -f /etc/nftables.conf ]]; then
    if grep -Eq '^[[:space:]]*#[[:space:]]*vps-hardening:externally-managed([[:space:]]|$)' /etc/nftables.conf 2>/dev/null \
       || sed 's/#.*//' /etc/nftables.conf 2>/dev/null | grep -Eq '(^|[^[:alnum:]_])(cn_ipv4|dport[[:space:]]+443)([^[:alnum:]_]|$)'; then
      if [[ "${EUID}" -eq 0 && -d /run/systemd/system ]]; then
        install_docker_safe_dropin
      fi
      warn "Detected externally managed or custom 443 ruleset in /etc/nftables.conf; refusing to overwrite (GUARDED_SKIP)."
      exit 75
    fi
  fi

  systemctl disable --now ufw 2>/dev/null || true

  local dhcpv6_rule=""
  if [[ "${HARDEN_DHCPV6:-0}" -eq 1 ]]; then
    dhcpv6_rule="        ip6 saddr fe80::/10 udp dport 546 accept"
  fi

  # Configurable SSH rate limit (F-17): default 10/minute burst 15
  local ssh_rate="${HARDEN_SSH_RATE_LIMIT:-10/minute}"
  local ssh_burst="${HARDEN_SSH_BURST:-15}"
  if [[ ! "$ssh_rate" =~ ^[0-9]+/(second|minute|hour)$ ]]; then
    err "Invalid HARDEN_SSH_RATE_LIMIT='${ssh_rate}' (expected e.g. 10/minute)."
    exit 1
  fi
  if [[ ! "$ssh_burst" =~ ^[0-9]+$ || "$ssh_burst" -lt 1 ]]; then
    err "Invalid HARDEN_SSH_BURST='${ssh_burst}' (expected positive integer)."
    exit 1
  fi

  # Optional SSH allowlist bypassing rate-limit meter (F-17)
  local ssh_allow_rules=""
  if [[ -n "${HARDEN_SSH_ALLOWLIST:-}" ]]; then
    local entry
    IFS=',' read -r -a allow_arr <<< "$HARDEN_SSH_ALLOWLIST"
    for entry in "${allow_arr[@]}"; do
      entry="${entry//[[:space:]]/}"
      [[ -z "$entry" ]] && continue
      if [[ "$entry" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]{1,2})?$ ]]; then
        ssh_allow_rules="${ssh_allow_rules}        ip saddr ${entry} tcp dport 22 accept"$'\n'
      elif [[ "$entry" =~ ^[0-9a-fA-F:]+(/[0-9]{1,3})?$ && "$entry" == *:* ]]; then
        ssh_allow_rules="${ssh_allow_rules}        ip6 saddr ${entry} tcp dport 22 accept"$'\n'
      else
        err "Invalid entry in HARDEN_SSH_ALLOWLIST: '${entry}'"
        exit 1
      fi
    done
  fi

  local tmp_rb tmp_conf
  tmp_rb="$(umask 077; mktemp "/run/vps-harden-nft-rb.$$.XXXXXX")"
  tmp_conf="$(umask 077; mktemp "/run/vps-harden-nft-conf.$$.XXXXXX")"
  trap 'rm -f "${tmp_rb:-}" "${tmp_conf:-}"' EXIT

  cat <<'EOF' > "$tmp_rb"
#!/usr/sbin/nft -f

table inet host_fw
delete table inet host_fw

table inet host_fw {
    chain input {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
        meta l4proto { icmp, ipv6-icmp } accept
        iifname { "docker0", "br-*" } udp dport 53 accept
        iifname { "docker0", "br-*" } tcp dport 53 accept
        tcp dport 22 accept
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
        ip daddr 169.254.169.254 reject
        ip6 daddr fd00:ec2::254 reject
        tcp dport 25 reject
    }
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 169.254.169.254 reject
        ip6 daddr fd00:ec2::254 reject
        tcp dport 25 reject
    }
}
EOF

  cat <<EOF > "$tmp_conf"
#!/usr/sbin/nft -f

# Rebuild only table inet host_fw; NEVER call flush ruleset (preserves Docker tables)
table inet host_fw
delete table inet host_fw

table inet host_fw {
    set ssh_ratelimit_v4 {
        type ipv4_addr
        flags dynamic, timeout
        size 65536
        timeout 2h
    }

    set ssh_ratelimit_v6 {
        type ipv6_addr
        flags dynamic, timeout
        size 65536
        timeout 2h
    }

    chain input {
        type filter hook input priority 0; policy drop;

        iif "lo" accept
        ip protocol tcp ip hdrlength > 5 counter drop
        ct state established,related accept
        ct state invalid drop

        ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
        ip protocol icmp icmp type echo-request limit rate 5/second burst 5 packets accept

        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        icmpv6 type echo-request limit rate 5/second burst 5 packets accept
${dhcpv6_rule}

        iifname { "docker0", "br-*" } udp dport 53 accept
        iifname { "docker0", "br-*" } tcp dport 53 accept

${ssh_allow_rules}        tcp dport 22 ct state new update @ssh_ratelimit_v4 { ip saddr limit rate over ${ssh_rate} burst ${ssh_burst} packets } counter drop
        tcp dport 22 ct state new update @ssh_ratelimit_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over ${ssh_rate} burst ${ssh_burst} packets } counter drop
        tcp dport 22 ct state new accept
    }

    chain forward {
        type filter hook forward priority 0; policy accept;
        ip daddr 169.254.169.254 reject
        ip6 daddr fd00:ec2::254 reject
        tcp dport 25 reject
        tcp dport { 465, 587, 135, 137-139, 445 } reject
    }

    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 169.254.169.254 reject
        ip6 daddr fd00:ec2::254 reject
        tcp dport 25 reject
        tcp dport { 465, 587, 135, 137-139, 445 } reject
    }
}
EOF

  nft -c -f "$tmp_rb"
  nft -c -f "$tmp_conf"
  install -o root -g root -m 0600 "$tmp_rb" /etc/nftables.rollback.conf
  install -o root -g root -m 0600 "$tmp_conf" /etc/nftables.conf
  rm -f "$tmp_rb" "$tmp_conf"

  # Arm 5-minute rollback timer BEFORE loading ruleset
  systemctl stop nft-rollback.timer 2>/dev/null || true
  systemctl reset-failed nft-rollback.timer nft-rollback.service 2>/dev/null || true
  systemd-run --unit=nft-rollback --on-active=300s /usr/sbin/nft -f /etc/nftables.rollback.conf >/dev/null

  nft -f /etc/nftables.conf

  local t0_epoch t0_utc deadline confirmed=0
  t0_epoch="$(date -u +%s)"
  t0_utc="$(date -u +%FT%TZ)"
  deadline=$(( t0_epoch + 240 ))

  warn "[GATE 3] nftables loaded at ${t0_utc} (T0_EPOCH=${t0_epoch}); 5m rollback active, 240s confirm window."
  warn "[GATE 3] This script does NOT test SSH automatically. Verify a NEW SSH login now before typing 'y'."

  while true; do
    local now_epoch rem_sec step_wait ans="" rc_read=0
    now_epoch="$(date -u +%s)"
    rem_sec=$(( deadline - now_epoch ))
    if (( rem_sec <= 0 )); then
      warn "[GATE 3] Confirmation timed out (240s); treating as cancelled."
      break
    fi
    step_wait=$(( rem_sec < 15 ? rem_sec : 15 ))
    if tty_read ans "[UTC $(date -u +%H:%M:%S) | ${rem_sec}s left] New SSH login succeeded? [y/N]: " 0 "$step_wait"; then
      if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
        confirmed=1
      fi
      break
    else
      rc_read=$?
      if (( rc_read <= 128 )); then
        err "[GATE 3] Confirmation read hit EOF; treating as cancelled."
        break
      fi
    fi
  done

  if [[ "$confirmed" -eq 1 ]]; then
    systemctl stop nft-rollback.timer 2>/dev/null || true
    install_docker_safe_dropin
    systemctl enable --now nftables
    cp -a /etc/nftables.conf /etc/nftables.rollback.conf
    ok "nftables persisted, Docker-safe ExecStop drop-in installed, and rollback anchor updated"
  else
    /usr/sbin/nft -f /etc/nftables.rollback.conf 2>/dev/null || true
    systemctl stop nft-rollback.timer 2>/dev/null || true
    cp -a /etc/nftables.rollback.conf /etc/nftables.conf 2>/dev/null || true
    err "Gate 3 not confirmed; immediately rolled back live nftables ruleset and disarmed rollback timer."
    exit 1
  fi
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local table_out="" input_chain=""

  if [[ ! -f /etc/nftables.conf ]] || ! grep -q 'table inet host_fw' /etc/nftables.conf 2>/dev/null; then
    status="NOT_APPLIED"
    notes+=("missing:host_fw-config")
  else
    if command -v nft >/dev/null 2>&1; then
      table_out="$(nft list table inet host_fw 2>/dev/null || true)"
      input_chain="$(nft list chain inet host_fw input 2>/dev/null || true)"
    fi
    if [[ -z "$table_out" ]]; then
      status="FAIL"; notes+=("table-not-loaded")
    else
      if ! grep -q 'policy drop' <<< "$input_chain"; then
        status="FAIL"; notes+=("input-policy!=drop")
      fi
      if ! grep -q 'ssh_ratelimit_v4' <<< "$table_out" || ! grep -q 'ssh_ratelimit_v6' <<< "$table_out"; then
        status="FAIL"; notes+=("missing:ssh-ratelimit-sets")
      fi
      if ! grep -q 'chain output' <<< "$table_out" \
         || ! grep -q '169.254.169.254' <<< "$table_out" \
         || ! grep -q 'fd00:ec2::254' <<< "$table_out" \
         || ! grep -q 'tcp dport 25 reject' <<< "$table_out"; then
        status="FAIL"; notes+=("missing:egress-metadata-or-smtp-reject")
      fi
    fi
    # Strip comments before checking for forbidden 'flush ruleset' directive (F-01)
    if sed 's/#.*//' /etc/nftables.conf 2>/dev/null | grep -Eq '(^|[[:space:]])flush[[:space:]]+ruleset([[:space:]]|$)'; then
      status="FAIL"; notes+=("forbidden:flush-ruleset")
    fi
    if [[ "$(svc_state nftables.service)" != "active" ]]; then
      status="FAIL"; notes+=("nftables.service!=active")
    fi
    if [[ ! -f /etc/systemd/system/nftables.service.d/no-flush-all.conf ]] \
       || ! grep -q 'delete table inet host_fw' /etc/systemd/system/nftables.service.d/no-flush-all.conf 2>/dev/null; then
      if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
      notes+=("missing:nftables-no-flush-dropin")
    fi
  fi

  local dropin_state="missing"
  if [[ -f /etc/systemd/system/nftables.service.d/no-flush-all.conf ]] \
     && grep -q 'delete table inet host_fw' /etc/systemd/system/nftables.service.d/no-flush-all.conf 2>/dev/null; then
    dropin_state="present"
  fi

  local summary="nftables=${status}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'NFTABLES_SERVICE=%s\n' "$(svc_state nftables.service)"
    printf 'NFTABLES_NO_FLUSH_DROPIN=%s\n' "$dropin_state"
    printf '%s\n' "$table_out"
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
