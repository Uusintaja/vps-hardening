#!/usr/bin/env bash
# ==============================================================================
# plugins/20_kspp_sysctl.sh - Batch 20 | required
# KSPP kernel sysctl hardening and /sys/kernel tmpfiles permissions
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="20_kspp_sysctl"
PLUGIN_BATCH="20"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="KSPP kernel sysctl hardening (kptr/dmesg/bpf/userns/BBR/rp_filter) and sysfs lock"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cmd_apply() {
  if [[ ! -e /proc/sys/kernel/unprivileged_userns_clone ]]; then
    err "Kernel key /proc/sys/kernel/unprivileged_userns_clone is absent; official Debian 13 kernel (linux-image-amd64 / linux-image-cloud-amd64) is required."
    exit 1
  fi

  local tmp_sysctl
  tmp_sysctl="$(mktemp)"
  cat <<'EOF' > "$tmp_sysctl"
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.kexec_load_disabled = 1
kernel.yama.ptrace_scope = 1
dev.tty.ldisc_autoload = 0
vm.mmap_rnd_bits = 32
vm.mmap_rnd_compat_bits = 16
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
kernel.sysrq = 176
kernel.unprivileged_userns_clone = 0

net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
EOF
  if [[ -d /proc/sys/net/ipv6 ]]; then
    cat <<'EOF' >> "$tmp_sysctl"
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
EOF
  else
    info "Kernel IPv6 stack disabled (/proc/sys/net/ipv6 absent); skipping 4 net.ipv6 sysctl keys."
  fi
  install -o root -g root -m 0644 "$tmp_sysctl" /etc/sysctl.d/99-hardening.conf
  rm -f "$tmp_sysctl"

  cat <<'EOF' > /etc/tmpfiles.d/sys-hardening.conf
z /sys/kernel/security 0700 root root -
z /sys/kernel/debug 0700 root root -
EOF

  systemd-tmpfiles --create 2>/dev/null || true
  sysctl --system >/dev/null
  ok "KSPP kernel sysctl and sysfs tmpfiles applied"
}
cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local -a checked_keys=(
    "kernel.kptr_restrict=2"
    "kernel.dmesg_restrict=1"
    "kernel.unprivileged_bpf_disabled=1"
    "net.core.bpf_jit_harden=2"
    "kernel.kexec_load_disabled=1"
    "kernel.yama.ptrace_scope=1"
    "dev.tty.ldisc_autoload=0"
    "vm.mmap_rnd_bits=32"
    "vm.mmap_rnd_compat_bits=16"
    "fs.protected_symlinks=1"
    "fs.protected_hardlinks=1"
    "fs.protected_fifos=2"
    "fs.protected_regular=2"
    "fs.suid_dumpable=0"
    "kernel.sysrq=176"
    "kernel.unprivileged_userns_clone=0"
    "net.core.default_qdisc=fq"
    "net.ipv4.tcp_congestion_control=bbr"
    "net.ipv4.tcp_syncookies=1"
    "net.ipv4.tcp_rfc1337=1"
    "net.ipv4.conf.all.accept_redirects=0"
    "net.ipv4.conf.default.accept_redirects=0"
    "net.ipv6.conf.all.accept_redirects=0"
    "net.ipv6.conf.default.accept_redirects=0"
    "net.ipv4.conf.all.secure_redirects=0"
    "net.ipv4.conf.default.secure_redirects=0"
    "net.ipv4.conf.all.send_redirects=0"
    "net.ipv4.conf.default.send_redirects=0"
    "net.ipv4.conf.all.accept_source_route=0"
    "net.ipv4.conf.default.accept_source_route=0"
    "net.ipv6.conf.all.accept_source_route=0"
    "net.ipv6.conf.default.accept_source_route=0"
    "net.ipv4.icmp_echo_ignore_broadcasts=1"
    "net.ipv4.icmp_ignore_bogus_error_responses=1"
    "net.ipv4.conf.all.rp_filter=2"
    "net.ipv4.conf.default.rp_filter=2"
  )

  if [[ ! -f /etc/sysctl.d/99-hardening.conf ]]; then
    status="NOT_APPLIED"
    notes+=("missing:99-hardening.conf")
  else
    local kv k val
    for kv in "${checked_keys[@]}"; do
      k="${kv%%=*}"
      if [[ "$k" == net.ipv6.* && ! -d /proc/sys/net/ipv6 ]]; then
        continue
      fi
      val="$(sysctl -n "$k" 2>/dev/null || echo missing)"
      if [[ "$val" != "${kv#*=}" ]]; then
        status="FAIL"
        notes+=("${k}=${val}")
      fi
    done
  fi

  local summary="kspp_sysctl=${status} (checked=${#checked_keys[@]})"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    local kv k
    for kv in "${checked_keys[@]}"; do
      k="${kv%%=*}"
      printf '%s = %s\n' "$k" "$(sysctl -n "$k" 2>/dev/null || echo missing)"
    done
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
