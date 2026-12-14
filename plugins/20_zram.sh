#!/usr/bin/env bash
# ==============================================================================
# plugins/20_zram.sh - Batch 20 | optional
# Pure in-memory zram swap and disable/mask plaintext disk swap
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="20_zram"
PLUGIN_BATCH="20"
PLUGIN_CRITICALITY="optional"
PLUGIN_DESCRIPTION="Pure in-memory zram swap (zstd) and plaintext disk swap removal"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

cmd_apply() {
  cat <<'EOF' > /etc/systemd/zram-generator.conf
[zram0]
zram-size = min(ram / 2, 8192)
compression-algorithm = zstd
swap-priority = 100
EOF

  cat <<'EOF' > /etc/sysctl.d/99-zram.conf
vm.swappiness = 180
vm.page-cluster = 0
vm.watermark_boost_factor = 0
vm.watermark_scale_factor = 125
EOF

  sysctl --system >/dev/null
  systemctl daemon-reload
  systemctl start dev-zram0.swap

  # Disable and mask all non-zram disk swap
  local dev real_dev unit what real_what masked_any esc_unit
  while IFS= read -r dev; do
    [[ -z "$dev" ]] && continue
    real_dev="$(readlink -f "$dev" 2>/dev/null || echo "$dev")"
    swapoff "$dev" || true
    if [[ -f "$dev" ]]; then
      rm -f "$dev"
      ok "Removed plaintext swap file: ${dev}"
    else
      masked_any=0
      while IFS= read -r unit; do
        [[ -z "$unit" || "$unit" == "dev-zram"* ]] && continue
        what="$(systemctl show -p What --value "$unit" 2>/dev/null || true)"
        real_what="$(readlink -f "$what" 2>/dev/null || echo "$what")"
        if [[ "$real_what" == "$real_dev" ]]; then
          systemctl mask "$unit"
          ok "Masked swap unit: ${unit} (${real_dev})"
          masked_any=1
        fi
      done < <(systemctl list-units --type=swap --all --no-legend --plain | awk '{print $1}')
      if [[ "$masked_any" -eq 0 ]]; then
        esc_unit="$(systemd-escape --path --suffix=swap "$real_dev")"
        systemctl mask "$esc_unit"
        ok "Masked raw swap partition unit: ${esc_unit}"
      fi
    fi
  done < <(swapon --show=NAME --noheadings | grep -v '^/dev/zram' || true)

  [[ -f /etc/fstab.bak ]] || cp -a /etc/fstab /etc/fstab.bak
  sed -i -E '/^[[:space:]]*[^#].*[[:space:]]+swap[[:space:]]+/s/^/# /' /etc/fstab
  ok "zram swap active and disk swap disabled"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local swap_out=""

  if [[ ! -f /etc/systemd/zram-generator.conf ]]; then
    status="NOT_APPLIED"
    notes+=("missing:zram-generator.conf")
  else
    swap_out="$(swapon --show --noheadings 2>/dev/null || true)"
    if ! grep -q '^/dev/zram' <<< "$swap_out"; then
      status="DEGRADED"; notes+=("zram0-not-active")
    fi
    # Guard against empty swap_out false positive (V4-P2-01)
    if [[ -n "$swap_out" ]] && awk 'NF>0 && $1 !~ /^\/dev\/zram/ {found=1} END{exit !found}' <<< "$swap_out"; then
      status="FAIL"; notes+=("disk-swap-still-active")
    fi
  fi

  local summary="zram=${status}"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf '%s\n' "${swap_out:-no active swap}"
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
