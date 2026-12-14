#!/usr/bin/env bash
# ==============================================================================
# 04_nas_backup_ops.sh (v4.0.0 - Pure ASCII English)
# Local NAS Anti-Ransomware Backup Loop (Three-End Zero-Knowledge Model)
#
# IRON LAW:
#   - Daily 'pull' runs passwordless; NEVER store Restic master password on NAS.
#   - Interactive 'prune' and 'restore-test' read password once into process
#     memory only and unset it on EXIT.
# ==============================================================================
set -Eeuo pipefail

export RCLONE_CONFIG="${RCLONE_CONFIG:-/etc/restic/rclone.conf}"
REMOTE_REPO="${REMOTE_REPO:-gdrive_bak:vps-restic-repo}"
MIRROR="${MIRROR:-/volume1/backups/vps-restic-mirror}"
STATE_BYTES="${STATE_BYTES:-/var/lib/vps-backup-last-bytes}"
LOCK_FILE="${LOCK_FILE:-/tmp/vps-nas-backup.lock}"
MAX_DAILY_TRANSFER="${MAX_DAILY_TRANSFER:-2G}"

RESTORE_TMP_DIR=""
cleanup() {
  unset RESTIC_PASSWORD || true
  if [[ -n "${RESTORE_TMP_DIR:-}" && -d "$RESTORE_TMP_DIR" ]]; then
    rm -rf "$RESTORE_TMP_DIR"
  fi
}
trap cleanup EXIT

info() { printf '[INFO] %s\n' "$*"; }
ok()   { printf '[OK]   %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }
err()  { printf '[ERROR] %s\n' "$*" >&2; }

preflight_deps() {
  local mode="$1"
  local missing=()
  local req=(rclone jq flock)
  if [[ "$mode" == "prune" || "$mode" == "restore-test" ]]; then
    req+=(restic)
  fi
  local cmd
  for cmd in "${req[@]}"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done
  if (( ${#missing[@]} > 0 )); then
    err "Missing required dependencies: ${missing[*]}"
    err "On minimal NAS environments (Synology/BusyBox), install GNU tools or run inside a lightweight Debian container."
    exit 1
  fi
  if [[ "$mode" == "pull" ]]; then
    if ! find /dev/null -maxdepth 0 -regextype posix-extended -regex '.*' >/dev/null 2>&1; then
      err "System 'find' lacks GNU '-regextype posix-extended' (likely BusyBox find)."
      err "Install GNU findutils or run inside a Debian/Ubuntu container."
      exit 1
    fi
  fi
}

acquire_lock() {
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    err "Another NAS backup/prune instance is already running (lock: ${LOCK_FILE}). Aborting."
    exit 1
  fi
}

check_backend_type() {
  local remote_name="${REMOTE_REPO%%:*}"
  local backend_type=""
  backend_type="$(rclone config dump 2>/dev/null | jq -r --arg r "$remote_name" '.[$r].type // empty' || true)"
  if [[ "$backend_type" == "local" || "$backend_type" == "alias" ]]; then
    warn "Remote '${remote_name}' uses '${backend_type}' backend (local test mode, not cloud storage)."
  fi
}

prompt_restic_password() {
  if [[ -z "${RESTIC_PASSWORD:-}" ]]; then
    read -r -s -p "Paste Restic master password from offline Vaultwarden (memory-only, cleared on exit): " RESTIC_PASSWORD
    echo ""
    if [[ -z "$RESTIC_PASSWORD" ]]; then
      err "Restic master password cannot be empty."
      exit 1
    fi
    export RESTIC_PASSWORD
  fi
}

cmd_pull() {
  preflight_deps pull
  acquire_lock
  check_backend_type
  mkdir -p "$MIRROR" "$(dirname "$STATE_BYTES")"

  info "[1/3] Checking remote repository config file exists..."
  local lsf_out
  lsf_out="$(rclone lsf "${REMOTE_REPO}/config")"
  if ! grep -qx 'config' <<< "$lsf_out"; then
    err "ALERT: Remote repository is missing 'config' file (possible wipe)!"
    exit 1
  fi

  info "[1b/3] Checking remote repository size for sudden drop (>20% threshold)..."
  local cur_bytes prev_bytes
  cur_bytes="$(rclone size --json "$REMOTE_REPO" | jq -r '.bytes')"
  if [[ -f "$STATE_BYTES" ]]; then
    prev_bytes="$(cat "$STATE_BYTES")"
    if [[ "$prev_bytes" -gt 0 ]] && (( cur_bytes * 100 / prev_bytes < 80 )); then
      err "ALERT: Remote repository size dropped sharply (${prev_bytes} -> ${cur_bytes} bytes)!"
      exit 1
    fi
  fi

  info "[2/3] Running immutable one-way cold pull (excluding /locks/**, daily cap ${MAX_DAILY_TRANSFER})..."
  rclone copy --immutable --checksum --fast-list \
    --exclude '/locks/**' \
    --max-transfer "$MAX_DAILY_TRANSFER" --cutoff-mode=hard \
    "$REMOTE_REPO" "$MIRROR"

  printf '%s\n' "$cur_bytes" > "$STATE_BYTES"

  info "[3/3] Checking 48h zero-knowledge dead-man switch (64-hex snapshot >= 200B)..."
  local fresh_snaps
  fresh_snaps="$(find "${MIRROR}/snapshots" -type f -regextype posix-extended \
    -regex '.*/[0-9a-f]{64}$' -size +200c -mtime -2 || true)"
  if [[ -z "$fresh_snaps" ]]; then
    err "ALERT: No valid new snapshot in the last 48 hours! Investigate VPS backup immediately."
    exit 1
  fi

  ok "Daily NAS pull and dead-man switch passed. Trigger Btrfs/ZFS read-only snapshot (>= 30d retention)."
}

cmd_prune() {
  preflight_deps prune
  acquire_lock
  check_backend_type
  warn "Ensure you are outside the VPS 02:00 UTC backup window (pause VPS restic timers in production)."
  local ans=""
  read -r -p "Proceed with monthly interactive prune? [y/N]: " ans
  [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]] || exit 0

  prompt_restic_password

  info "[0/3] Recording remote snapshot list (fail-closed) and pulling fresh immutable copy..."
  local pre_prune_raw pre_prune_snaps post_prune_raw post_prune_snaps remote_locks
  if ! pre_prune_raw="$(rclone lsf "${REMOTE_REPO}/snapshots")"; then
    err "ALERT: Cannot list remote snapshots/ (network/auth error); aborting prune fail-closed."
    exit 1
  fi
  pre_prune_snaps="$(printf '%s\n' "$pre_prune_raw" | sort)"
  rclone copy --immutable --checksum --fast-list --exclude '/locks/**' "$REMOTE_REPO" "$MIRROR"

  info "[1/3] Checking local mirror integrity..."
  RESTIC_REPOSITORY="$MIRROR" restic check

  warn "Create a manual Btrfs/ZFS read-only snapshot of ${MIRROR} in NAS UI as rollback safety."
  read -r -p "Press Enter once snapshot is created..." _

  info "[2a/3] Listing snapshots for human audit (check for anomalous timestamps/sizes):"
  RESTIC_REPOSITORY="$MIRROR" restic snapshots --compact

  local ulk=""
  read -r -p "Run offline 'restic unlock --remove-all' if repo is locked? [y/N]: " ulk
  if [[ "${ulk,,}" == "y" || "${ulk,,}" == "yes" ]]; then
    RESTIC_REPOSITORY="$MIRROR" restic unlock --remove-all
  fi

  info "[2b/3] Dry-run forget (--keep-last 1 --keep-within 30d --keep-within-monthly 6m):"
  RESTIC_REPOSITORY="$MIRROR" restic forget \
    --keep-last 1 --keep-within 30d --keep-within-monthly 6m --dry-run

  local confirm_prune=""
  read -r -p "Review planned removals above. Execute real 'forget --prune'? [y/N]: " confirm_prune
  [[ "${confirm_prune,,}" == "y" || "${confirm_prune,,}" == "yes" ]] || { warn "Prune aborted."; exit 0; }

  RESTIC_REPOSITORY="$MIRROR" restic forget \
    --keep-last 1 --keep-within 30d --keep-within-monthly 6m --prune
  RESTIC_REPOSITORY="$MIRROR" restic check

  info "[3a/3] Dry-run sync back to remote (no remote changes yet):"
  rclone sync --dry-run --fast-list --exclude '/locks/**' "$MIRROR" "$REMOTE_REPO"

  local confirm_sync=""
  read -r -p "Execute real remote sync (--drive-use-trash=false, irreversible)? [y/N]: " confirm_sync
  [[ "${confirm_sync,,}" == "y" || "${confirm_sync,,}" == "yes" ]] || { warn "Remote sync aborted (local prune complete)."; exit 0; }

  info "[3b/3] Re-verifying remote locks/ empty and snapshots/ unchanged (fail-closed)..."
  if ! remote_locks="$(rclone lsf "${REMOTE_REPO}/locks")"; then
    err "ALERT: Cannot list remote locks/; aborting rclone sync fail-closed."
    exit 1
  fi
  if [[ -n "$remote_locks" ]]; then
    err "ALERT: Remote locks/ is non-empty (in-flight VPS backup?); aborting rclone sync."
    exit 1
  fi
  if ! post_prune_raw="$(rclone lsf "${REMOTE_REPO}/snapshots")"; then
    err "ALERT: Cannot re-list remote snapshots/; aborting rclone sync fail-closed."
    exit 1
  fi
  post_prune_snaps="$(printf '%s\n' "$post_prune_raw" | sort)"
  if [[ "$pre_prune_snaps" != "$post_prune_snaps" ]]; then
    err "ALERT: Remote snapshots/ changed during prune; aborting rclone sync to protect new backup."
    exit 1
  fi

  info "[3c/3] Executing real one-way sync to remote..."
  rclone sync --drive-use-trash=false --fast-list --exclude '/locks/**' "$MIRROR" "$REMOTE_REPO"

  rclone size --json "$REMOTE_REPO" | jq -r '.bytes' > "$STATE_BYTES"
  ok "Monthly prune and remote sync complete; size baseline updated."
}

cmd_restore_test() {
  preflight_deps restore-test
  acquire_lock
  prompt_restic_password

  RESTORE_TMP_DIR="$(mktemp -d /tmp/vps-restore-test.XXXXXX)"
  info "Restore drill temporary directory: ${RESTORE_TMP_DIR}"

  RESTIC_REPOSITORY="$MIRROR" restic snapshots --compact
  info "Restoring sample paths from latest snapshot..."
  RESTIC_REPOSITORY="$MIRROR" restic restore latest \
    --target "$RESTORE_TMP_DIR" --include /etc/nftables.conf --include /srv
  ls -la "${RESTORE_TMP_DIR}/etc/nftables.conf"
  ok "Restore drill passed (temp dir and memory password cleared on exit)."
}

case "${1:-}" in
  pull)         cmd_pull ;;
  prune)        cmd_prune ;;
  restore-test) cmd_restore_test ;;
  *)
    echo "Usage: $0 {pull|prune|restore-test}" >&2
    exit 2
    ;;
esac
