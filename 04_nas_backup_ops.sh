#!/usr/bin/env bash
# ==============================================================================
# 04_nas_backup_ops.sh (v3.1.1 - R-1/R-2 审查修复版)
# 本地 NAS 侧抗勒索备份闭环脚本（严格维护三端零知识模型）
#
# v3.0 核心升级（基于实机测试与两轮独立盲审）：
#   1. [P1-6] prune / restore-test 启动时仅交互输入一次 Restic 主密码，
#      仅驻留当前进程内存，并在 EXIT cleanup 中强制 unset，彻底告别重复输入
#      且零密码落盘。
#   2. [P0-3] prune 阶段回推云端（rclone sync --drive-use-trash=false）前，
#      先执行 --dry-run 展示计划删除/修改清单并要求二次 y/N 确认，防误删。
#   3. [P1-7] 新增顶层依赖预检（rclone / jq / flock / restic / GNU find），
#      在 Synology / BusyBox 等精简 NAS 环境下快速给出清晰缺失提示。
#   4. 延续 v2.7 全部加固项：全局 RESTORE_TMP_DIR 清理、flock 排他锁、
#      --keep-last 1 保底、48h 零知识死人开关与 20% 骤降告警。
#
# 铁律：日常 pull 无需且严禁在 NAS 落盘 Restic 主密码（维持三端零知识模型）；
#       仅在人工执行 prune / restore-test 时从离线 Vaultwarden 交互输入主密码！
# ==============================================================================
set -Eeuo pipefail

# === 按你的 NAS 实际环境修改以下变量 ===
export RCLONE_CONFIG="${RCLONE_CONFIG:-/etc/restic/rclone.conf}"
REMOTE_REPO="${REMOTE_REPO:-gdrive_bak:vps-restic-repo}"
MIRROR="${MIRROR:-/volume1/backups/vps-restic-mirror}"
STATE_BYTES="${STATE_BYTES:-/var/lib/vps-backup-last-bytes}"
LOCK_FILE="${LOCK_FILE:-/tmp/vps-nas-backup.lock}"
MAX_DAILY_TRANSFER="${MAX_DAILY_TRANSFER:-2G}"   # 按真实业务日增量调整，防 15GB/日轮换撑爆 NAS

RESTORE_TMP_DIR=""
cleanup() {
  unset RESTIC_PASSWORD || true
  if [[ -n "${RESTORE_TMP_DIR:-}" && -d "$RESTORE_TMP_DIR" ]]; then
    rm -rf "$RESTORE_TMP_DIR"
  fi
}
trap cleanup EXIT

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info() { printf "${CYAN}[INFO]${NC} %s\n" "$*"; }
ok()   { printf "${GREEN}[OK]${NC} %s\n" "$*"; }
warn() { printf "${YELLOW}[WARN]${NC} %s\n" "$*"; }
err()  { printf "${RED}[ERROR]${NC} %s\n" "$*" >&2; }

preflight_deps() {
  local mode="$1"
  local missing=()
  local req=(rclone jq flock)
  if [[ "$mode" == "prune" || "$mode" == "restore-test" ]]; then
    req+=(restic)
  fi
  for cmd in "${req[@]}"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done
  if (( ${#missing[@]} > 0 )); then
    err "缺少必要依赖工具：${missing[*]}"
    err "若在 Synology / BusyBox 等精简 NAS 上运行，建议安装 GNU 工具集或在轻量 Debian 容器中执行本脚本。"
    exit 1
  fi
  if [[ "$mode" == "pull" ]]; then
    if ! find /dev/null -maxdepth 0 -regextype posix-extended -regex '.*' >/dev/null 2>&1; then
      err "当前系统的 find 不支持 GNU '-regextype posix-extended'（疑似 BusyBox find）。"
      err "请安装 GNU findutils 或在 Debian/Ubuntu 容器中运行本脚本。"
      exit 1
    fi
  fi
}

acquire_lock() {
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    err "已有另一个备份/回收进程正在运行（锁文件: ${LOCK_FILE}），已中止避免并发冲突。"
    exit 1
  fi
}

check_backend_type() {
  local remote_name="${REMOTE_REPO%%:*}"
  local backend_type=""
  backend_type="$(rclone config dump 2>/dev/null | jq -r --arg r "$remote_name" '.[$r].type // empty' || true)"
  if [[ "$backend_type" == "local" || "$backend_type" == "alias" ]]; then
    warn "检测到远端 ${remote_name} 为 ${backend_type} 后端（测试替身模式，非真实云盘）。"
  fi
}

prompt_restic_password() {
  if [[ -z "${RESTIC_PASSWORD:-}" ]]; then
    read -r -s -p "请从离线 Vaultwarden 粘贴 Restic 主密码（仅驻留当前进程内存，退出自动清除）: " RESTIC_PASSWORD
    echo ""
    if [[ -z "$RESTIC_PASSWORD" ]]; then
      err "Restic 主密码不能为空。"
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

  info "① 校验云端仓库 config 存在..."
  local lsf_out
  lsf_out="$(rclone lsf "${REMOTE_REPO}/config")"
  if ! grep -qx 'config' <<< "$lsf_out"; then
    err "ALERT: 云端仓库缺少 config 文件，疑似被清空！"
    exit 1
  fi

  info "①-b 校验云端仓库总字节数无异常骤降（阈值 >20%）..."
  local cur_bytes prev_bytes
  cur_bytes="$(rclone size --json "$REMOTE_REPO" | jq -r '.bytes')"
  if [[ -f "$STATE_BYTES" ]]; then
    prev_bytes="$(cat "$STATE_BYTES")"
    if [[ "$prev_bytes" -gt 0 ]] && (( cur_bytes * 100 / prev_bytes < 80 )); then
      err "ALERT: 云端仓库体量异常骤降（${prev_bytes} -> ${cur_bytes} bytes），疑似删库或清旧数据腾配额！"
      exit 1
    fi
  fi

  info "② 执行单向不可变冷拉取（排除 /locks/**，单日上限 ${MAX_DAILY_TRANSFER}）..."
  rclone copy --immutable --checksum --fast-list \
    --exclude '/locks/**' \
    --max-transfer "$MAX_DAILY_TRANSFER" --cutoff-mode=hard \
    "$REMOTE_REPO" "$MIRROR"

  printf '%s\n' "$cur_bytes" > "$STATE_BYTES"

  info "③ 校验零知识 48h 死人开关（64位 hex 快照文件名且 >=200 字节）..."
  local fresh_snaps
  fresh_snaps="$(find "${MIRROR}/snapshots" -type f -regextype posix-extended \
    -regex '.*/[0-9a-f]{64}$' -size +200c -mtime -2 || true)"
  if [[ -z "$fresh_snaps" ]]; then
    err "ALERT: 过去 48 小时内无合法新快照落盘，请立即排查 VPS 备份是否被停摆或投毒！"
    exit 1
  fi

  ok "NAS 每日冷拉取与死人开关校验全部通过！请由 NAS 定时任务紧接触发当日 Btrfs/ZFS 只读快照（保留 >= 30 天）。"
}

cmd_prune() {
  preflight_deps prune
  acquire_lock
  check_backend_type
  warn "请确认已避开 VPS 02:00 UTC 备份窗口（生产建议先暂停 VPS 侧 restic-backup.timer 与 restic-check.timer），且接下来将从离线 Vaultwarden 交互输入一次 Restic 主密码。"
  read -r -p "确认继续执行月度空间回收？[y/N]: " ans
  [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]] || exit 0

  prompt_restic_password

  info "⓪ 记录云端当前快照指纹（fail-closed）并执行单向不可变新鲜拉取..."
  local pre_prune_raw pre_prune_snaps post_prune_raw post_prune_snaps remote_locks
  if ! pre_prune_raw="$(rclone lsf "${REMOTE_REPO}/snapshots")"; then
    err "ALERT: 无法读取云端 snapshots/ 目录（网络或认证异常），已中止 prune（fail-closed）！"
    exit 1
  fi
  pre_prune_snaps="$(printf '%s\n' "$pre_prune_raw" | sort)"
  rclone copy --immutable --checksum --fast-list --exclude '/locks/**' "$REMOTE_REPO" "$MIRROR"

  info "① 校验本地镜像健康..."
  RESTIC_REPOSITORY="$MIRROR" restic check

  warn "请立即在 NAS 管理界面对 ${MIRROR} 手动打一份 Btrfs/ZFS 只读快照作为回滚兜底！"
  read -r -p "已打好只读快照？按 Enter 继续..." _

  info "②-a 人工审计快照列表（务必检查：无未来时间戳、无异常空路径/极小体量快照）："
  RESTIC_REPOSITORY="$MIRROR" restic snapshots --compact

  read -r -p "若上方提示仓库被锁定，是否执行离线 restic unlock --remove-all？[y/N]: " ulk
  if [[ "${ulk,,}" == "y" || "${ulk,,}" == "yes" ]]; then
    RESTIC_REPOSITORY="$MIRROR" restic unlock --remove-all
  fi

  info "②-b 干跑演练（--keep-last 1 保底 + --keep-within 30d + --keep-within-monthly 6m）："
  RESTIC_REPOSITORY="$MIRROR" restic forget \
    --keep-last 1 --keep-within 30d --keep-within-monthly 6m --dry-run

  warn "请逐行核对上方将要 remove 的快照，确认无真实近期备份被误删！"
  read -r -p "核对无误，执行真实 forget --prune？[y/N]: " confirm_prune
  [[ "${confirm_prune,,}" == "y" || "${confirm_prune,,}" == "yes" ]] || { warn "已中止清理。"; exit 0; }

  RESTIC_REPOSITORY="$MIRROR" restic forget \
    --keep-last 1 --keep-within 30d --keep-within-monthly 6m --prune
  RESTIC_REPOSITORY="$MIRROR" restic check

  info "③-a 预演将瘦身后的干净仓库回推 Google Drive（--dry-run，不会修改云端）："
  rclone sync --dry-run --fast-list --exclude '/locks/**' "$MIRROR" "$REMOTE_REPO"

  warn "请核对上方 --dry-run 计划删除/修改的云端对象清单！"
  read -r -p "确认执行真实回推（--drive-use-trash=false，云端删除不可恢复）？[y/N]: " confirm_sync
  [[ "${confirm_sync,,}" == "y" || "${confirm_sync,,}" == "yes" ]] || { warn "已中止云端回推（本地镜像瘦身已完成）。"; exit 0; }

  info "③-b 回推前二次核验云端 locks/ 为空且 snapshots/ 无变化（fail-closed 并发防护）..."
  if ! remote_locks="$(rclone lsf "${REMOTE_REPO}/locks")"; then
    err "ALERT: 无法读取云端 locks/ 目录（网络或认证异常），已立即中止 rclone sync（fail-closed）！"
    exit 1
  fi
  if [[ -n "$remote_locks" ]]; then
    err "ALERT: 检测到云端 locks/ 非空（疑似 VPS 正在执行 in-flight 备份），已立即中止 rclone sync 以防误删在途数据包！"
    err "请先确认 VPS 无运行中的 restic 备份并清理过期锁后再重试。"
    exit 1
  fi
  if ! post_prune_raw="$(rclone lsf "${REMOTE_REPO}/snapshots")"; then
    err "ALERT: 回推前无法读取云端 snapshots/ 目录（网络或认证异常），已立即中止 rclone sync（fail-closed）！"
    exit 1
  fi
  post_prune_snaps="$(printf '%s\n' "$post_prune_raw" | sort)"
  if [[ "$pre_prune_snaps" != "$post_prune_snaps" ]]; then
    err "ALERT: 检测到云端 snapshots/ 在 prune 期间发生变化（疑似 VPS 新备份写入），已立即中止 rclone sync 以防误删新快照！"
    err "请先等待 VPS 备份完成并重新执行 prune。"
    exit 1
  fi
  info "③-c 执行真实单向同步回 Google Drive（禁用回收站，排除 /locks/**）..."
  rclone sync --drive-use-trash=false --fast-list --exclude '/locks/**' "$MIRROR" "$REMOTE_REPO"

  rclone size --json "$REMOTE_REPO" | jq -r '.bytes' > "$STATE_BYTES"
  ok "月度空间回收与云端同步全部完成，并已刷新体量基线。"
}

cmd_restore_test() {
  preflight_deps restore-test
  acquire_lock
  prompt_restic_password

  RESTORE_TMP_DIR="$(mktemp -d /tmp/vps-restore-test.XXXXXX)"
  info "还原抽检临时目录: ${RESTORE_TMP_DIR}"

  info "列出本地镜像快照："
  RESTIC_REPOSITORY="$MIRROR" restic snapshots --compact
  info "执行最新快照抽样还原测试..."
  RESTIC_REPOSITORY="$MIRROR" restic restore latest \
    --target "$RESTORE_TMP_DIR" --include /etc/nftables.conf --include /srv
  ls -la "${RESTORE_TMP_DIR}/etc/nftables.conf"
  ok "还原抽检通过（临时目录与内存密码将在退出时自动清理）。"
}

case "${1:-}" in
  pull)         cmd_pull ;;
  prune)        cmd_prune ;;
  restore-test) cmd_restore_test ;;
  *)
    echo "用法: $0 {pull|prune|restore-test}" >&2
    exit 2
    ;;
esac
