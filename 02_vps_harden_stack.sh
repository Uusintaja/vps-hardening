#!/usr/bin/env bash
# ==============================================================================
# 02_vps_harden_stack.sh (v3.3.2 - Vendor 1 核验补丁版)
# Debian 13 "Trixie" (x86_64) 安全加固 - 阶段 2 (Phase 2 ~ Phase 6)
#
# v3.3.0 核心架构：
#   1. 逐 Phase 完成哨兵（/var/lib/vps-hardening/done/<phase>）：
#      - 默认自动跳过已完成阶段，从上次失败点直接续跑；
#      - 支持 --status（只读状态）与 --force-phase <phase|all>（显式重跑）。
#   2. 内置持久化脱敏运行目录（/var/log/vps-hardening/02-<UTC>-pid<PID>/）：
#      - 自动产出脚本事件日志 events.log、结构化终态 summary.env 与失败诊断 failure-diag.txt；
#      - 若需完整 apt/命令原始终端输出，可继续配合外部终端记录使用。
#   3. 完整保留 v3.1.4 / v3.2.0 全部安全机制：
#      - Phase 2 前 fail-closed preflight（强校验预置 /etc/restic/pass、磁盘、真实 GET 源探测）；
#      - Phase 4.1 Unbound R-1/R-3/R-4 全事务回滚；
#      - Phase 6.2 Webhook R-5 全事务回滚；
#      - safe_timeout(--foreground </dev/null)、apt_retry 退避重试、flock 单实例锁。
#
# 用法：以普通管理员通过 sudo 运行：
#       chmod +x 02_vps_harden_stack.sh
#       sudo ./02_vps_harden_stack.sh [--status | --force-phase <name|all>]
# ==============================================================================
set -Eeuo pipefail
umask 022
export SYSTEMD_PAGER=""
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a

SCRIPT_VERSION="v3.3.2"
STARTED_UTC="$(date -u +%FT%TZ)"
PHASES=(phase2_nftables phase3_kspp_zram phase4_dns_chrony phase5_docker phase6_alerts_restic)

# === 可配置 DoT 上游（美中 VPS 默认 Quad9 + Cloudflare，按需替换） ===
DOT_UPSTREAMS=(
  "9.9.9.9@853#dns.quad9.net"
  "149.112.112.112@853#dns.quad9.net"
  "1.1.1.1@853#cloudflare-dns.com"
  "1.0.0.1@853#cloudflare-dns.com"
)

STATE_BASE="${VPS_HARDEN_STATE_BASE:-/var/lib/vps-hardening}"
DONE_DIR="${STATE_BASE}/done"
RUN_LOG_BASE="${VPS_HARDEN_LOG_BASE:-/var/log/vps-hardening}"
LOCK_FILE="${VPS_HARDEN_LOCK_FILE:-/run/vps-harden-02.lock}"

STATUS_ONLY=0
declare -A FORCE_PHASES=()

usage() {
  cat <<'USAGE'
用法: sudo ./02_vps_harden_stack.sh [选项]
  --status                 仅查看各 Phase 完成状态与最近一次运行摘要（只读）
  --force-phase <name|all> 强制重跑指定阶段（可重复传入）；可选阶段：
                           phase2_nftables | phase3_kspp_zram | phase4_dns_chrony |
                           phase5_docker   | phase6_alerts_restic | all
  -h, --help               显示此帮助
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --status)
      STATUS_ONLY=1
      shift
      ;;
    --force-phase)
      [[ $# -ge 2 ]] || { echo "[ERROR] --force-phase 需要参数" >&2; exit 2; }
      if [[ "$2" == "all" ]]; then
        for p in "${PHASES[@]}"; do FORCE_PHASES["$p"]=1; done
      else
        valid=0
        for p in "${PHASES[@]}"; do [[ "$p" == "$2" ]] && valid=1; done
        if [[ "$valid" -ne 1 ]]; then
          echo "[ERROR] 未知阶段名: $2" >&2
          usage >&2
          exit 2
        fi
        FORCE_PHASES["$2"]=1
      fi
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] 未知参数: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

RUN_DIR=""
EVENTS_LOG=""
SUMMARY_FILE=""
RUN_OUTCOME="FAILED"
CAUGHT_SIGNAL="NONE"
CURRENT_PHASE="init"
FAILED_PHASE="NONE"

DNS_TRANSITION_IN_PROGRESS=0
RESOLV_CONF_REWRITTEN=0
RESOLV_CONF_LOCKED=0
RESOLV_WAS_IMMUTABLE=0
RESOLV_BACKUP="/run/resolv.conf.pre-hardening"
UNBOUND_PREEXISTING=0
UNBOUND_HAD_HARDENING_CONF=0
UNBOUND_CONF_BACKUP="/run/unbound-00-hardening.conf.pre-hardening"
WEBHOOK_ENV_BACKUP=""
WEBHOOK_ENV_PENDING_COMMIT=0
RESOLVED_WAS_ACTIVE=0
RESOLVED_WAS_ENABLED=0
LOCK_ACQUIRED=0
RAW_OUTPUT_LOG=""

init_run_logging() {
  if [[ "$STATUS_ONLY" -eq 1 ]]; then
    return 0
  fi
  if [[ "${EUID}" -eq 0 ]] || [[ -n "${VPS_HARDEN_LOG_BASE:-}" ]]; then
    local ts
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    RUN_DIR="${RUN_LOG_BASE}/02-${ts}-pid$$"
    if ! install -d -m 0700 "$RUN_LOG_BASE" "$RUN_DIR" 2>/dev/null || [[ ! -w "$RUN_DIR" ]]; then
      printf "\033[1;33m[WARN]\033[0m 无法创建持久化日志目录 %s，尝试降级至 /run...\n" "$RUN_DIR" >&2
      RUN_DIR="/run/vps-hardening-02-${ts}-pid$$"
      if ! install -d -m 0700 "$RUN_DIR" 2>/dev/null || [[ ! -w "$RUN_DIR" ]]; then
        printf "\033[0;31m[ERROR]\033[0m 无法创建任何可写运行日志目录，fail-closed 中止。\n" >&2
        exit 1
      fi
      printf "\033[1;33m[WARN]\033[0m 本次运行日志已降级至临时目录 %s，持久化软链 %s/latest-02 未更新。\n" "$RUN_DIR" "$RUN_LOG_BASE" >&2
    else
      ln -sfn "$RUN_DIR" "${RUN_LOG_BASE}/latest-02" 2>/dev/null || true
    fi
    EVENTS_LOG="${RUN_DIR}/events.log"
    SUMMARY_FILE="${RUN_DIR}/summary.env"
    RAW_OUTPUT_LOG="${RUN_DIR}/raw-output.log"
    (umask 077; : > "$EVENTS_LOG"; : > "$RAW_OUTPUT_LOG")
    if [[ "${VPS_HARDEN_DISABLE_RAW_TEE:-0}" -ne 1 ]]; then
      exec > >(tee -a "$RAW_OUTPUT_LOG") 2>&1
    fi
  fi
}

log_event() {
  local level="$1"; shift
  [[ -n "${EVENTS_LOG:-}" ]] && printf '%s [%s] %s\n' "$(date -u +%FT%TZ)" "$level" "$*" >> "$EVENTS_LOG" 2>/dev/null || true
}

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()  { printf "${CYAN}[INFO]${NC} %s\n" "$*"; log_event "INFO" "$*"; }
ok()    { printf "${GREEN}[OK]${NC} %s\n" "$*"; log_event "OK" "$*"; }
warn()  { printf "${YELLOW}[WARN]${NC} %s\n" "$*"; log_event "WARN" "$*"; }
err()   { printf "${RED}[ERROR]${NC} %s\n" "$*" >&2; log_event "ERROR" "$*"; }

safe_timeout() {
  timeout --foreground "$@" </dev/null
}

svc_state() {
  local s=""
  s="$(systemctl is-active "$1" 2>/dev/null || true)"
  printf '%s' "${s:-unknown}"
}

apt_retry() {
  local attempt max_attempts=3 delay=5 rc=0
  for (( attempt=1; attempt<=max_attempts; attempt++ )); do
    set +e
    apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 "$@"
    rc=$?
    set -e
    if [[ "$rc" -eq 0 ]]; then
      return 0
    fi
    if (( attempt < max_attempts )); then
      warn "apt-get $* 第 ${attempt}/${max_attempts} 次失败（rc=${rc}），${delay}s 后自动重试..."
      sleep "$delay"
      delay=$(( delay * 2 ))
    fi
  done
  err "apt-get $* 连续 ${max_attempts} 次失败（最后 rc=${rc}）。"
  return "$rc"
}

completed_phases_list() {
  local p out=""
  for p in "${PHASES[@]}"; do
    if [[ -f "${DONE_DIR}/${p}" ]]; then
      out+="${out:+,}${p}"
    fi
  done
  printf '%s' "${out:-NONE}"
}

restore_dns_if_needed() {
  if [[ "${UNBOUND_PREEXISTING:-0}" -eq 1 ]]; then
    warn "检测到宿主机原本已启用本地 Unbound，正在恢复原有 Unbound 配置并保持其运行..."
    if [[ "${UNBOUND_HAD_HARDENING_CONF:-0}" -eq 1 && -f "$UNBOUND_CONF_BACKUP" ]]; then
      cp -a "$UNBOUND_CONF_BACKUP" /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true
    else
      if [[ "${UNBOUND_HAD_HARDENING_CONF:-0}" -eq 1 ]]; then
        warn "原 Unbound 配置备份丢失，移除本次新写入的 drop-in 以避免加载异常配置。"
      fi
      rm -f /etc/unbound/unbound.conf.d/00-hardening.conf 2>/dev/null || true
    fi
    if ! (systemctl restart unbound 2>/dev/null || systemctl start unbound 2>/dev/null); then
      err "既有 Unbound 恢复启动失败，请立即人工检查 journalctl -u unbound 与 /etc/unbound/。"
    fi
    return 0
  fi
  systemctl stop unbound 2>/dev/null || true
  if [[ "${RESOLVED_WAS_ACTIVE:-0}" -eq 1 || "${RESOLVED_WAS_ENABLED:-0}" -eq 1 ]]; then
    warn "Unbound 过渡期中断或预检未通过，正在自动恢复 systemd-resolved 以保持宿主机原有 DNS..."
    systemctl unmask systemd-resolved 2>/dev/null || true
    [[ "${RESOLVED_WAS_ENABLED:-0}" -eq 1 ]] && systemctl enable systemd-resolved 2>/dev/null || true
    [[ "${RESOLVED_WAS_ACTIVE:-0}" -eq 1 ]] && systemctl start systemd-resolved 2>/dev/null || true
  fi
}

write_summary_env() {
  local rc="$1"
  [[ -n "${SUMMARY_FILE:-}" ]] || return 0
  local nft_ok="no" resolv_head=""
  if command -v nft >/dev/null 2>&1 && nft list table inet host_fw >/dev/null 2>&1; then
    nft_ok="yes"
  fi
  resolv_head="$(head -n 2 /etc/resolv.conf 2>/dev/null | tr '\n' '; ' || true)"
  (
    umask 077
    {
      printf 'SCRIPT_VERSION=%q\n' "$SCRIPT_VERSION"
      printf 'SCRIPT_NAME=%q\n' "02_vps_harden_stack.sh"
      printf 'RUN_DIR=%q\n' "$RUN_DIR"
      printf 'STARTED_UTC=%q\n' "$STARTED_UTC"
      printf 'ENDED_UTC=%q\n' "$(date -u +%FT%TZ)"
      printf 'OUTCOME=%q\n' "$RUN_OUTCOME"
      printf 'EXIT_CODE=%q\n' "$rc"
      printf 'SIGNAL=%q\n' "$CAUGHT_SIGNAL"
      printf 'FAILED_PHASE=%q\n' "$FAILED_PHASE"
      printf 'COMPLETED_PHASES="%s"\n' "$(completed_phases_list)"
      printf 'SVC_nftables=%q\n' "$(svc_state nftables)"
      printf 'SVC_unbound=%q\n' "$(svc_state unbound)"
      printf 'SVC_chrony=%q\n' "$(svc_state chrony)"
      printf 'SVC_docker=%q\n' "$(svc_state docker)"
      printf 'TIMER_debsums_check=%q\n' "$(svc_state debsums-check.timer)"
      printf 'TIMER_restic_backup=%q\n' "$(svc_state restic-backup.timer)"
      printf 'TIMER_restic_check=%q\n' "$(svc_state restic-check.timer)"
      printf 'NFT_HOST_FW_ACTIVE=%q\n' "$nft_ok"
      printf 'RESOLV_HEAD=%q\n' "${resolv_head:-unreadable}"
      printf 'FAILURE_DIAG_FILE=%q\n' "${FAILURE_DIAG_FILE:-NONE}"
    } > "$SUMMARY_FILE"
  ) 2>/dev/null || true
}

write_failure_diag() {
  local rc="$1"
  [[ -n "${RUN_DIR:-}" && -d "${RUN_DIR:-}" ]] || return 0
  FAILURE_DIAG_FILE="${RUN_DIR}/failure-diag.txt"
  local restic_rc="SKIPPED"
  if [[ -f /etc/restic/env && -f /etc/restic/rclone.conf && -f /etc/restic/pass ]] && command -v restic >/dev/null 2>&1; then
    if safe_timeout 10 bash -c 'set -a && source /etc/restic/env && restic cat config' >/dev/null 2>&1; then
      restic_rc="0"
    else
      restic_rc="$?"
    fi
  fi
  (
    umask 077
    {
      echo "UTC=$(date -u +%FT%TZ)"
      echo "EXIT_CODE=${rc}"
      echo "OUTCOME=${RUN_OUTCOME}"
      echo "FAILED_PHASE=${FAILED_PHASE}"
      echo "RESTIC_CAT_CONFIG_RC=${restic_rc}"
      echo "--- EVENTS_TAIL (last 30 lines) ---"
      tail -n 30 "${EVENTS_LOG}" 2>/dev/null || echo "(no events.log)"
      echo "--- RAW_OUTPUT_TAIL (last 40 lines, sanitized) ---"
      if [[ -n "${RAW_OUTPUT_LOG:-}" && -f "${RAW_OUTPUT_LOG}" ]]; then
        sleep 0.1
        tail -n 40 "${RAW_OUTPUT_LOG}" 2>/dev/null \
          | sed -E -e $'s/\x1b\[[0-9;]*[a-zA-Z]//g' \
                   -e 's#(https?://)[^/@[:space:]]+:[^/@[:space:]]+@#\1***:***@#g' \
                   -e 's#https?://[^[:space:]]*(webhook|hook|bot|token|key)[^[:space:]]*#[REDACTED_URL]#Ig' \
          || echo "(no raw-output.log)"
      else
        echo "(no raw-output.log)"
      fi
      echo "--- NFT_HOST_FW_HEAD ---"
      nft list table inet host_fw 2>/dev/null | sed -n '1,30p' || echo "(no host_fw)"
    } > "$FAILURE_DIAG_FILE"
  ) 2>/dev/null || true
}

on_signal_02() {
  CAUGHT_SIGNAL="$1"
  RUN_OUTCOME="SIGNALED"
  warn "收到中断信号 SIG${CAUGHT_SIGNAL}，正在执行安全清理..."
  exit "$2"
}

cleanup_on_exit() {
  local rc=$?
  trap - ERR
  set +e
  if [[ "${STATUS_ONLY:-0}" -eq 1 || "${LOCK_ACQUIRED:-0}" -ne 1 ]]; then
    return "$rc"
  fi
  if [[ "${DNS_TRANSITION_IN_PROGRESS:-0}" -eq 1 ]]; then
    local lsattr_cur=""
    lsattr_cur="$(lsattr -d /etc/resolv.conf 2>/dev/null | awk '{print $1}' || true)"
    if [[ "${RESOLV_CONF_LOCKED:-0}" -eq 1 ]] || { [[ "${RESOLV_CONF_REWRITTEN:-0}" -eq 1 ]] && [[ "$lsattr_cur" == *i* ]]; }; then
      :
    elif [[ "${RESOLV_CONF_REWRITTEN:-0}" -eq 1 ]]; then
      chattr -i /etc/resolv.conf 2>/dev/null || true
      if [[ -e "$RESOLV_BACKUP" || -L "$RESOLV_BACKUP" ]]; then
        warn "检测到在重写 /etc/resolv.conf 后中断，正在恢复原始 /etc/resolv.conf..."
        rm -f /etc/resolv.conf 2>/dev/null || true
        cp -a "$RESOLV_BACKUP" /etc/resolv.conf 2>/dev/null || true
        if [[ "${RESOLV_WAS_IMMUTABLE:-0}" -eq 1 ]]; then
          chattr +i /etc/resolv.conf 2>/dev/null || true
        fi
        restore_dns_if_needed
      else
        warn "未找到原始 /etc/resolv.conf 备份，保持 Unbound 运行以维持 DNS 可用。"
      fi
    else
      restore_dns_if_needed
    fi
  fi
  if [[ "${WEBHOOK_ENV_PENDING_COMMIT:-0}" -eq 1 && -n "${WEBHOOK_ENV_BACKUP:-}" && -f "$WEBHOOK_ENV_BACKUP" ]]; then
    warn "检测到新 Webhook 尚未完成自检即中断，正在恢复原有 /etc/alert-webhook.env..."
    (umask 077; cp -a "$WEBHOOK_ENV_BACKUP" /etc/alert-webhook.env) 2>/dev/null || true
  fi
  rm -f /etc/alert-webhook.env.tmp "$RESOLV_BACKUP" "$UNBOUND_CONF_BACKUP" 2>/dev/null || true
  [[ -n "${WEBHOOK_ENV_BACKUP:-}" ]] && rm -f "$WEBHOOK_ENV_BACKUP" 2>/dev/null || true

  if [[ "$STATUS_ONLY" -eq 0 ]]; then
    if [[ "$CAUGHT_SIGNAL" != "NONE" ]]; then
      RUN_OUTCOME="SIGNALED"
      FAILED_PHASE="$CURRENT_PHASE"
    elif [[ "$rc" -ne 0 ]]; then
      RUN_OUTCOME="FAILED"
      FAILED_PHASE="$CURRENT_PHASE"
    elif [[ "$RUN_OUTCOME" != "COMPLETED" && "$RUN_OUTCOME" != "CANCELLED" ]]; then
      RUN_OUTCOME="COMPLETED"
    fi
    FAILURE_DIAG_FILE="NONE"
    if [[ "$rc" -ne 0 && -n "${RUN_DIR:-}" ]]; then
      write_failure_diag "$rc"
    fi
    write_summary_env "$rc"
    echo "02_OUTCOME=${RUN_OUTCOME} 02_RC=${rc}"
    [[ -n "${RUN_DIR:-}" ]] && echo "02_LOG_DIR=${RUN_DIR}"
  fi
  return "$rc"
}

trap 'err "脚本在第 ${LINENO} 行异常退出（阶段: ${CURRENT_PHASE}，命令: ${BASH_COMMAND}）。"' ERR
trap 'on_signal_02 INT 130' INT
trap 'on_signal_02 TERM 143' TERM
trap cleanup_on_exit EXIT

pause_confirm() {
  local prompt="${1:-确认继续？}"
  local timeout_sec="${2:-0}"
  local ans=""
  if (( timeout_sec > 0 )); then
    if ! read -r -t "$timeout_sec" -p "${prompt} [y/N] (${timeout_sec}s 超时自动取消): " ans; then
      echo ""
      warn "等待确认超时（${timeout_sec}s），默认视为取消。"
      return 1
    fi
  else
    if ! read -r -p "${prompt} [y/N]: " ans; then
      echo "" >&2
      err "交互确认读取失败（stdin 遇到 EOF 或非交互终端）：${prompt}"
      return 2
    fi
  fi
  if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
    return 0
  fi
  return 1
}

confirm_guard() {
  local prompt="$1"
  local rc=0
  if pause_confirm "$prompt"; then
    rc=0
  else
    rc=$?
  fi
  if [[ "$rc" -eq 2 ]]; then
    RUN_OUTCOME="FAILED"
    exit 2
  elif [[ "$rc" -ne 0 ]]; then
    RUN_OUTCOME="CANCELLED"
    exit 0
  fi
}

if [[ "$STATUS_ONLY" -eq 1 ]]; then
  echo "=== Stage 2 Phase 完成状态（${DONE_DIR}） ==="
  for p in "${PHASES[@]}"; do
    if [[ -f "${DONE_DIR}/${p}" ]]; then
      printf "  [DONE]    %s (%s)\n" "$p" "$(cat "${DONE_DIR}/${p}" 2>/dev/null || echo ok)"
    else
      printf "  [PENDING] %s\n" "$p"
    fi
  done
  if [[ -f "${RUN_LOG_BASE}/latest-02/summary.env" ]]; then
    echo "=== 最近一次运行摘要（${RUN_LOG_BASE}/latest-02/summary.env） ==="
    cat "${RUN_LOG_BASE}/latest-02/summary.env"
  fi
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  err "请通过 sudo 运行本脚本：sudo ./02_vps_harden_stack.sh"
  exit 1
fi

# [A6 + N1] 先拿单实例并发锁，再初始化运行日志目录，避免被拒绝实例抢占 latest-02
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  err "检测到另一个 02_vps_harden_stack.sh 实例正在运行（锁文件: ${LOCK_FILE}），已拒绝重复启动。"
  exit 1
fi
LOCK_ACQUIRED=1

init_run_logging
install -d -m 0700 "$STATE_BASE" "$DONE_DIR"

should_run_phase() {
  local p="$1"
  [[ -n "${FORCE_PHASES[$p]:-}" ]] && return 0
  [[ ! -f "${DONE_DIR}/${p}" ]]
}

# 统计本轮待执行阶段
PENDING_COUNT=0
for p in "${PHASES[@]}"; do
  if should_run_phase "$p"; then PENDING_COUNT=$((PENDING_COUNT + 1)); fi
done

if [[ "$PENDING_COUNT" -eq 0 ]]; then
  warn "所有阶段（${PHASES[*]}）均已完成（哨兵目录: ${DONE_DIR}）。"
  warn "若需重跑特定阶段，请使用 --force-phase <phase|all>。"
  RUN_OUTCOME="CANCELLED"
  exit 0
fi

# 最高优先级：若本轮将执行 phase2_nftables，先检查文档 2 冲突与老基线兼容
if should_run_phase "phase2_nftables"; then
  if [[ -f /etc/nftables.conf ]] && grep -v '^[[:space:]]*#' /etc/nftables.conf 2>/dev/null | grep -Eq '(^|[^[:alnum:]_])(cn_ipv4|dport[[:space:]]+443)([^[:alnum:]_]|$)'; then
    warn "【高危冲突告警】检测到 /etc/nftables.conf 中已存在文档 2 规则标记（cn_ipv4 或 443 端口）！"
    warn "继续执行 phase2_nftables 将覆盖 /etc/nftables.conf 并重新开放过渡期公网 22/TCP，破坏隐身管理平面。"
    confirm_guard "确认你明确知晓风险并仍要继续覆盖？"
  elif [[ "$(completed_phases_list)" == "NONE" ]] && [[ -f /etc/nftables.conf ]] && grep -v '^[[:space:]]*#' /etc/nftables.conf 2>/dev/null | grep -q 'table inet host_fw' && systemctl is-enabled --quiet nftables 2>/dev/null; then
    warn "检测到本主机已启用 nftables 且配置了 table inet host_fw（无 v3.3 哨兵，可能是旧版基线主机）。"
    confirm_guard "确认仍要重新执行阶段 2？"
  fi
fi

# [A2 + A10 + R1 + R2] Phase 2 前集中前置检查（fail-closed）
preflight() {
  CURRENT_PHASE="preflight"
  info "=== Preflight：集中前置条件检查 ==="
  local failed=0

  # 1. 强校验预置 /etc/restic/pass（存在、非符号链接、非空、root:root、0600）
  if [[ ! -f /etc/restic/pass || -L /etc/restic/pass ]]; then
    err "[Preflight] 缺少预置 Restic 主密码文件 /etc/restic/pass（脚本已禁用明文生成打印以防落盘日志）。"
    echo "    请先在独立终端执行以下命令预置并抄录进离线 Vaultwarden 后再运行本脚本：" >&2
    echo "    sudo install -d -m 0700 /etc/restic && sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/restic/pass'" >&2
    failed=1
  else
    local pass_stat pass_mode pass_owner pass_size
    pass_stat="$(stat -c '%a %u:%g %s' /etc/restic/pass 2>/dev/null || echo '0 1:1 0')"
    read -r pass_mode pass_owner pass_size <<< "$pass_stat"
    if [[ "$pass_owner" != "0:0" || "$pass_mode" != "600" || ! "$pass_size" =~ ^[0-9]+$ || "$pass_size" -le 0 ]]; then
      err "[Preflight] /etc/restic/pass 权限或内容不合格（当前: mode=${pass_mode} owner=${pass_owner} size=${pass_size}；要求: 600 0:0 非空）。"
      failed=1
    else
      ok "[Preflight] /etc/restic/pass 预置校验通过（0600 root:root，size=${pass_size}B）"
    fi
  fi

  # 1b. 若 /etc/restic/env 已存在，顺带校验其 RESTIC_PASSWORD_FILE 指向可读文件
  if [[ -f /etc/restic/env ]]; then
    local env_pass_file=""
    env_pass_file="$(bash -c 'source /etc/restic/env 2>/dev/null || true; printf "%s" "${RESTIC_PASSWORD_FILE:-}"' 2>/dev/null || true)"
    if [[ -z "$env_pass_file" || ! -f "$env_pass_file" ]]; then
      err "[Preflight] /etc/restic/env 中 RESTIC_PASSWORD_FILE 无效或文件不存在（${env_pass_file:-empty}）。"
      failed=1
    else
      ok "[Preflight] /etc/restic/env 密码文件路径校验通过"
    fi
  fi

  # 1c. 若 /etc/restic/rclone.conf 已预置，校验非符号链接、非空、root:root 且无 group/other 权限
  if [[ -e /etc/restic/rclone.conf || -L /etc/restic/rclone.conf ]]; then
    if [[ ! -f /etc/restic/rclone.conf || -L /etc/restic/rclone.conf ]]; then
      err "[Preflight] /etc/restic/rclone.conf 不是普通文件或为符号链接。"
      failed=1
    else
      local rc_stat rc_mode rc_owner rc_size
      rc_stat="$(stat -c '%a %u:%g %s' /etc/restic/rclone.conf 2>/dev/null || echo '777 1:1 0')"
      read -r rc_mode rc_owner rc_size <<< "$rc_stat"
      if [[ "$rc_owner" != "0:0" || ! "$rc_mode" =~ ^[0-7]+$ ]] || (( (8#${rc_mode} & 8#077) != 0 )) || [[ ! "$rc_size" =~ ^[0-9]+$ || "$rc_size" -le 0 ]]; then
        err "[Preflight] /etc/restic/rclone.conf 权限或内容不合格（当前: mode=${rc_mode} owner=${rc_owner} size=${rc_size}；要求: 0600 0:0 非空）。"
        failed=1
      else
        ok "[Preflight] /etc/restic/rclone.conf 预置校验通过（mode=${rc_mode} root:root）"
      fi
    fi
  else
    info "[Preflight] 尚未预置 /etc/restic/rclone.conf（Phase 6.3 将跳过 restic init，稍后可手动初始化）。"
  fi

  # 1d. 代理环境状态提示（仅输出是否设置，严禁打印代理 URL 防止凭据泄露）
  if [[ -n "${https_proxy:-${HTTPS_PROXY:-${http_proxy:-${HTTP_PROXY:-}}}}" ]]; then
    info "[Preflight] 检测到已配置 HTTP(S) 代理环境变量（已隐藏 URL 内容）。"
  fi

  # 2. 磁盘空间检查（根分区 ≥ 1536 MiB，/var 分区 ≥ 1024 MiB，均 fail-closed）
  local avail_mb=""
  avail_mb="$(df -Pm / 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  if [[ ! "$avail_mb" =~ ^[0-9]+$ ]]; then
    err "[Preflight] 无法读取根分区可用空间（df 返回: '${avail_mb:-empty}'），fail-closed 中止。"
    failed=1
  elif (( avail_mb < 1536 )); then
    err "[Preflight] 根分区可用空间不足（当前 ${avail_mb} MiB，至少需要 1536 MiB）。"
    failed=1
  else
    ok "[Preflight] 根分区可用空间充足（${avail_mb} MiB）"
  fi

  local var_avail_mb=""
  var_avail_mb="$(df -Pm /var 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  if [[ ! "$var_avail_mb" =~ ^[0-9]+$ ]]; then
    err "[Preflight] 无法读取 /var 分区可用空间（df 返回: '${var_avail_mb:-empty}'），fail-closed 中止。"
    failed=1
  elif (( var_avail_mb < 1024 )); then
    err "[Preflight] /var 分区可用空间不足（当前 ${var_avail_mb} MiB，至少需要 1024 MiB）。"
    failed=1
  else
    ok "[Preflight] /var 分区可用空间充足（${var_avail_mb} MiB）"
  fi

  # 3. 关键 HTTPS 源真实 GET 连通性预检（在进入 Gate 3 前提前暴露代理/网络故障）
  if [[ "${SKIP_NET_PREFLIGHT:-0}" -ne 1 ]] && should_run_phase "phase5_docker"; then
    local gpg_sample=""
    gpg_sample="$(safe_timeout 15 curl -fsSL --retry 2 --retry-delay 2 --max-time 10 https://download.docker.com/linux/debian/gpg 2>/dev/null || true)"
    if grep -q 'BEGIN PGP PUBLIC KEY BLOCK' <<< "$gpg_sample"; then
      ok "[Preflight] Docker GPG 真实 GET 探测通过"
    else
      err "[Preflight] 无法通过 GET 获取 Docker 官方 GPG 公钥，请先排查代理或网络。"
      failed=1
    fi
    local url
    for url in "https://deb.debian.org/debian/dists/trixie/InRelease" "https://security.debian.org/debian-security/dists/trixie-security/InRelease"; do
      if safe_timeout 15 curl -fsSL --range 0-255 --retry 2 --retry-delay 2 --max-time 10 "$url" >/dev/null 2>&1; then
        ok "[Preflight] Debian 源真实字节探测通过: ${url}"
      else
        err "[Preflight] 无法读取 Debian 源: ${url}"
        failed=1
      fi
    done
  fi

  # 4. Restic 远端仓库只读可达性预检（遵守 SKIP_NET_PREFLIGHT，在防火墙变更前提前暴露仓库/凭据故障）
  if should_run_phase "phase6_alerts_restic"; then
    if [[ "${SKIP_NET_PREFLIGHT:-0}" -eq 1 ]]; then
      warn "[Preflight] SKIP_NET_PREFLIGHT=1，已跳过 Restic 仓库可达性只读探测。"
    elif [[ -f /etc/restic/env && -f /etc/restic/rclone.conf ]] && command -v restic >/dev/null 2>&1; then
      local rc_probe_err="" rc_probe=0
      if rc_probe_err="$(safe_timeout 15 bash -c 'set -a && source /etc/restic/env && restic cat config' 2>&1 >/dev/null)"; then
        ok "[Preflight] Restic 远端仓库只读探测通过（restic cat config rc=0）"
      else
        rc_probe=$?
        if grep -qiE 'Is there a repository at the following location|config file does not exist|unable to open config file' <<< "$rc_probe_err"; then
          info "[Preflight] Restic 远端存储可达但仓库尚未初始化（将在 Phase 6.3 执行 init）。"
        else
          err "[Preflight] Restic 仓库只读可达性探测失败（rc=${rc_probe}），请在变更防火墙前检查网络/代理/rclone.conf。"
          failed=1
        fi
      fi
    else
      info "[Preflight] 跳过 Restic 仓库预检（restic 或 /etc/restic/env 或 /etc/restic/rclone.conf 尚未就绪，将在 Phase 6.3 配置后校验）。"
    fi
  fi

  if [[ "$failed" -ne 0 ]]; then
    echo "PREFLIGHT=FAIL"
    exit 1
  fi
  echo "PREFLIGHT=PASS"
}

phase2_nftables() {
info "=== Phase 2：配置 nftables 防火墙（含 5 分钟自动回滚保护） ==="
systemctl disable --now ufw 2>/dev/null || true

DHCPV6_RULE=""
if pause_confirm "云商是否使用 DHCPv6（而非纯 SLAAC）分配 IPv6？不确定请选 N"; then
  DHCPV6_RULE="        ip6 saddr fe80::/10 udp dport 546 accept"
fi

cat <<'EOF' > /etc/nftables.rollback.conf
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

cat <<EOF > /etc/nftables.conf
#!/usr/sbin/nft -f

# 仅原子重建自建表，严禁调用 flush ruleset（防清空 Docker 网络表）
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

    # [预留接口给文档 2]：部署链式代理时，在此处加入 cn_ipv4 集合定义

    chain input {
        type filter hook input priority 0; policy drop;

        iif "lo" accept
        ct state established,related accept
        ct state invalid drop

        ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
        ip protocol icmp icmp type echo-request limit rate 5/second burst 5 packets accept

        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        icmpv6 type echo-request limit rate 5/second burst 5 packets accept
${DHCPV6_RULE}

        # 允许 Docker 容器网桥访问宿主机本地加密 DNS（Unbound）
        iifname { "docker0", "br-*" } udp dport 53 accept
        iifname { "docker0", "br-*" } tcp dport 53 accept

        # [预留接口给文档 2]：部署链式代理时，在此处加入 ip saddr @cn_ipv4 drop 与 tcp dport 443 accept

        # 【过渡期公网 SSH】文档 2 验收通过并刷新 rollback 锚点后删除下方 3 行
        tcp dport 22 ct state new update @ssh_ratelimit_v4 { ip saddr limit rate over 8/minute burst 5 packets } counter drop
        tcp dport 22 ct state new update @ssh_ratelimit_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 8/minute burst 5 packets } counter drop
        tcp dport 22 ct state new accept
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

systemctl stop nft-rollback.timer 2>/dev/null || true
systemctl reset-failed nft-rollback.timer nft-rollback.service 2>/dev/null || true

nft -c -f /etc/nftables.rollback.conf && \
  nft -c -f /etc/nftables.conf && \
  systemd-run --unit=nft-rollback --on-active=5min /usr/sbin/nft -f /etc/nftables.rollback.conf && \
  nft -f /etc/nftables.conf

GATE3_T0_EPOCH="$(date -u +%s)"
GATE3_T0_UTC="$(date -u +%FT%TZ)"
GATE3_DEADLINE=$(( GATE3_T0_EPOCH + 240 ))
warn "【验收闸门 3】nftables 已于 ${GATE3_T0_UTC} (T0_EPOCH=${GATE3_T0_EPOCH}) 加载（5 分钟自动回滚定时器运行中，确认窗口 240s）。"
warn "注意：脚本本身不会自动测试 SSH 连通性，请立即在本地另开新终端实测 SSH 登录后再返回输入 y！"
GATE3_CONFIRMED=0
while true; do
  NOW_EPOCH="$(date -u +%s)"
  REM_SEC=$(( GATE3_DEADLINE - NOW_EPOCH ))
  if (( REM_SEC <= 0 )); then
    echo ""
    warn "等待 Gate 3 确认超时（240s），默认视为取消。"
    break
  fi
  STEP_WAIT=$(( REM_SEC < 15 ? REM_SEC : 15 ))
  ans=""
  if read -r -t "$STEP_WAIT" -p "[UTC $(date -u +%H:%M:%S) | 剩余 ${REM_SEC}s] 新终端 SSH 连通正常？[y/N]: " ans; then
    if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
      GATE3_CONFIRMED=1
    fi
    break
  else
    rc_read=$?
    if (( rc_read <= 128 )); then
      echo "" >&2
      err "Gate 3 确认读取遇到 EOF，默认视为取消。"
      break
    fi
    echo ""
  fi
done
if [[ "$GATE3_CONFIRMED" -eq 1 ]]; then
  systemctl stop nft-rollback.timer 2>/dev/null || true
  systemctl enable --now nftables
  cp -a /etc/nftables.conf /etc/nftables.rollback.conf
  ok "nftables 已固化自启并刷新回滚锚点"
else
  cp -a /etc/nftables.rollback.conf /etc/nftables.conf 2>/dev/null || true
  rm -f "${DONE_DIR}/phase2_nftables" 2>/dev/null || true
  err "未确认连通或等待超时，已将磁盘 /etc/nftables.conf 同步为最小回滚锚点并保留 5 分钟自动回滚定时器（下次普通运行将重新执行 phase2_nftables）。"
  exit 1
fi

}

phase3_kspp_zram() {
info "=== Phase 3：配置 KSPP 内核参数与纯内存 zram ==="
cat <<'EOF' > /etc/sysctl.d/99-hardening.conf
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
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
EOF

cat <<'EOF' > /etc/tmpfiles.d/sys-hardening.conf
z /sys/kernel/security 0700 root root -
z /sys/kernel/debug 0700 root root -
EOF
systemd-tmpfiles --create 2>/dev/null || true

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

# 关闭全部非 zram 磁盘 Swap，并精准 mask 真实 systemd swap 单元（兼容 UUID 命名）
while IFS= read -r dev; do
  [[ -z "$dev" ]] && continue
  REAL_DEV="$(readlink -f "$dev" 2>/dev/null || echo "$dev")"
  swapoff "$dev" || true
  if [[ -f "$dev" ]]; then
    rm -f "$dev"
    ok "已删除明文交换文件: ${dev}"
  else
    MASKED_ANY=0
    while IFS= read -r unit; do
      [[ -z "$unit" || "$unit" == "dev-zram"* ]] && continue
      WHAT="$(systemctl show -p What --value "$unit" 2>/dev/null || true)"
      REAL_WHAT="$(readlink -f "$WHAT" 2>/dev/null || echo "$WHAT")"
      if [[ "$REAL_WHAT" == "$REAL_DEV" ]]; then
        systemctl mask "$unit"
        ok "已精准 mask 真实 Swap 单元: ${unit} (${REAL_DEV})"
        MASKED_ANY=1
      fi
    done < <(systemctl list-units --type=swap --all --no-legend --plain | awk '{print $1}')
    if [[ "$MASKED_ANY" -eq 0 ]]; then
      ESC_UNIT="$(systemd-escape --path --suffix=swap "$REAL_DEV")"
      systemctl mask "$ESC_UNIT"
      ok "已按路径 mask 裸 Swap 分区: ${ESC_UNIT}"
    fi
  fi
done < <(swapon --show=NAME --noheadings | grep -v '^/dev/zram' || true)

[[ -f /etc/fstab.bak ]] || cp -a /etc/fstab /etc/fstab.bak
sed -i -E '/^[[:space:]]*[^#].*[[:space:]]+swap[[:space:]]+/s/^/# /' /etc/fstab
swapon --show
ok "KSPP 与纯内存 zram 配置完成"
}

phase4_dns_chrony() {
info "=== Phase 4.1：配置本地 Unbound (DoT + DNSSEC) ==="
RESOLVED_WAS_ACTIVE=0
RESOLVED_WAS_ENABLED=0
UNBOUND_PREEXISTING=0
RESOLV_WAS_IMMUTABLE=0
systemctl is-active --quiet systemd-resolved 2>/dev/null && RESOLVED_WAS_ACTIVE=1
systemctl is-enabled --quiet systemd-resolved 2>/dev/null && RESOLVED_WAS_ENABLED=1
if systemctl is-active --quiet unbound 2>/dev/null &&    grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.1([[:space:]]|$)' /etc/resolv.conf 2>/dev/null; then
  UNBOUND_PREEXISTING=1
  info "检测到本主机已处于本地 Unbound DNS 模式，将在过渡期保留回滚保护。"
fi
if [[ "$(lsattr -d /etc/resolv.conf 2>/dev/null | awk '{print $1}' || true)" == *i* ]]; then
  RESOLV_WAS_IMMUTABLE=1
fi
UNBOUND_HAD_HARDENING_CONF=0
rm -f "$UNBOUND_CONF_BACKUP" 2>/dev/null || true
if [[ -f /etc/unbound/unbound.conf.d/00-hardening.conf ]]; then
  cp -a /etc/unbound/unbound.conf.d/00-hardening.conf "$UNBOUND_CONF_BACKUP"
  UNBOUND_HAD_HARDENING_CONF=1
fi
DNS_TRANSITION_IN_PROGRESS=1

if [[ "$RESOLVED_WAS_ACTIVE" -eq 1 || "$RESOLVED_WAS_ENABLED" -eq 1 ]]; then
  systemctl disable --now systemd-resolved
fi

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
    # Debian 已在 /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf 启用 trust-anchor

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

if ! unbound-checkconf; then
  err "unbound-checkconf 配置语法校验失败！"
  exit 1
fi

systemctl daemon-reload
if ! (systemctl enable --now unbound && systemctl restart unbound); then
  err "Unbound 服务启动失败！"
  exit 1
fi

# [v3.0 P1-3] 锁定 /etc/resolv.conf 前，强制验证 DNSSEC AD 标志与 4 个关键域名
info "正在通过本地 Unbound 预检 DNSSEC AD 标志与关键域名（example.com / deb.debian.org / download.docker.com / registry-1.docker.io）..."
DIG_AD_CHECK="$(dig @127.0.0.1 example.com +dnssec +time=5 +tries=3 2>/dev/null || true)"
if ! grep -q 'flags:.* ad' <<< "$DIG_AD_CHECK"; then
  err "本地 Unbound 对 example.com 未返回 DNSSEC AD 标志（信任锚或上游 DNSSEC 链路异常）。"
  err "为防锁死系统，拒绝修改 /etc/resolv.conf！"
  exit 1
fi

for domain in example.com deb.debian.org download.docker.com registry-1.docker.io; do
  DIG_RES="$(dig @127.0.0.1 "$domain" +dnssec +short +time=5 +tries=3 2>/dev/null || true)"
  if [[ -z "$DIG_RES" ]]; then
    err "本地 Unbound 无法解析 ${domain}（可能是 DoT 853 被阻断或上游 DNSSEC/NSEC3 不完整）。"
    err "为防锁死系统，拒绝修改 /etc/resolv.conf！请检查 DOT_UPSTREAMS 后重试。"
    exit 1
  fi
done
ok "DNSSEC AD 校验与关键域名预检全部通过"

rm -f "$RESOLV_BACKUP" 2>/dev/null || true
if [[ -e /etc/resolv.conf || -L /etc/resolv.conf ]]; then
  cp -a /etc/resolv.conf "$RESOLV_BACKUP"
fi
RESOLV_CONF_REWRITTEN=1
chattr -i /etc/resolv.conf 2>/dev/null || true
rm -f /etc/resolv.conf
printf "nameserver 127.0.0.1\noptions edns0 trust-ad\n" > /etc/resolv.conf
chmod 0644 /etc/resolv.conf
chattr +i /etc/resolv.conf
RESOLV_CONF_LOCKED=1
DNS_TRANSITION_IN_PROGRESS=0
rm -f "$RESOLV_BACKUP" "$UNBOUND_CONF_BACKUP" 2>/dev/null || true
ok "Unbound 正常且 /etc/resolv.conf 已加不可变锁"

info "=== Phase 4.2：配置多源 Chrony NTS（含双源 IPv6 NTS-KE 探测防失步） ==="
rm -f /etc/chrony/sources.d/*.sources 2>/dev/null || true
sed -i 's/^\(pool\|server\) /# \1 /g' /etc/chrony/chrony.conf
sed -i 's|^sourcedir /run/chrony-dhcp|# &|' /etc/chrony/chrony.conf

grep -q 'time.cloudflare.com' /etc/hosts || echo '162.159.200.1 time.cloudflare.com' >> /etc/hosts
grep -q 'ptbtime1.ptb.de' /etc/hosts     || echo '192.53.103.108 ptbtime1.ptb.de' >> /etc/hosts
grep -q 'ptbtime2.ptb.de' /etc/hosts     || echo '192.53.103.104 ptbtime2.ptb.de' >> /etc/hosts

# [v3.0 P1-4] 双源探测 IPv6 到 TCP 4460（Cloudflare + nts.netnod.se），任一不可达即启用 -4
IPV6_NTS_OK=1
if ! safe_timeout 4 bash -c 'exec 3<>/dev/tcp/2606:4700:f1::1/4460' 2>/dev/null; then
  IPV6_NTS_OK=0
else
  NETNOD_V6="$(dig @127.0.0.1 +short AAAA nts.netnod.se +time=4 2>/dev/null | sed -n '1p' || true)"
  if [[ -n "$NETNOD_V6" ]]; then
    if ! safe_timeout 4 bash -c "exec 3<>/dev/tcp/${NETNOD_V6}/4460" 2>/dev/null; then
      IPV6_NTS_OK=0
    fi
  fi
fi

if [[ "$IPV6_NTS_OK" -eq 0 ]]; then
  warn "检测到当前网络 IPv6 出站 NTS-KE (4460/TCP) 不可达或不完整，自动为 chronyd 启用 -4（仅 IPv4）防失步。"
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
ok "Chrony NTS 已启动"
}

phase5_docker() {
info "=== Phase 5：安装并加固 Docker Engine ==="
install -m 0755 -d /etc/apt/keyrings
safe_timeout 30 curl -fsSL --retry 3 --retry-delay 3 --max-time 20 https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc

EXPECTED_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
ACTUAL_FPR="$(gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | awk -F: '/^fpr:/ {print $10; exit}')"
if [[ "$ACTUAL_FPR" != "$EXPECTED_FPR" ]]; then
  err "Docker GPG 指纹不匹配！预期 ${EXPECTED_FPR}，实际 ${ACTUAL_FPR}"
  exit 1
fi
ok "Docker GPG 官方指纹核验通过"

# shellcheck disable=SC1091
source /etc/os-release
cat <<EOF > /etc/apt/sources.list.d/docker.sources
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: ${VERSION_CODENAME}
Components: stable
Signed-By: /etc/apt/keyrings/docker.asc
EOF

apt_retry update
apt_retry install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

install -d -m 0755 /etc/docker
cat <<'EOF' > /etc/docker/daemon.json
{
  "bip": "172.17.0.1/16",
  "default-address-pools": [
    {
      "base": "172.18.0.0/16",
      "size": 24
    }
  ],
  "dns": ["172.17.0.1"],
  "ip": "127.0.0.1",
  "default-network-opts": {
    "bridge": {
      "com.docker.network.bridge.host_binding_ipv4": "127.0.0.1"
    }
  },
  "icc": false,
  "userns-remap": "default",
  "live-restore": true,
  "no-new-privileges": true,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
EOF
jq . /etc/docker/daemon.json >/dev/null
systemctl enable --now docker
systemctl restart docker

install -d -m 0750 /srv/compose /srv/data /srv/backups
info "Docker 版本: $(docker version --format '{{.Server.Version}}')"
info "dockremap UID/GID 起始段："
grep '^dockremap:' /etc/subuid /etc/subgid || true
ok "Docker 加固与目录树配置完成"
}

phase6_alerts_restic() {
info "=== Phase 6.1：配置 unattended-upgrades 与 journald ==="
cat <<'EOF' > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

cat <<'EOF' > /etc/apt/apt.conf.d/51-custom-reboot
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF

cat <<'EOF' > /etc/apt/apt.conf.d/52-docker-origin
Unattended-Upgrade::Origins-Pattern {
    "origin=Docker,label=Docker CE";
};
EOF

if pause_confirm "是否锁定 Docker 仅自动接收 29.x 补丁（防无人值守跨 30.0 大版本）？"; then
  cat <<'EOF' > /etc/apt/preferences.d/docker-major-pin
Package: docker-ce docker-ce-cli docker-ce-rootless-extras
Pin: version 5:29.*
Pin-Priority: 1001
EOF
  ok "已写入 Docker 29.x 版本锁"
fi

cat <<'EOF' > /usr/local/sbin/check-apt-upgrade.sh
#!/usr/bin/env bash
set -euo pipefail
STAMP="/var/lib/apt/periodic/unattended-upgrades-stamp"
LOG="/var/log/unattended-upgrades/unattended-upgrades.log"

if [ ! -f "$STAMP" ] || [ -n "$(find "$STAMP" -mtime +2)" ]; then
  /usr/local/sbin/vps-notify.sh "APT Upgrade Stale on $(hostname)" "No successful unattended-upgrade in >48h."
  exit 1
fi

TODAY="$(date -u +%Y-%m-%d)"
YESTERDAY="$(date -u -d 'yesterday' +%Y-%m-%d)"
if [ -f "$LOG" ] && grep -E "^(${TODAY}|${YESTERDAY}).* ERROR " "$LOG" >/dev/null; then
  ERR_LINE="$(grep -E "^(${TODAY}|${YESTERDAY}).* ERROR " "$LOG" | tail -n 1)"
  /usr/local/sbin/vps-notify.sh "APT Upgrade Error on $(hostname)" "$ERR_LINE"
  exit 1
fi
EOF
chmod 0700 /usr/local/sbin/check-apt-upgrade.sh

install -d -m 0755 /etc/systemd/system/apt-daily-upgrade.service.d
cat <<'EOF' > /etc/systemd/system/apt-daily-upgrade.service.d/notify.conf
[Unit]
OnFailure=notify-failure@%n.service
[Service]
ExecStartPost=/usr/local/sbin/check-apt-upgrade.sh
EOF

install -d -m 0755 /etc/systemd/journald.conf.d
cat <<'EOF' > /etc/systemd/journald.conf.d/00-limits.conf
[Journal]
Storage=persistent
SystemMaxUse=300M
SystemKeepFree=2G
SystemMaxFileSize=50M
EOF
systemctl restart systemd-journald

# ==============================================================================
# Phase 6.2：4 平台统一告警（含 P2-2 换行净化）、SSH 登录告警与 debsums
# ==============================================================================
info "=== Phase 6.2：配置统一离机告警与入侵检测 ==="
KEEP_EXISTING_WEBHOOK=0
WEBHOOK_ENV_BACKUP=""
WEBHOOK_ENV_PENDING_COMMIT=0
if [[ -s /etc/alert-webhook.env ]]; then
  EXISTING_WEBHOOK_URL="$(bash -c 'source /etc/alert-webhook.env 2>/dev/null || true; printf "%s" "${WEBHOOK_URL:-}"' 2>/dev/null || true)"
  if [[ "$EXISTING_WEBHOOK_URL" =~ ^https?://[^[:space:]]+$ ]]; then
    info "检测到已存在有效的 /etc/alert-webhook.env 配置（已隐藏 URL 内容）。"
    set +e
    pause_confirm "是否保留现有告警配置？（选 Y 保留，选 N 重新录入）"
    keep_rc=$?
    set -e
    if [[ "$keep_rc" -eq 2 ]]; then
      exit 2
    elif [[ "$keep_rc" -eq 0 ]]; then
      KEEP_EXISTING_WEBHOOK=1
      ok "已保留现有 /etc/alert-webhook.env 配置。"
    else
      WEBHOOK_ENV_BACKUP="/run/alert-webhook.env.pre-hardening"
      (umask 077; cp -a /etc/alert-webhook.env "$WEBHOOK_ENV_BACKUP")
    fi
  else
    warn "检测到现有 /etc/alert-webhook.env 中的 Webhook URL 为空或格式无效，将重新引导配置。"
    WEBHOOK_ENV_BACKUP="/run/alert-webhook.env.pre-hardening"
    (umask 077; cp -a /etc/alert-webhook.env "$WEBHOOK_ENV_BACKUP")
  fi
fi

if [[ "$KEEP_EXISTING_WEBHOOK" -eq 0 ]]; then
  while true; do
    if ! read -r -p "请选择告警平台 [ntfy / telegram / gotify / bark]: " WEBHOOK_MODE; then
      echo "" >&2
      err "交互读取告警平台遇到 EOF，已中止。"
      exit 2
    fi
    case "$WEBHOOK_MODE" in
      ntfy|telegram|gotify|bark) break ;;
      *) warn "无效选项，请输入 ntfy、telegram、gotify 或 bark。" ;;
    esac
  done

  while true; do
    if ! read -r -s -p "请粘贴私有 Webhook URL（隐藏回显，必须以 https:// 或 http:// 开头）: " WEBHOOK_URL; then
      echo "" >&2
      err "交互读取 Webhook URL 遇到 EOF，已中止。"
      exit 2
    fi
    echo ""
    if [[ "$WEBHOOK_URL" =~ ^https?://[^[:space:]]+$ ]]; then
      break
    fi
    warn "Webhook URL 不能为空且必须以 https:// 或 http:// 开头（不含空格），请重新输入。"
  done

  TELEGRAM_CHAT_ID=""
  if [[ "$WEBHOOK_MODE" == "telegram" ]]; then
    while true; do
      if ! read -r -p "请输入 TELEGRAM_CHAT_ID: " TELEGRAM_CHAT_ID; then
        echo "" >&2
        err "交互读取 TELEGRAM_CHAT_ID 遇到 EOF，已中止。"
        exit 2
      fi
      [[ -n "$TELEGRAM_CHAT_ID" ]] && break
      warn "TELEGRAM_CHAT_ID 不能为空，请重新输入。"
    done
  fi

  WEBHOOK_ENV_PENDING_COMMIT=1
  (
    umask 077
    printf 'WEBHOOK_MODE=%q\nWEBHOOK_URL=%q\nTELEGRAM_CHAT_ID=%q\n' \
      "$WEBHOOK_MODE" "$WEBHOOK_URL" "$TELEGRAM_CHAT_ID" > /etc/alert-webhook.env.tmp
    mv -f /etc/alert-webhook.env.tmp /etc/alert-webhook.env
  )
fi

cat <<'EOF' > /usr/local/sbin/vps-notify.sh
#!/usr/bin/env bash
set -euo pipefail
source /etc/alert-webhook.env

TITLE="${1:-VPS Alert}"
TITLE="${TITLE//[$'\r\n']/ }"
MSG="${2:-No detail provided}"
MODE="${WEBHOOK_MODE:-ntfy}"

ESC_URL="${WEBHOOK_URL//[$'\r\n']/}"
ESC_URL="${ESC_URL//\\/\\\\}"
ESC_URL="${ESC_URL//\"/\\\"}"

case "$MODE" in
  ntfy)
    # 注意：ntfy Title 请求头需使用纯 ASCII 字符
    printf 'url = "%s"\n' "$ESC_URL" | \
      /usr/bin/curl -fsSg --max-time 15 --config - -X POST \
        -H "Content-Type: text/plain; charset=utf-8" \
        -H "Title: ${TITLE}" \
        --data-raw "$MSG" >/dev/null
    ;;
  telegram)
    PAYLOAD="$(/usr/bin/jq -nc --arg cid "${TELEGRAM_CHAT_ID:?TELEGRAM_CHAT_ID missing}" --arg txt "[${TITLE}] ${MSG}" '{chat_id: $cid, text: $txt}')"
    printf 'url = "%s"\n' "$ESC_URL" | \
      /usr/bin/curl -fsSg --max-time 15 --config - -X POST \
        -H "Content-Type: application/json" \
        --data-raw "$PAYLOAD" >/dev/null
    ;;
  gotify)
    PAYLOAD="$(/usr/bin/jq -nc --arg t "$TITLE" --arg m "$MSG" '{title: $t, message: $m, priority: 8}')"
    printf 'url = "%s"\n' "$ESC_URL" | \
      /usr/bin/curl -fsSg --max-time 15 --config - -X POST \
        -H "Content-Type: application/json" \
        --data-raw "$PAYLOAD" >/dev/null
    ;;
  bark)
    PAYLOAD="$(/usr/bin/jq -nc --arg t "$TITLE" --arg b "$MSG" '{title: $t, body: $b}')"
    printf 'url = "%s"\n' "$ESC_URL" | \
      /usr/bin/curl -fsSg --max-time 15 --config - -X POST \
        -H "Content-Type: application/json" \
        --data-raw "$PAYLOAD" >/dev/null
    ;;
  *)
    echo "ERROR: Unsupported WEBHOOK_MODE=${MODE}" >&2
    exit 2
    ;;
esac
EOF
chmod 0700 /usr/local/sbin/vps-notify.sh

info "发送告警通道自检推送..."
if ! /usr/local/sbin/vps-notify.sh "VPS Self-Test on $(hostname)" "Alert pipeline verified at $(date -u +%FT%TZ)"; then
  if [[ -n "$WEBHOOK_ENV_BACKUP" && -f "$WEBHOOK_ENV_BACKUP" ]]; then
    warn "新 Webhook 自检推送失败，正在恢复原有 /etc/alert-webhook.env..."
    (umask 077; cp -a "$WEBHOOK_ENV_BACKUP" /etc/alert-webhook.env)
    rm -f "$WEBHOOK_ENV_BACKUP" 2>/dev/null || true
    WEBHOOK_ENV_BACKUP=""
  fi
  WEBHOOK_ENV_PENDING_COMMIT=0
  err "告警通道自检推送失败，请检查网络连通性或 Webhook URL。"
  exit 1
fi
WEBHOOK_ENV_PENDING_COMMIT=0
if [[ -n "$WEBHOOK_ENV_BACKUP" ]]; then
  rm -f "$WEBHOOK_ENV_BACKUP" 2>/dev/null || true
  WEBHOOK_ENV_BACKUP=""
fi
pause_confirm "手机/客户端是否已实收到自检推送？" || warn "请稍后检查 /etc/alert-webhook.env 配置。"

cat <<'EOF' > /etc/systemd/system/notify-failure@.service
[Unit]
Description=Failure Notification for %i
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vps-notify.sh "VPS Service Failure on %H" "systemd unit %i entered failed state."
EOF

cat <<'EOF' > /usr/local/sbin/ssh-login-notify.sh
#!/usr/bin/env bash
set -euo pipefail
[ "${PAM_TYPE:-}" = "open_session" ] || exit 0
MSG="user=${PAM_USER:-unknown} from=${PAM_RHOST:-local} tty=${PAM_TTY:-unknown} at=$(date -u +%FT%TZ)"
/usr/bin/systemd-run --no-block --quiet --collect \
  /usr/local/sbin/vps-notify.sh "SSH Login on $(hostname)" "$MSG" >/dev/null 2>&1 || true
exit 0
EOF
chmod 0700 /usr/local/sbin/ssh-login-notify.sh

if ! grep -q 'ssh-login-notify.sh' /etc/pam.d/sshd; then
  echo 'session optional pam_exec.so /usr/local/sbin/ssh-login-notify.sh' >> /etc/pam.d/sshd
fi

cat <<'EOF' > /etc/systemd/system/debsums-check.service
[Unit]
Description=Daily Debian Package Integrity Check
OnFailure=notify-failure@%n.service
[Service]
Type=oneshot
ExecStart=/usr/bin/debsums -s
EOF

cat <<'EOF' > /etc/systemd/system/debsums-check.timer
[Unit]
Description=Run debsums check daily at 03:30 UTC
[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=10m
Persistent=true
[Install]
WantedBy=timers.target
EOF

# ==============================================================================
# Phase 6.3：Restic 加密备份脚本与定时器
# ==============================================================================
info "=== Phase 6.3：配置 Restic 加密备份 ==="
install -d -m 0700 /etc/restic

cat <<'EOF' > /usr/local/sbin/vps-backup.sh
#!/usr/bin/env bash
set -euo pipefail
umask 077

set -a
source /etc/restic/env
set +a

# 1. 数据库一致性导出前置钩子（未来部署带数据库容器时在此添加）
# sqlite3 /srv/data/app/db.sqlite3 ".backup '/srv/backups/app-db.sqlite3'"

# 2. 强制断言 dockerd 在线并解析 userns-remap 下的真实 volumes 路径
DOCKER_ROOT="$(docker info -f '{{.DockerRootDir}}')"
if [ -z "$DOCKER_ROOT" ] || [ ! -d "${DOCKER_ROOT}/volumes" ]; then
  echo "ERROR: Docker volumes dir (${DOCKER_ROOT:-empty}/volumes) unavailable! Aborting backup." >&2
  exit 1
fi

BACKUP_PATHS=(/etc /srv/compose /srv/data /srv/backups "${DOCKER_ROOT}/volumes")
/usr/bin/restic backup --one-file-system --exclude-caches "${BACKUP_PATHS[@]}"
EOF
chmod 0700 /usr/local/sbin/vps-backup.sh

cat <<'EOF' > /etc/systemd/system/restic-backup.service
[Unit]
Description=Restic Encrypted Backup to Google Drive
After=network-online.target docker.service
Wants=network-online.target docker.service
OnFailure=notify-failure@%n.service
[Service]
Type=oneshot
CacheDirectory=restic
CacheDirectoryMode=0700
Environment=XDG_CACHE_HOME=/var/cache/restic
ExecStart=/usr/local/sbin/vps-backup.sh
NoNewPrivileges=yes
PrivateTmp=yes
EOF

cat <<'EOF' > /etc/systemd/system/restic-backup.timer
[Unit]
Description=Daily Restic Backup at 02:00 UTC
[Timer]
OnCalendar=*-*-* 02:00:00
RandomizedDelaySec=15m
Persistent=true
[Install]
WantedBy=timers.target
EOF

cat <<'EOF' > /etc/systemd/system/restic-check.service
[Unit]
Description=Weekly Restic Repository Integrity Check
After=network-online.target
Wants=network-online.target
OnFailure=notify-failure@%n.service
[Service]
Type=oneshot
CacheDirectory=restic
CacheDirectoryMode=0700
Environment=XDG_CACHE_HOME=/var/cache/restic
EnvironmentFile=/etc/restic/env
ExecStart=/usr/bin/restic check --read-data-subset=5%
NoNewPrivileges=yes
PrivateTmp=yes
EOF

cat <<'EOF' > /etc/systemd/system/restic-check.timer
[Unit]
Description=Weekly Restic Check on Sunday at 03:00 UTC
[Timer]
OnCalendar=Sun *-*-* 03:00:00
Persistent=true
[Install]
WantedBy=timers.target
EOF

if [[ -f /etc/restic/env ]]; then
  info "检测到 /etc/restic/env 已存在，保留现有仓库配置（如需更改请手工编辑）。"
else
  (
    umask 077
    cat <<'EOF' > /etc/restic/env
RESTIC_REPOSITORY="rclone:gdrive_bak:vps-restic-repo"
RESTIC_PASSWORD_FILE="/etc/restic/pass"
RCLONE_CONFIG="/etc/restic/rclone.conf"
EOF
  )
fi

# [v3.2.0 A2] 主密码已由 preflight 强校验预置，严禁在脚本内生成或明文打印主密码

if [[ -f /etc/restic/rclone.conf ]]; then
  chown root:root /etc/restic/rclone.conf && chmod 0600 /etc/restic/rclone.conf
  if [[ -f /etc/restic/pass ]] && safe_timeout 20 bash -c 'set -a && source /etc/restic/env && restic cat config' >/dev/null 2>&1; then
    ok "检测到远端 Restic 仓库已初始化，跳过 restic init。"
  else
    set +e
    pause_confirm "检测到 /etc/restic/rclone.conf，是否现在执行首次 restic init？"
    restic_init_rc=$?
    set -e
    if [[ "$restic_init_rc" -eq 2 ]]; then
      exit 2
    elif [[ "$restic_init_rc" -eq 0 ]]; then
      bash -c 'set -a && source /etc/restic/env && restic init'
      ok "Restic 远端仓库初始化成功"
    fi
  fi
else
  warn "尚未上传 /etc/restic/rclone.conf。稍后上传并锁定 0600 权限后，手动执行："
  echo "    sudo bash -c 'set -a && source /etc/restic/env && restic init'"
fi

systemctl daemon-reload
systemctl enable --now debsums-check.timer restic-backup.timer restic-check.timer
}

run_phase() {
  local p="$1"
  if ! should_run_phase "$p"; then
    info "[SKIP] 阶段 ${p} 已完成（哨兵存在），自动跳过。"
    return 0
  fi
  CURRENT_PHASE="$p"
  if [[ -e "${DONE_DIR}/${p}" ]]; then
    if ! rm -f "${DONE_DIR}/${p}"; then
      err "无法删除阶段 ${p} 的旧哨兵文件 ${DONE_DIR}/${p}，fail-closed 中止以防状态不一致。"
      return 1
    fi
  fi
  info ">>> 开始执行阶段: ${p}"
  "$p"
  (umask 077; date -u +%FT%TZ > "${DONE_DIR}/${p}")
  ok "<<< 阶段完成并已记录哨兵: ${p}"
}

preflight

for p in "${PHASES[@]}"; do
  run_phase "$p"
done

CURRENT_PHASE="completed"
RUN_OUTCOME="COMPLETED"
ok "阶段 2 全部配置完成！请执行 sudo reboot，重启后运行 sudo ./03_vps_verify.sh 终审验收。"
