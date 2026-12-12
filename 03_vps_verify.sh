#!/usr/bin/env bash
# ==============================================================================
# 03_vps_verify.sh (v3.1.1 - R-1/R-2 审查修复版)
# Debian 13 "Trixie" (x86_64) 安全加固 - Phase 7 重启后 10 项持久化终审验收
#
# v3.0 说明：
#   1. 与 v3.0 阶段 1/2 基线对齐，补充 registry-1.docker.io 解析验证。
#   2. 延续 v2.7 全部防误报机制：零管道 grep -q (杜绝 SIGPIPE 141)、
#      Unbound/Docker 开机预热重试、分离镜像拉取与容器 DNS 测试、
#      sudo 组审计、公网监听自动断言、Chrony 深度核验及 --strict 模式。
#
# 用法：sudo ./03_vps_verify.sh [--strict]
# ==============================================================================
set -Eeuo pipefail
export SYSTEMD_PAGER=""

STRICT_MODE=0
[[ "${1:-}" == "--strict" ]] && STRICT_MODE=1

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
PASS_CNT=0; FAIL_CNT=0; WARN_CNT=0

pass() { PASS_CNT=$((PASS_CNT + 1)); printf "${GREEN}[PASS]${NC} %s\n" "$*"; }
fail() { FAIL_CNT=$((FAIL_CNT + 1)); printf "${RED}[FAIL]${NC} %s\n" "$*"; }
warn() { WARN_CNT=$((WARN_CNT + 1)); printf "${YELLOW}[WARN]${NC} %s\n" "$*"; }
head_sec() { printf "\n${CYAN}=== %s ===${NC}\n" "$*"; }

wait_for() {
  local desc="$1" max_try="$2" interval="$3"
  shift 3
  local i
  for (( i = 1; i <= max_try; i++ )); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep "$interval"
  done
  warn "等待 ${desc} 就绪超时（${max_try} 次重试）"
  return 1
}

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 sudo 运行：sudo ./03_vps_verify.sh [--strict]" >&2
  exit 1
fi

printf "${CYAN}系统启动时长：${NC}%s\n" "$(uptime -p 2>/dev/null || uptime)"

# 01 信任根与清场
head_sec "01. 信任根与清场"
[[ ! -s /etc/ld.so.preload ]] && pass "无 /etc/ld.so.preload 预载钩子" || fail "存在 /etc/ld.so.preload"
UID0="$(awk -F: '$3==0{print $1}' /etc/passwd | tr '\n' ' ' | xargs)"
[[ "$UID0" == "root" ]] && pass "UID 0 仅 root" || fail "发现异常 UID 0 账户: ${UID0}"
SUDO_MEMBERS="$(getent group sudo | awk -F: '{print $4}')"
if [[ -n "$SUDO_MEMBERS" ]]; then
  SUDO_CNT="$(tr ',' '\n' <<< "$SUDO_MEMBERS" | grep -cv '^$' || true)"
  if [[ "$SUDO_CNT" -eq 1 ]]; then
    pass "sudo 组仅 1 名管理员: ${SUDO_MEMBERS}"
  else
    warn "sudo 组存在多名成员 (${SUDO_MEMBERS})，请确认无多余历史账户"
  fi
else
  warn "sudo 组为空，请确认管理员提权路径"
fi
[[ ! -e /root/.ssh/authorized_keys ]] && pass "无 /root/.ssh/authorized_keys 残留" || warn "仍存在 /root/.ssh/authorized_keys"
[[ -f /etc/cloud/cloud-init.disabled ]] && pass "cloud-init 已冻结" || fail "未找到 /etc/cloud/cloud-init.disabled"
TZ_OUT="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
[[ "$TZ_OUT" == "UTC" || "$TZ_OUT" == "Etc/UTC" ]] && pass "时区为 ${TZ_OUT}" || fail "时区非 UTC: ${TZ_OUT}"

# 02 sudo 与 su 限制
head_sec "02. sudo 与 su 限制"
visudo -c >/dev/null 2>&1 && pass "visudo 语法校验通过" || fail "visudo 语法报错"
NOPASSWD_HITS="$(grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v '^#' || true)"
[[ -z "$NOPASSWD_HITS" ]] && pass "零 NOPASSWD 残留" || warn "存在 NOPASSWD 配置，请人工核查"
[[ -f /etc/sudoers.d/99-hardening ]] && pass "99-hardening 存在" || fail "缺少 /etc/sudoers.d/99-hardening"
SUDO_PERM="$(stat -c '%a' /var/log/sudo.log 2>/dev/null || echo 'missing')"
[[ "$SUDO_PERM" == "600" ]] && pass "/var/log/sudo.log 权限为 0600" || fail "/var/log/sudo.log 权限异常: ${SUDO_PERM}"
LR_PERM="$(stat -c '%a' /etc/logrotate.d/sudo 2>/dev/null || echo 'missing')"
if [[ "$LR_PERM" =~ ^[0-7]{3,4}$ ]] && (( (8#${LR_PERM} & 8#022) == 0 )); then
  pass "/etc/logrotate.d/sudo 权限安全 (${LR_PERM}，无组/其他写权限)"
else
  fail "/etc/logrotate.d/sudo 权限异常（logrotate 将拒载）: ${LR_PERM}"
fi
SSHD_CONF_PERM="$(stat -c '%a' /etc/ssh/sshd_config.d/00-hardening.conf 2>/dev/null || echo 'missing')"
if [[ "$SSHD_CONF_PERM" =~ ^[0-7]{3,4}$ ]] && (( (8#${SSHD_CONF_PERM} & 8#022) == 0 )); then
  pass "/etc/ssh/sshd_config.d/00-hardening.conf 权限安全 (${SSHD_CONF_PERM}，无组/其他写权限)"
else
  fail "00-hardening.conf 权限异常: ${SSHD_CONF_PERM}"
fi
WHEEL_CNT="$(grep -Ec '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' /etc/pam.d/su || true)"
[[ "$WHEEL_CNT" -eq 1 ]] && pass "/etc/pam.d/su pam_wheel.so 仅 1 行生效" || fail "pam_wheel.so 生效行数异常: ${WHEEL_CNT}"

# 03 OpenSSH 抗量子基线
head_sec "03. OpenSSH 抗量子基线"
SSHD_T="$(sshd -T)"
grep -qx 'permitrootlogin no' <<< "$SSHD_T" && pass "PermitRootLogin no" || fail "PermitRootLogin 未禁用"
grep -qx 'passwordauthentication no' <<< "$SSHD_T" && pass "PasswordAuthentication no" || fail "PasswordAuthentication 未禁用"
grep -q '^kexalgorithms mlkem768x25519-sha256' <<< "$SSHD_T" && pass "已启用混合后量子 KEX" || fail "KexAlgorithms 非预期"
if command -v ssh-audit >/dev/null 2>&1; then
  if ssh-audit -l fail localhost >/dev/null 2>&1; then
    pass "ssh-audit localhost 无红色失败项"
  else
    warn "ssh-audit localhost 返回非 0，请人工运行 ssh-audit localhost 复核"
  fi
fi

# 04 公网监听面与防火墙
head_sec "04. 公网监听面与防火墙"
HOST_FW_RULES="$(nft list table inet host_fw 2>/dev/null || true)"
grep -q 'policy drop;' <<< "$HOST_FW_RULES" && pass "nftables host_fw input policy drop 生效" || fail "host_fw 防火墙未生效"
nft -c -f /etc/nftables.rollback.conf >/dev/null 2>&1 && pass "nftables.rollback.conf 语法通过" || fail "nftables.rollback.conf 语法错误"

NON_LOCAL_LISTEN="$(ss -tulpnH | awk '$5 !~ /^(127\.0\.0\.|\[::1\]|172\.17\.0\.1|172\.18\.)/ {print $1, $5, $7}')"
UNEXPECTED_LISTEN="$(grep -Ev '(sshd|chronyd|dhclient|dhcpcd)' <<< "$NON_LOCAL_LISTEN" || true)"
if [[ -z "$UNEXPECTED_LISTEN" ]]; then
  pass "公网地址无非预期监听服务"
else
  warn "检测到非预期公网监听端口，请人工核查："
  printf '%s\n' "$UNEXPECTED_LISTEN"
fi

# 05 内核、AppArmor 与 zram
head_sec "05. 内核、AppArmor 与 zram"
[[ "$(sysctl -n net.ipv4.tcp_congestion_control)" == "bbr" ]] && pass "BBR 已启用" || fail "BBR 未启用"
[[ "$(sysctl -n kernel.kptr_restrict)" == "2" ]] && pass "kernel.kptr_restrict=2" || fail "kptr_restrict 异常"
[[ "$(sysctl -n kernel.unprivileged_bpf_disabled)" == "1" ]] && pass "unprivileged_bpf_disabled=1" || fail "unprivileged_bpf_disabled 异常"
[[ "$(sysctl -n kernel.unprivileged_userns_clone)" == "0" ]] && pass "unprivileged_userns_clone=0" || fail "unprivileged_userns_clone 异常"
if command -v aa-status >/dev/null 2>&1 && aa-status --enabled 2>/dev/null; then
  pass "AppArmor 已启用"
else
  warn "AppArmor 未启用或未安装 apparmor-utils"
fi
NON_ZRAM_SWAP="$(swapon --show=NAME --noheadings | grep -v '^/dev/zram' || true)"
ZRAM_SWAP="$(swapon --show=NAME --noheadings | grep '^/dev/zram' || true)"
[[ -n "$ZRAM_SWAP" && -z "$NON_ZRAM_SWAP" ]] && pass "重启后仅存 /dev/zram0，无磁盘 Swap 复活" || fail "Swap 状态异常（zram=${ZRAM_SWAP:-none}, disk=${NON_ZRAM_SWAP:-none}）"

# 06 加密 DNS 锁死与容器真解析
head_sec "06. 加密 DNS 锁死与容器真解析"
LSATTR_OUT="$(lsattr /etc/resolv.conf 2>/dev/null | awk '{print $1}' || true)"
grep -q 'i' <<< "$LSATTR_OUT" && pass "/etc/resolv.conf 含不可变属性 (i)" || fail "/etc/resolv.conf 未加锁"

wait_for "Unbound DNSSEC 就绪" 6 3 bash -c "dig @127.0.0.1 example.com +dnssec +time=4 | grep -q 'flags:.* ad'" || true
DIG_OK="$(dig @127.0.0.1 example.com +dnssec +time=5 2>/dev/null || true)"
grep -q 'flags:.* ad' <<< "$DIG_OK" && pass "DNSSEC 正常域名返回 AD 标志" || fail "DNSSEC 正常解析异常"

DIG_BAD="$(dig @127.0.0.1 dnssec-failed.org +time=5 2>/dev/null || true)"
grep -q 'status: SERVFAIL' <<< "$DIG_BAD" && pass "DNSSEC 坏签名正确返回 SERVFAIL" || fail "dnssec-failed.org 未拦截"

DIG_REG="$(dig @127.0.0.1 registry-1.docker.io +short +time=5 2>/dev/null || true)"
[[ -n "$DIG_REG" ]] && pass "registry-1.docker.io 解析正常" || fail "registry-1.docker.io 解析失败"

wait_for "Docker daemon 就绪" 6 2 docker info || true
if ! docker image inspect alpine >/dev/null 2>&1; then
  docker pull alpine >/dev/null 2>&1 || warn "拉取 alpine 镜像失败，后续容器 DNS 测试可能受影响"
fi

if docker image inspect alpine >/dev/null 2>&1; then
  docker run --rm --pull=never alpine nslookup example.com >/dev/null 2>&1 \
    && pass "Docker 默认网桥 (docker0) 容器 DNS 解析成功" \
    || fail "docker0 容器 DNS 解析失败"

  docker network create dns-verify-net >/dev/null 2>&1 || true
  if docker run --rm --pull=never --network dns-verify-net alpine nslookup example.com >/dev/null 2>&1; then
    pass "Docker 自定义网桥 (br-*) 容器跨桥 DNS 解析成功"
  else
    fail "Docker 自定义网桥 (br-*) 容器 DNS 解析失败"
  fi
  docker network rm dns-verify-net >/dev/null 2>&1 || true
else
  fail "alpine 镜像不可用，无法执行容器 DNS 实测"
fi

# 07 Chrony NTS 授时
head_sec "07. Chrony NTS 授时"
HOSTS_CONTENT="$(cat /etc/hosts)"
if grep -q 'time.cloudflare.com' <<< "$HOSTS_CONTENT" && grep -q 'ptbtime1.ptb.de' <<< "$HOSTS_CONTENT"; then
  pass "/etc/hosts 含双独立 NTS 引导源"
else
  fail "/etc/hosts 缺少引导源"
fi

AUTHDATA_OUT="$(chronyc -N authdata 2>/dev/null || true)"
NTS_OK_CNT="$(awk '$2 == "NTS" && $3 != "0" {c++} END {print c+0}' <<< "$AUTHDATA_OUT")"
if (( NTS_OK_CNT >= 2 )); then
  pass "Chrony 已完成 ${NTS_OK_CNT} 条 NTS 源密钥协商"
else
  fail "Chrony 有效 NTS 认证源不足（仅 ${NTS_OK_CNT} 条），请检查 chronyc -N authdata"
fi

TRACKING_OUT="$(chronyc tracking 2>/dev/null || true)"
SOURCES_OUT="$(chronyc sources 2>/dev/null || true)"
if grep -q '^\^\*' <<< "$SOURCES_OUT" && ! grep -qi 'Not synchronised' <<< "$TRACKING_OUT"; then
  STRATUM_LINE="$(grep -m1 '^Stratum' <<< "$TRACKING_OUT" | xargs || true)"
  pass "Chrony 已锁定主授时源 (${STRATUM_LINE})"
else
  warn "Chrony 当前未锁定同步（Not synchronised），附诊断摘要："
  grep -E '^(Reference ID|Stratum|Leap status)' <<< "$TRACKING_OUT" || true
  printf '%s\n' "$SOURCES_OUT"
fi

# 08 Docker 隔离与目录树
head_sec "08. Docker 隔离与目录树"
DOCKER_SEC="$(docker info -f '{{.SecurityOptions}}' 2>/dev/null || true)"
grep -q 'userns' <<< "$DOCKER_SEC" && pass "Docker userns-remap 已生效" || fail "Docker userns-remap 未生效"
for d in /srv/compose /srv/data /srv/backups; do
  PERM="$(stat -c '%a' "$d" 2>/dev/null || echo 'missing')"
  [[ "$PERM" == "750" ]] && pass "${d} 权限 0750" || fail "${d} 权限异常: ${PERM}"
done
if [[ -n "${SUDO_USER:-}" ]]; then
  USER_GROUPS="$(id -nG "$SUDO_USER" | tr ' ' '\n')"
  if grep -qx 'docker' <<< "$USER_GROUPS"; then
    fail "管理用户 ${SUDO_USER} 不应加入 docker 组！"
  else
    pass "管理用户 ${SUDO_USER} 未加入 docker 组"
  fi
fi

# 09 补丁、基线完整性与告警
head_sec "09. 补丁、基线完整性与告警"
unattended-upgrade --dry-run >/dev/null 2>&1 && pass "unattended-upgrade --dry-run 通过" || fail "unattended-upgrade --dry-run 报错"
if DEBSUMS_OUT="$(debsums -s 2>&1)"; then
  [[ -z "$DEBSUMS_OUT" ]] && pass "debsums -s 零输出且返回码 0" || warn "debsums -s 有输出: ${DEBSUMS_OUT}"
else
  fail "debsums -s 校验失败: ${DEBSUMS_OUT}"
fi
for t in debsums-check.timer restic-backup.timer restic-check.timer apt-daily-upgrade.timer; do
  systemctl is-active --quiet "$t" && pass "定时器活跃: ${t}" || fail "定时器未运行: ${t}"
done

# 10 加密备份实测（可选）
head_sec "10. 加密备份状态"
if [[ -f /etc/restic/rclone.conf && -f /etc/restic/pass ]]; then
  read -r -p "是否立即触发一次 restic-backup.service 实测备份？[y/N]: " run_bak
  if [[ "${run_bak,,}" == "y" || "${run_bak,,}" == "yes" ]]; then
    if systemctl start restic-backup.service; then
      pass "restic-backup.service 实测执行成功"
    else
      fail "restic-backup.service 实测失败，请查 journalctl -u restic-backup.service"
    fi
  else
    warn "已跳过 restic-backup.service 实时触发"
  fi
else
  warn "尚未部署 /etc/restic/rclone.conf 或 /etc/restic/pass，跳过备份实测"
fi

printf "\n==============================================\n"
printf "终审汇总：${GREEN}PASS=${PASS_CNT}${NC} | ${YELLOW}WARN=${WARN_CNT}${NC} | ${RED}FAIL=${FAIL_CNT}${NC}\n"
printf "==============================================\n"

if (( FAIL_CNT > 0 )); then
  exit 1
fi
if (( STRICT_MODE == 1 && WARN_CNT > 0 )); then
  exit 2
fi
exit 0
