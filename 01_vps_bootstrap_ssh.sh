#!/usr/bin/env bash
# ==============================================================================
# 01_vps_bootstrap_ssh.sh (v3.3.2 - Vendor 1 核验补丁版)
# Debian 13 "Trixie" (x86_64) 安全加固 - 阶段 1 (Phase 0 + Phase 1)
#
# v3.0 核心升级（基于实机测试与两轮独立盲审）：
#   1. [P1-1] 10 分钟 ssh-rollback.timer 提前至 disable/mask ssh.socket 与
#      主机密钥重建之前挂载，并在 Gate 2 前刷新计时，覆盖全链路防自锁窗口。
#   2. [P0-1/P1-2] AllowUsers 真实落地过渡期机制：检测到其他 sudo 账户时，可选择
#      在过渡期暂时放行，待 Gate 2 验证新通道通过后再自动收紧为仅 ADMIN_USER，
#      并引导移除旧账户 sudo 权限与锁定密码。
#   3. [P2-1] 修复 set -o pipefail 下 systemctl list-unit-files | head -n 40
#      可能触发 SIGPIPE (141) 的隐患，改用 sed -n '1,40p'。
#   4. 保留 v2.7 全部加固项：可选原子重建主机密钥、OpenSSH 10.0+ 抗量子 KEX、
#      Debian 13 adduser --comment 适配、sudoers 99-hardening、pam_wheel.so。
#
# 用法：以 root 身份在全新 VPS 上交互式执行：
#       chmod +x 01_vps_bootstrap_ssh.sh && ./01_vps_bootstrap_ssh.sh
# ==============================================================================
set -Eeuo pipefail
umask 022
export SYSTEMD_PAGER=""
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a

SCRIPT_VERSION="v3.3.2"
STARTED_UTC="$(date -u +%FT%TZ)"
RUN_LOG_BASE="${VPS_HARDEN_LOG_BASE:-/var/log/vps-hardening}"
RUN_DIR=""
EVENTS_LOG=""
SUMMARY_FILE=""
RUN_OUTCOME="FAILED"
CAUGHT_SIGNAL="NONE"

init_run_logging() {
  if [[ "${EUID}" -eq 0 ]] || [[ -n "${VPS_HARDEN_LOG_BASE:-}" ]]; then
    local ts
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    RUN_DIR="${RUN_LOG_BASE}/01-${ts}-pid$$"
    if ! install -d -m 0700 "$RUN_LOG_BASE" "$RUN_DIR" 2>/dev/null || [[ ! -w "$RUN_DIR" ]]; then
      printf "\033[1;33m[WARN]\033[0m 无法创建持久化日志目录 %s，尝试降级至 /run...\n" "$RUN_DIR" >&2
      RUN_DIR="/run/vps-hardening-01-${ts}-pid$$"
      if ! install -d -m 0700 "$RUN_DIR" 2>/dev/null || [[ ! -w "$RUN_DIR" ]]; then
        printf "\033[0;31m[ERROR]\033[0m 无法创建任何可写运行日志目录，fail-closed 中止。\n" >&2
        exit 1
      fi
      printf "\033[1;33m[WARN]\033[0m 本次运行日志已降级至临时目录 %s，持久化软链 %s/latest-01 未更新。\n" "$RUN_DIR" "$RUN_LOG_BASE" >&2
    else
      ln -sfn "$RUN_DIR" "${RUN_LOG_BASE}/latest-01" 2>/dev/null || true
    fi
    EVENTS_LOG="${RUN_DIR}/events.log"
    SUMMARY_FILE="${RUN_DIR}/summary.env"
    (umask 077; : > "$EVENTS_LOG")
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

on_signal_01() {
  CAUGHT_SIGNAL="$1"
  RUN_OUTCOME="SIGNALED"
  warn "收到中断信号 SIG${CAUGHT_SIGNAL}，正在退出..."
  exit "$2"
}

on_exit_01() {
  local rc=$?
  trap - ERR
  set +e
  if [[ "$CAUGHT_SIGNAL" != "NONE" ]]; then
    RUN_OUTCOME="SIGNALED"
  elif [[ "$rc" -eq 0 && "$RUN_OUTCOME" != "COMPLETED" && "$RUN_OUTCOME" != "CANCELLED" ]]; then
    RUN_OUTCOME="COMPLETED"
  elif [[ "$rc" -ne 0 && "$RUN_OUTCOME" != "SIGNALED" ]]; then
    RUN_OUTCOME="FAILED"
  fi
  if [[ -n "${SUMMARY_FILE:-}" ]]; then
    (
      umask 077
      {
        printf 'SCRIPT_VERSION=%q\n' "$SCRIPT_VERSION"
        printf 'SCRIPT_NAME=%q\n' "01_vps_bootstrap_ssh.sh"
        printf 'RUN_DIR=%q\n' "$RUN_DIR"
        printf 'STARTED_UTC=%q\n' "$STARTED_UTC"
        printf 'ENDED_UTC=%q\n' "$(date -u +%FT%TZ)"
        printf 'OUTCOME=%q\n' "$RUN_OUTCOME"
        printf 'EXIT_CODE=%q\n' "$rc"
        printf 'SIGNAL=%q\n' "$CAUGHT_SIGNAL"
      } > "$SUMMARY_FILE"
    ) 2>/dev/null || true
  fi
  echo "01_OUTCOME=${RUN_OUTCOME} 01_RC=${rc}"
  [[ -n "${RUN_DIR:-}" ]] && echo "01_LOG_DIR=${RUN_DIR}"
  return "$rc"
}

trap 'err "脚本在第 ${LINENO} 行异常退出（命令: ${BASH_COMMAND}）。"' ERR
trap 'on_signal_01 INT 130' INT
trap 'on_signal_01 TERM 143' TERM
trap on_exit_01 EXIT
init_run_logging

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

require_enter() {
  local prompt="${1:-完成后按 Enter 继续...}"
  read -r -p "$prompt" _
}

arm_ssh_rollback() {
  local backup_dir="$1"
  systemctl stop ssh-rollback.timer 2>/dev/null || true
  systemctl reset-failed ssh-rollback.timer ssh-rollback.service 2>/dev/null || true
  systemd-run --unit=ssh-rollback --on-active=10min "${backup_dir}/rollback.sh" >/dev/null
}

# 0. 前置环境校验
if [[ "${EUID}" -ne 0 ]]; then
  err "请以 root 身份运行阶段 1 脚本。"
  exit 1
fi

ARCH="$(uname -m)"
if [[ "$ARCH" != "x86_64" ]]; then
  warn "当前架构为 ${ARCH}，本脚本针对 x86_64 设计。"
  pause_confirm "确认仍要继续？" || exit 1
fi

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  info "检测到系统：${PRETTY_NAME:-unknown}"
  if [[ "${VERSION_CODENAME:-}" != "trixie" ]]; then
    warn "当前系统代号为 ${VERSION_CODENAME:-unknown}，并非 Debian 13 (trixie)。"
    pause_confirm "确认仍要继续？" || exit 1
  fi
fi

if [[ -f /etc/ssh/sshd_config.d/00-hardening.conf ]]; then
  warn "检测到 /etc/ssh/sshd_config.d/00-hardening.conf 已存在，本主机似乎已执行过阶段 1 加固。"
  warn "重复运行将重新引导账户/SSH 配置并覆盖既有加固 drop-in。"
  confirm_guard "确认仍要重复执行阶段 1 脚本？"
fi

warn "防锁死铁律："
warn "  1) 执行前请实测云商网页 VNC / 串行控制台可正常登录；"
warn "  2) 确认你的生产 SSH 客户端支持混合后量子 KEX（mlkem768x25519-sha256）："
warn "     注意 Windows 自带 OpenSSH 9.5p2 不支持！请改用 Win32-OpenSSH 10.4+ / Git OpenSSH 10.3+。"
confirm_guard "已确认带外 VNC 可用且客户端满足要求？"

# ==============================================================================
# Phase 0：交房盘点、云代理收紧、冻结 cloud-init 与 UTC 时区
# ==============================================================================
info "=== Phase 0.1：交房资产与隐蔽后门盘点 ==="
echo "--- UID 0 账户 ---"
awk -F: '$3 == 0 {print $1}' /etc/passwd
echo "--- 现有 sudo 组成员 ---"
getent group sudo || true
echo "--- /etc/ld.so.preload ---"
cat /etc/ld.so.preload 2>/dev/null || echo "OK: no /etc/ld.so.preload"
echo "--- 监听端口 ---"
ss -tlnup
echo "--- 现有定时任务与 SSH drop-in ---"
ls -la /etc/cron.d/ /var/spool/cron/crontabs/ /etc/ssh/sshd_config.d/ 2>/dev/null || true
echo "--- 已启用的系统服务（请留意云商代理如 aliyun-assist/tat_agent/droplet-agent） ---"
systemctl list-unit-files --type=service --state=enabled --no-pager | sed -n '1,40p'
require_enter "请人工核查上述交房盘点输出，确认无异常后按 Enter 继续..."

info "=== Phase 0.2：处理 qemu-guest-agent ==="
if dpkg -s qemu-guest-agent >/dev/null 2>&1; then
  warn "检测到已安装 qemu-guest-agent。"
  echo "  1) 彻底卸载 qemu-guest-agent（推荐，无需宿主机在线快照冻结时）"
  echo "  2) 保留但封堵 guest-exec 与 guest-file-* RPC"
  echo "  3) 暂不处理"
  read -r -p "请选择 [1/2/3] (默认 2): " qga_choice
  case "${qga_choice:-2}" in
    1)
      apt-get purge -y qemu-guest-agent
      ok "已卸载 qemu-guest-agent"
      ;;
    2)
      install -d -m 0755 /etc/qemu
      cat <<'EOF' > /etc/qemu/qemu-ga.conf
[general]
block-rpcs=guest-exec,guest-exec-status,guest-file-open,guest-file-read,guest-file-write,guest-file-close
EOF
      systemctl restart qemu-guest-agent 2>/dev/null || true
      ok "已收紧 /etc/qemu/qemu-ga.conf"
      ;;
    *)
      info "跳过 qemu-guest-agent 处理"
      ;;
  esac
else
  ok "未安装 qemu-guest-agent"
fi

info "=== Phase 0.3：重置 root 逃生密码（仅用于网页 VNC 应急，请同步存入离线 Vaultwarden） ==="
if pause_confirm "现在重置 root 密码？"; then
  passwd root
fi

info "=== Phase 0.4：冻结 cloud-init 并统一 UTC 时区 ==="
mkdir -p /etc/cloud
touch /etc/cloud/cloud-init.disabled
timedatectl set-timezone UTC
timedatectl | grep -E 'Time zone|Universal time' || true
ok "cloud-init 已冻结，时区已设为 UTC"

# ==============================================================================
# Phase 1.1：系统全量升级与基础包安装
# ==============================================================================
info "=== Phase 1.1：更新系统并安装基础安全工具 ==="
RUNNING_KERNEL="$(uname -r)"
apt-get update && apt-get full-upgrade -y
apt-get install -y sudo curl jq ca-certificates gnupg nftables \
  unbound dns-root-data dnsutils chrony systemd-zram-generator \
  unattended-upgrades needrestart ssh-audit logrotate restic rclone debsums e2fsprogs
ok "基础软件包安装完成"

# ==============================================================================
# Phase 1.2：创建普通管理员账户并部署 SSH 公钥
# ==============================================================================
info "=== Phase 1.2：创建非通用普通管理员账户 ==="
while true; do
  read -r -p "请输入管理员用户名（避开 admin/debian/user，如 opsadmin）: " ADMIN_USER
  if [[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{1,31}$ ]] && [[ "$ADMIN_USER" != "root" && "$ADMIN_USER" != "admin" && "$ADMIN_USER" != "debian" && "$ADMIN_USER" != "user" ]]; then
    break
  fi
  warn "用户名不合规或为常见默认名，请重新输入。"
done

if id "$ADMIN_USER" >/dev/null 2>&1; then
  info "用户 ${ADMIN_USER} 已存在。"
else
  adduser --comment "" "$ADMIN_USER"
fi

ADMIN_GROUPS="$(id -nG "$ADMIN_USER" | tr ' ' '\n')"
if ! grep -qx 'sudo' <<< "$ADMIN_GROUPS"; then
  usermod -aG sudo "$ADMIN_USER"
fi
ok "已确认 ${ADMIN_USER} 属于 sudo 组"

sudo -i -u "$ADMIN_USER" bash -c 'mkdir -p -m 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys'

echo "请粘贴本地生成的 SSH 公钥（例如 ~/.ssh/id_ed25519_vps.pub 的完整一行内容）："
read -r SSH_PUBKEY
if [[ ! "$SSH_PUBKEY" =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ssh-rsa)[[:space:]]+ ]]; then
  err "公钥格式无效，须以 ssh-ed25519 / sk-ssh-ed25519@openssh.com / ssh-rsa 开头。"
  exit 1
fi

AUTH_KEYS="/home/${ADMIN_USER}/.ssh/authorized_keys"
if ! grep -qxF "$SSH_PUBKEY" "$AUTH_KEYS"; then
  printf '%s\n' "$SSH_PUBKEY" >> "$AUTH_KEYS"
fi
chown "${ADMIN_USER}:${ADMIN_USER}" "$AUTH_KEYS"
chmod 600 "$AUTH_KEYS"
ok "已为 ${ADMIN_USER} 部署 SSH 公钥"

warn "【验收闸门 1】请保持当前终端不关，用你的生产 SSH 客户端另开新终端执行："
echo "    ssh ${ADMIN_USER}@<VPS_IP>"
echo "    sudo id   # 必须返回 uid=0(root)"
pause_confirm "已在新终端验证 ${ADMIN_USER} 公钥登录与 sudo 成功？" || { err "请先排查登录问题后再继续！"; exit 1; }

if [[ -e /root/.ssh/authorized_keys ]]; then
  if pause_confirm "是否清理 /root/.ssh/authorized_keys？"; then
    rm -f /root/.ssh/authorized_keys
    ok "已清理 /root/.ssh/authorized_keys"
  fi
fi

if id debian >/dev/null 2>&1 && [[ "$ADMIN_USER" != "debian" ]]; then
  if pause_confirm "检测到默认云账户 debian，是否连同主目录及 90-cloud-init-users 一并删除？"; then
    userdel -r debian || true
    rm -f /etc/sudoers.d/90-cloud-init-users
    ok "已清理默认云账户 debian"
  fi
fi

# 盘点除 ADMIN_USER 外的其他 sudo 组用户（如预装 ops 账户），决定 AllowUsers 过渡策略
OTHER_SUDO_USERS="$(getent group sudo | awk -F: '{print $4}' | tr ',' '\n' | grep -v "^${ADMIN_USER}$" | grep -v '^$' || true)"
ALLOW_USERS_LIST="$ADMIN_USER"
NEED_TIGHTEN_ALLOWUSERS=0
if [[ -n "$OTHER_SUDO_USERS" ]]; then
  OTHER_SUDO_CSV="${OTHER_SUDO_USERS//$'\n'/, }"
  OTHER_SUDO_SPACE="${OTHER_SUDO_USERS//$'\n'/ }"
  warn "检测到 sudo 组还存在以下旧管理账户：${OTHER_SUDO_CSV}"
  if pause_confirm "是否在 SSH 硬化过渡期 AllowUsers 中暂时保留这些旧账户（待 Gate 2 验证新通道后再自动收紧）？"; then
    ALLOW_USERS_LIST="${ADMIN_USER} ${OTHER_SUDO_SPACE}"
    NEED_TIGHTEN_ALLOWUSERS=1
    info "过渡期 AllowUsers 将临时设为：${ALLOW_USERS_LIST}"
  else
    info "AllowUsers 将直接锁定为仅 ${ADMIN_USER}"
  fi
fi

# ==============================================================================
# Phase 1.3：sudoers (99-hardening)、日志轮转与 pam_wheel.so 封锁 su
# ==============================================================================
info "=== Phase 1.3：配置 sudoers 99-hardening 与 pam_wheel.so ==="
NOPASSWD_FOUND="$(grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v '^#' || true)"
if [[ -n "$NOPASSWD_FOUND" ]]; then
  warn "发现 NOPASSWD 残留，请事后核查清理！"
else
  ok "未发现 NOPASSWD 残留"
fi

TMP_SUDOERS="$(mktemp)"
cat <<'EOF' > "$TMP_SUDOERS"
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=5
Defaults !visiblepw
Defaults env_reset
EOF

if visudo -cf "$TMP_SUDOERS"; then
  install -o root -g root -m 0440 "$TMP_SUDOERS" /etc/sudoers.d/99-hardening
else
  rm -f "$TMP_SUDOERS"
  err "sudoers 语法检查失败，已中止！"
  exit 1
fi
rm -f "$TMP_SUDOERS"
visudo -c

cat <<'EOF' > /etc/logrotate.d/sudo
/var/log/sudo.log {
    weekly
    rotate 4
    compress
    delaycompress
    missingok
    notifempty
    maxsize 20M
    create 0600 root root
}
EOF
chmod 0644 /etc/logrotate.d/sudo && chown root:root /etc/logrotate.d/sudo
touch /var/log/sudo.log && chmod 0600 /var/log/sudo.log && chown root:root /var/log/sudo.log

groupadd -f wheel
if ! grep -Eq '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' /etc/pam.d/su; then
  sed -i -E 's/^#[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]*$/auth       required   pam_wheel.so use_uid group=wheel/' /etc/pam.d/su
fi
grep "pam_wheel" /etc/pam.d/su || true
ok "sudoers 与 pam_wheel.so 配置完成"

# ==============================================================================
# Phase 1.4：OpenSSH 10.0+ 抗量子硬化（全链路 10 分钟自动回滚保护）
# ==============================================================================
info "=== Phase 1.4：OpenSSH 10.0+ 硬化（全链路 10 分钟自动回滚保险） ==="

# 1. 备份当前 SSH 配置与主机密钥，生成一键回滚脚本
SSH_BACKUP_DIR="/root/.ssh-hardening-backup"
rm -rf "$SSH_BACKUP_DIR"
install -d -m 0700 "$SSH_BACKUP_DIR/sshd_config.d" "$SSH_BACKUP_DIR/host_keys"
cp -a /etc/ssh/sshd_config.d/. "$SSH_BACKUP_DIR/sshd_config.d/" 2>/dev/null || true
cp -a /etc/ssh/ssh_host_* "$SSH_BACKUP_DIR/host_keys/" 2>/dev/null || true
SOCKET_WAS_ENABLED="no"
systemctl is-enabled --quiet ssh.socket 2>/dev/null && SOCKET_WAS_ENABLED="yes"

cat <<EOF > "$SSH_BACKUP_DIR/rollback.sh"
#!/usr/bin/env bash
set -euo pipefail
rm -f /etc/ssh/sshd_config.d/00-hardening.conf
cp -a "${SSH_BACKUP_DIR}/sshd_config.d/." /etc/ssh/sshd_config.d/ 2>/dev/null || true
cp -a "${SSH_BACKUP_DIR}/host_keys/." /etc/ssh/ 2>/dev/null || true
if [[ "${SOCKET_WAS_ENABLED}" == "yes" ]]; then
  systemctl unmask ssh.socket 2>/dev/null || true
  systemctl enable --now ssh.socket 2>/dev/null || true
fi
systemctl restart ssh.service 2>/dev/null || true
EOF
chmod 0700 "$SSH_BACKUP_DIR/rollback.sh"

# 2. [v3.0 P1-1] 在改动 ssh.socket 与主机密钥之前即挂载 10 分钟自动回滚定时器
arm_ssh_rollback "$SSH_BACKUP_DIR"
ok "已提前挂载 10 分钟 SSH 自动回滚定时器（覆盖 ssh.socket 切换与密钥操作）"

# 3. 切换为常驻 ssh.service
systemctl disable --now ssh.socket 2>/dev/null || true
systemctl mask ssh.socket 2>/dev/null || true
systemctl enable --now ssh.service

# 4. 主机密钥重建改为可选项（原子替换，避免中途失败无密钥）
if pause_confirm "是否重建 SSH 主机密钥（全新 VPS 出厂已有独立密钥；选 Y 后本地/NyaTerm 需重新确认新指纹）？"; then
  TMP_KEYS="$(mktemp -d)"
  ssh-keygen -t ed25519 -f "${TMP_KEYS}/ssh_host_ed25519_key" -N "" -q
  ssh-keygen -t rsa -b 4096 -f "${TMP_KEYS}/ssh_host_rsa_key" -N "" -q
  rm -f /etc/ssh/ssh_host_*
  mv "${TMP_KEYS}"/ssh_host_* /etc/ssh/
  rmdir "$TMP_KEYS"
  chmod 0600 /etc/ssh/ssh_host_*_key
  chmod 0644 /etc/ssh/ssh_host_*_key.pub
  ok "已原子重建 ED25519 + RSA-4096 主机密钥"
else
  [[ -f /etc/ssh/ssh_host_ed25519_key ]] || ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" -q
  [[ -f /etc/ssh/ssh_host_rsa_key ]]     || ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N "" -q
  ok "已保留现有 SSH 主机密钥"
fi

echo "--- 当前主机密钥指纹（供本地客户端核对） ---"
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub

awk '$5 >= 3071' /etc/ssh/moduli > /etc/ssh/moduli.safe
chmod 0644 /etc/ssh/moduli.safe
test -s /etc/ssh/moduli.safe && mv /etc/ssh/moduli.safe /etc/ssh/moduli

# 5. 刷新 10 分钟回滚定时器（确保 Gate 2 拥有完整 10 分钟窗口），写入并重载新配置
arm_ssh_rollback "$SSH_BACKUP_DIR"

cat <<EOF > /etc/ssh/sshd_config.d/00-hardening.conf
# 1. 认证与访问控制
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthenticationMethods publickey
GSSAPIAuthentication no
AllowUsers ${ALLOW_USERS_LIST}
MaxAuthTries 3
LoginGraceTime 45
UsePAM yes

# 2. 攻击面收敛
AllowTcpForwarding local
PermitOpen 127.0.0.1:*
PermitListen none
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
PermitUserEnvironment no
HostbasedAuthentication no
IgnoreRhosts yes
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE

# 3. 现代主机密钥与严格抗降级混合后量子 KEX（Debian 13 OpenSSH 10.0+）
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
RequiredRSASize 3072
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
HostKeyAlgorithms sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256
PubkeyAcceptedAlgorithms sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256
CASignatureAlgorithms sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256

# 4. 原生认证前防爆破惩罚（豁免回环，适配文档 2 隧道）
PerSourcePenalties authfail:10s noauth:2s grace-exceeded:30s min:15s max:5m overflow:permissive
PerSourceNetBlockSize 32:64
PerSourcePenaltyExemptList 127.0.0.0/8
EOF
chmod 0644 /etc/ssh/sshd_config.d/00-hardening.conf
chown root:root /etc/ssh/sshd_config.d/00-hardening.conf

if ! sshd -t; then
  err "sshd -t 语法预检失败，立即执行回滚！"
  systemctl stop ssh-rollback.timer 2>/dev/null || true
  "$SSH_BACKUP_DIR/rollback.sh"
  exit 1
fi

SSHD_EFFECTIVE="$(sshd -T)"
grep -qx 'permitrootlogin no' <<< "$SSHD_EFFECTIVE"
grep -qx 'passwordauthentication no' <<< "$SSHD_EFFECTIVE"
grep -q '^kexalgorithms mlkem768x25519-sha256' <<< "$SSHD_EFFECTIVE"

systemctl reload ssh
systemctl is-active --quiet ssh.service
LISTEN_22="$(ss -ltnp)"
if ! grep -q ':22 ' <<< "$LISTEN_22"; then
  err "重载后 22 端口未监听，立即执行回滚！"
  systemctl stop ssh-rollback.timer 2>/dev/null || true
  "$SSH_BACKUP_DIR/rollback.sh"
  exit 1
fi
ok "sshd 已重载且 22 端口监听正常（10 分钟自动回滚定时器运行中）"

warn "【验收闸门 2】请保持当前终端不关，用你的生产客户端（Win32-OpenSSH 10.4+ / Git SSH 10.3+ / NyaTerm）另开新终端测试："
echo "    (如重建了主机密钥，请先 ssh-keygen -R <VPS_IP> 或在 NyaTerm 中更新指纹)"
echo "    ssh -v ${ADMIN_USER}@<VPS_IP> 2>&1 | grep -i 'kex: algorithm'   # 预期: mlkem768x25519-sha256"
echo "    ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password ${ADMIN_USER}@<VPS_IP>  # 预期: Permission denied"

if pause_confirm "新终端 ${ADMIN_USER} PQC 公钥登录与 sudo 均已验证成功？选 Y 将拆除自动回滚定时器" 300; then
  systemctl stop ssh-rollback.timer 2>/dev/null || true
  ok "SSH 硬化已通过 Gate 2，自动回滚定时器已拆除"
else
  warn "未确认成功或等待超时，立即回滚 SSH 配置至安全状态..."
  systemctl stop ssh-rollback.timer 2>/dev/null || true
  "$SSH_BACKUP_DIR/rollback.sh"
  err "已自动回滚 SSH 配置，请排查客户端兼容性（特别是 Windows 自带 OpenSSH 9.5p2 缺 PQ KEX）后再试。"
  exit 1
fi

# 6. [v3.1] 先收紧过渡期 AllowUsers 并校验重载，确认无误后再清理回滚备份
if [[ "$NEED_TIGHTEN_ALLOWUSERS" -eq 1 ]]; then
  info "=== 收紧过渡期 AllowUsers 为仅 ${ADMIN_USER} ==="
  sed -i -E "s/^AllowUsers .*/AllowUsers ${ADMIN_USER}/" /etc/ssh/sshd_config.d/00-hardening.conf
  chmod 0644 /etc/ssh/sshd_config.d/00-hardening.conf
  if ! (sshd -t && systemctl reload ssh); then
    err "收紧 AllowUsers 后 sshd 校验或重载失败，立即回滚至备份状态！"
    "$SSH_BACKUP_DIR/rollback.sh"
    exit 1
  fi
  ok "AllowUsers 已收紧为仅 ${ADMIN_USER} 并重载 sshd"
fi
rm -rf "$SSH_BACKUP_DIR"
ok "SSH 配置已最终固化，临时回滚备份目录已清理"

if [[ -n "$OTHER_SUDO_USERS" ]]; then
  mapfile -t LEGACY_USERS_ARR <<< "$OTHER_SUDO_USERS"
  LEGACY_CLEANUP_FAILED=0
  for legacy_user in "${LEGACY_USERS_ARR[@]}"; do
    [[ -z "$legacy_user" ]] && continue
    if ! id "$legacy_user" >/dev/null 2>&1; then
      warn "旧管理账户 ${legacy_user} 已不存在，跳过清理。"
      continue
    fi
    confirm_rc=0
    pause_confirm "是否将旧管理账户 ${legacy_user} 移出 sudo 组并锁定其登录密码？" || confirm_rc=$?
    if (( confirm_rc == 2 )); then
      err "旧管理账户 ${legacy_user} 清理确认读取失败（EOF/非交互终端），禁止静默跳过！"
      LEGACY_CLEANUP_FAILED=1
      continue
    elif (( confirm_rc != 0 )); then
      warn "已按用户选择保留旧管理账户 ${legacy_user}（未移出 sudo 组，未锁定密码）。"
      continue
    fi

    if ! gpasswd -d "$legacy_user" sudo; then
      err "将旧管理账户 ${legacy_user} 移出 sudo 组失败！"
      LEGACY_CLEANUP_FAILED=1
      continue
    fi
    if ! passwd -l "$legacy_user"; then
      err "锁定旧管理账户 ${legacy_user} 登录密码失败！"
      LEGACY_CLEANUP_FAILED=1
      continue
    fi

    # 清理后强制自检：sudo 组不含旧账户且 passwd -S 状态为 L
    POST_SUDO_MEMBERS="$(getent group sudo | awk -F: '{print $4}' | tr ',' '\n')"
    if grep -qx "$legacy_user" <<< "$POST_SUDO_MEMBERS"; then
      err "自检失败：${legacy_user} 仍存在于 sudo 组中！"
      LEGACY_CLEANUP_FAILED=1
      continue
    fi
    POST_PASSWD_STATUS="$(passwd -S "$legacy_user" | awk '{print $2}')"
    if [[ "$POST_PASSWD_STATUS" != "L" ]]; then
      err "自检失败：${legacy_user} 的 passwd -S 状态为 ${POST_PASSWD_STATUS:-unknown}（预期 L）！"
      LEGACY_CLEANUP_FAILED=1
      continue
    fi
    ok "已将 ${legacy_user} 移出 sudo 组并锁定密码（自检通过：sudo 组已移除，passwd -S=${POST_PASSWD_STATUS}）"
  done
  if (( LEGACY_CLEANUP_FAILED != 0 )); then
    err "旧管理账户清理未完全通过，阶段 1 判定失败（请核查上方报错）。"
    exit 1
  fi
fi

LATEST_KERNEL="$(find /boot -maxdepth 1 -name 'vmlinuz-*' -printf '%f\n' | sort -V | tail -n 1 | sed 's/^vmlinuz-//')"
if [[ -n "$LATEST_KERNEL" && "$LATEST_KERNEL" != "$RUNNING_KERNEL" ]]; then
  warn "检测到内核已更新（运行中: ${RUNNING_KERNEL} -> 最新: ${LATEST_KERNEL}）。"
  warn "请立即执行 reboot，重启后以 ${ADMIN_USER} 登录运行 sudo ./02_vps_harden_stack.sh！"
else
  ok "阶段 1 全部完成！请使用 ${ADMIN_USER} 登录并运行：sudo ./02_vps_harden_stack.sh"
fi
RUN_OUTCOME="COMPLETED"
