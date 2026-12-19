# Changelog — Debian 13 VPS Hardening System

## v4.3.3 (Final Hardened Baseline)

基于 v4.3.2 双审计流（`v4.3.2-manual-test-audit-20261219.md` 与 `audit_report_v4.3.2.md`）的轻量收口补丁（零架构变更、零 High/P0/P1）：

- **N-01（极简云镜像 AppArmor 依赖闭环）**：`plugins/00_system_base.sh` 显式安装 `apparmor` 并在 `verify` 中核验 `aa-status` 与 `apparmor_parser`，消除禁用 `APT::Install-Recommends` 时触发 `required` 级终审阻断的风险。
- **N-02（root 公钥清理与验收单点闭环）**：将 `root-authorized-keys-present` 验收检查统一归口至实际执行清理的 `plugins/02_openssh_pq.sh`（支持 `--only 02_openssh_pq --force` 自愈），清理前遍历 `AllowUsers` 全部成员校验非空公钥；并补齐 `PermitOpen` 运行时断言。
- **N-03（KSPP 预检顺序与 `ipv6.disable=1` 兼容）**：将 `/proc/sys/kernel/unprivileged_userns_clone` 检查移至 `20_kspp_sysctl.sh` `cmd_apply()` 第一行（落盘前失败退出，不残留无效配置）；内核禁用 IPv6（`/proc/sys/net/ipv6` 不存在）时优雅跳过 4 个 `net.ipv6.*` 键。
- **N-04 ~ N-08 & P2-2/P2-4**：`commands/bundle.sh` 补齐 `EUID` 门禁、临时文件 `RETURN` 清理 `trap` 与 `SSH_AUDIT_RATE_NOTE` 口径说明；`sanitize_stream()` 补齐 ANSI-C 转义单引号 `$'...\''` 与私有 CSI 序列；`resolve_dot_upstreams()` 增加端口 `1..65535` 与 IPv4 `0..255` 数值边界校验；`01_admin_sudo` 交互设密增加 3 次重试容错；`40_alert_webhook` 校验 `600:root:root` 与脚本 `700:root:root`；`10_nftables` 与 `20_chrony_nts` 补齐 `chain output`/`fd00:ec2::254` 与 `ptbtime2.ptb.de`/无引号 `DAEMON_OPTS` 校验。
- **测试套件（5 模块 / 167 断言）**：新增 N-01..N-08 回归验证。

## v4.3.2 (Dual-Audit Hardened Baseline Candidate)

基于 v4.3.1 本地实机离线审计（`v4.3.1-manual-test-audit-20261219.md`）与云端动态红队审计（`antigravity_audit_report.md`）的双审闭环修复：

### 高危缺陷修复（High / 双报告命中）
- **F-01（`bundle --out` 目录权限保护）**：`commands/bundle.sh` 仅在目标目录不存在时执行 `install -d -m 0700`，杜绝将既有目录（如 `/tmp` `1777`）篡改为 `0700`；终端下载提示改为推荐 `sudo install -m 0600 -o <admin> <archive> /home/<admin>/`。
- **F-02（Docker 单主键原子 GPG 验签）**：`plugins/30_docker_engine.sh` 新增 `verify_single_gpg_key()`，在受 `EXIT` trap 清理的临时文件中严格断言 `^pub:` 数量等于 `1` 且唯一主键指纹匹配后再原子落盘，彻底阻断多公钥拼接（Keyring Bundle）绕过。
- **F-03（DoT 上游同步校验与契约统一）**：将 `resolve_dot_upstreams()` 下沉至 `lib/common.sh` 供 `commands/netcheck.sh` 与 `plugins/20_unbound_dot.sh` 共用；`20_unbound_dot.sh` 改用同步命令替换捕获，消除 `<(...)` 进程替换吞没 `exit 1` 导致写入空 `forward-zone` 的问题。
- **F-04（既有无密码云账户防锁死与延迟删 root 公钥）**：`plugins/01_admin_sudo.sh` 复用既有账户时通过 `passwd -S` 校验可用口令并在移除 `90-cloud-init-users` 前强制设密，同时兼容无 `/dev/tty` 场景；将清理 `/root/.ssh/authorized_keys` 延后至 `plugins/02_openssh_pq.sh` Gate 2 人工确认“新 SSH + sudo 均成功”之后。
- **F-07 / P2-5（`system_posture` 升级为 `required` 与 AppArmor 强校验）**：`commands/verify.sh` 将 `system_posture` 提升为 `required`，额外 `UID 0` 账号与非空 `/etc/ld.so.preload` 判 `FAIL`，AppArmor 非 `enabled` 判 `DEGRADED`；`plugins/30_docker_engine.sh` 的 `verify` 同步校验 `apparmor` 生效。

### 中低危缺陷与验证深度增强
- **F-05 / P3-1（OpenSSH 双栈回环豁免与 `ssh-audit` 输出清洗）**：`02_openssh_pq.sh` 补齐 `PerSourcePenaltyExemptList 127.0.0.0/8,::1/128` 与 `PermitOpen 127.0.0.1:* [::1]:*`；`commands/bundle.sh` 显式探测 `127.0.0.1` 并清洗 `SSH_AUDIT_VERSION` 前导 `# `。
- **F-06 / F-09（脱敏补漏与无控制终端回退）**：`lib/common.sh` 的 `sanitize_stream()` 新增单引号/`$'...'` 键值及 `ntfy.sh`/`api.day.app` URL 脱敏；`tty_read()` 改为 `{ true </dev/tty >/dev/tty; } 2>/dev/null` 探测，解决无控制终端下 `/dev/tty: No such device or address` 问题。
- **F-08 / P2-6（`10_nftables` 原子落盘、即时回滚与完整留证）**：先写临时文件通过 `nft -c -f` 后原子安装；Gate 3 未确认立即回滚内核规则并停用定时器；`verify` 校验 `ssh_ratelimit_v4/v6` 与出口阻断规则并取消 40 行截断。
- **F-10（`20_chrony_nts` 安全写法）**：`dig +short AAAA` 严格过滤合法 IPv6 字面量并通过位置参数传给 `bash -c`；`-4` 检查限定 `^DAEMON_OPTS=` 非注释行。
- **P2-1 / F-13（`30_unattended_upgrades` 彻底去 Restic 耦合与监控修正）**：移除 `harden-reboot-guard.sh` 中的 Restic 残留引用；`check-apt-upgrade.sh` 改为 `-mmin +2880`（精确 >48h）、仅检查最近一次 `Starting unattended upgrades script` 之后的日志，并统一交由 `OnFailure` 单次告警。
- **P2-7 / P2-8 / F-11 / F-12 / F-14 / F-15 / F-16**：`40_alert_webhook` 严格断言 HTTP `^2[0-9][0-9]$` 且复用 env 时强制 `0600 root:root`；`20_unbound_dot` 前置 `unbound-helper root_trust_anchor_update`；`20_kspp_sysctl` 扩展至全量 36 项校验并提示官方 Debian 13 内核要求；`30_docker_engine` 全量校验 `docker` 组零非 root 成员；`verify` 增加 root 门禁并补齐终端 `opt` 的 `not_applied` 计数；`verify`/`apply --only` 在建目录前预检匹配数防污染 `latest-*`。
- **测试套件（5 模块 / 166 断言）**：补全 F-01/F-02/F-03/F-06/F-07/F-09/F-11/F-12/P2-1/P2-7/P2-8/P3-1 回归断言，并清理无效的 `SKIP_NET_PREFLIGHT=1`。

## v4.3.1 (Baseline Archive)

### 架构边界收敛（备份解耦）
- 从本加固仓库移除 `plugins/40_restic_backup.sh`、`04_nas_backup_ops.sh`、`tests/05_restic_preflight_a10.sh`、`lib/common.sh` 中的 `probe_restic_repo()`/`RESTIC_PROBE_LAST_ERR`，以及 `plugins/00_system_base.sh` 中的 `restic`/`rclone` 基础包依赖；本仓库收敛为 **12 个加固插件**（8 `required` + 4 `optional`）。

### v4.3.0 实机审计闭环修复与交互增强
- 修复 `commands/bundle.sh` 调用未定义 `cmd_verify`（`rc=127`）与 `VERIFY_STRICT_RC=2` 归类问题；补全非 `--skip-deep` `bundle` 集成测试、`sanitize_stream()` 纯 ASCII 归一化、`20_chrony_nts` 时钟质量闸门、`20_unbound_dot` 上游留证、`40_alert_webhook` HTTP 状态捕获与操作员 `y/n` 实收确认、`apply` 批次计数口径与文档同步。

## v4.3.0
- 修复 `status` 父目录 `0700` 穿透误显全 `PENDING`；新增 `bundle` 深度审计判定表、`ssh-audit` 单轮采集与退出码分类、容器 DNS 诊断、`20_unbound_dot` 非预存完整回滚、`verify --strict` 同步回写 detail 头部、`bundle` 双排除 `*.tar.xz`/`*.tar` 与 URL 查询参数脱敏。

## v4.2.0
- 将 6 个无优先级 CLI 子命令拆分为 `commands/{apply,verify,bundle,netcheck,status,list}.sh`，`harden.sh` 收敛为 `<= 200` 行薄总控；新增 `harden.sh bundle`；对齐 SOP v2.6 空 `wheel` 组、IPv6 `/64` 限速与 `system_posture` 检查。

## v4.1.0 — v4.0.0
- 初始插件化重构（`harden.sh` + 离散插件 + 纯 ASCII 运行时 + 独立 `verify` 子系统 + `netcheck` + 代理透传 + 低峰强制自动重启 + 随包非破坏性测试套件）。
