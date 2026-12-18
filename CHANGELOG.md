# Changelog — Debian 13 VPS Hardening System

## v4.3.1 (Baseline Archive)

### 架构边界收敛（备份解耦）
- **备份体系独立分仓**：从本加固仓库移除 `plugins/40_restic_backup.sh`、`04_nas_backup_ops.sh`、`tests/05_restic_preflight_a10.sh`、`lib/common.sh` 中的 `probe_restic_repo()`/`RESTIC_PROBE_LAST_ERR`，以及 `plugins/00_system_base.sh` 中的 `restic`/`rclone` 基础包依赖；本仓库收敛为 **12 个加固插件**（8 `required` + 4 `optional`）。

### v4.3.0 实机审计闭环修复与交互增强
- **P1-1（`bundle` 调用未定义 `cmd_verify` 导致 `rc=127`）**：`commands/bundle.sh` 显式加载 `${COMMAND_DIR}/verify.sh` 并将 `verify --strict` 脱敏输出保存至 `${deep_dir}/00_verify_strict.txt`；同时将 `VERIFY_STRICT_RC=2` 正确归类为 `DEEP_AUDIT_OVERALL=DEGRADED`（而非误判为 `FAIL`）。
- **P1-2（补齐非 `--skip-deep` `bundle` 集成测试）**：`tests/06_v410_regressions.sh` 新增完整 `bundle` 集成测试，覆盖 `PASS (rc=0)`、`DEGRADED (rc=2 / --allow-degraded rc=0)`、`FAIL (rc=1)`、`00_verify_strict.txt` 及纯 ASCII `01_ssh_audit.txt`；`tests/01_static_and_contract.sh` 新增 `commands/bundle.sh` 跨模块加载静态校验。
- **P2-1（日志纯 ASCII 归一化与 `ssh-audit` 版本行清洗）**：`lib/common.sh` 的 `sanitize_stream()` 将 UTF-8 `→` 归一化为 `->` 并剥离 `\r` 与非 ASCII 字节；`commands/bundle.sh` 清洗 `ssh-audit --version` 输出并消除 ANSI 转义符与多余 `unknown` 行。
- **P2-2（`20_chrony_nts` 时钟同步质量闸门）**：`cmd_verify()` 新增可用同步源数（`^*`/`^+` 且 `Reach != 0`，阈值 `>= 2`）、`Leap status == Normal`、`Root dispersion < 2.0s`、`Skew < 100 ppm` 校验，未收敛时降级为 `DEGRADED` 并附带 `chronyc sourcestats` 证据。
- **P2-3（`20_unbound_dot` DoT 上游配置留证）**：`cmd_apply()` 显式日志记录 `dot_upstreams` 与 `do-not-query-localhost`；`cmd_verify()` 在 `details/20_unbound_dot.txt` 写入 `UNBOUND_FORWARD_ADDRS` 与 `UNBOUND_DO_NOT_QUERY_LOCALHOST`。
- **P2-5 + 告警端到端实收确认（`40_alert_webhook`）**：`vps-notify.sh` 通过 `curl -o /dev/null -w '%{http_code}\n'` 捕获并记录 HTTP 状态码；收到 HTTP 2xx 后强制经 `tty_confirm` 由操作员 `y/n` 确认终端设备已实际收到告警（可通过 `HARDEN_WEBHOOK_ASSUME_RECEIVED=1` 显式跳过），未确认则 fail-closed 并回滚/删除未提交的 `/etc/alert-webhook.env`。
- **P2-6 / P2-7**：`commands/apply.sh` 的 `summary.env` 新增 `TOTAL_PLUGINS`、`PLANNED_COUNT`、`FILTERED_OUT_COUNT`；同步更新 `README.md` 与 `docs/ARCHITECTURE.md`（补全 `bundle` 判定表、`*.tar` 排除说明与 `<= 200` 行红线表述）。

## v4.3.0

### 手动实测与离线审计闭环修复
- **修复 `status` 父目录 `0700` 穿透导致误显全 `PENDING`**：`commands/status.sh` 向上检查 `STATE_DIR` 的各级现存父目录（如 `/var/lib/vps-hardening`）的读/执行权限，非 root 无权穿透时直接 fail-closed 报错并提示 `sudo ./harden.sh status`，不再静默输出全部 `PENDING`。
- **P1-1（`bundle` 深度审计总体判定与退出码）**：新增 `DEEP_AUDIT_OVERALL=PASS|DEGRADED|FAIL|SKIPPED` 与 `BUNDLE_EXIT_CODE`（`PASS/SKIPPED -> 0`、`DEGRADED -> 2`、传 `--allow-degraded` 时 `DEGRADED -> 0`、`FAIL -> 1`），且任何结论下均照常完成 `.tar.xz` 打包输出路径与 SHA-256；判定表同步固化至 `docs/ARCHITECTURE.md`。
- **P1-2（`ssh-audit` 单轮完整采集与退出码分类）**：移除丢弃 stdout 的第二轮调用，改为单轮完整采集 `ssh-audit -n localhost` 并记录 `ssh-audit --version` 与精确退出码，映射为 `PASS(0)/WARN(2)/FAIL(3)/CONNECTION_ERROR(1)/UNKNOWN`；遇 `rc=1` 自动等待 2s 重试一次并保留两轮完整输出。
- **P1-3（容器 DNS 拉取诊断与准确代理提示）**：保留 `docker pull alpine` 的 stderr 与耗时至 `03_docker_dns.txt`，修正误导性提示为 `docker.service` systemd drop-in 代理、预拉取 `alpine` 或 `HARDEN_BUNDLE_OFFLINE=1`。
- **P2-1（`20_unbound_dot` 非预存场景完整回滚与 `dig` 诊断）**：失败时删除新建的 `00-hardening.conf` 与 `limits.conf` 并 `systemctl disable --now unbound`；探针失败时输出脱敏 `dig` 响应与本次启动后的 `journalctl`。
- **P2-2 / P2-3（Restic 配置校验与 apply 摘要口径）**：`validate_rclone_conf` 预检目标 `[<remote>]` INI section；`probe_restic_repo` 独立区分 `rc=13`（本地/rclone 配置错误）；`apply` 的 `summary.env` 新增 `SUMMARY_SCOPE=RUN_ONLY`、`OPTIONAL_FAILED_PLUGINS`、`NOT_RUN_COUNT`。
- **P2-4 / P2-5 / R-2**：`verify --strict` 升级 `NOT_APPLIED -> FAIL` 时同步回写 `details/<id>.txt` 头部并在 `summary.env` 记录 `EXIT_CODE`；`bundle` 同时排除 `*.tar.xz` 与 `*.tar`；`sanitize_stream()` 新增 URL 敏感查询参数脱敏。

## v4.2.0

### 架构精简：薄总控 + 无序 `commands/` 子命令目录
- 将原 `harden.sh` 中 6 个无执行优先级的 CLI 子命令拆分为独立模块 `commands/{apply,verify,bundle,netcheck,status,list}.sh` 按需加载，`harden.sh` 重新收敛为 `<= 200` 行薄总控分发入口，与按数字批次排序的 `plugins/<NN>_*.sh` 职责彻底解耦。
- `tests/01_static_and_contract.sh` 新增薄总控行数红线（`<= 200` 行）与 `commands/` 无数字前缀契约断言。

### New Agent-Oriented Capability
- **`harden.sh bundle`**: Runs fresh `verify --strict` plus heavy deep-audit checks (`ssh-audit`, `debsums -s`, container-to-host Unbound DNS via `alpine nslookup`, and full sanitized host posture snapshot) into `${LOG_BASE}/deep-audit-<UTC>-pid<PID>/` (symlinked as `latest-deep-audit`), packs `$LOG_BASE` into `.tar.xz`, and prints `BUNDLE_COMPLETE=1`, `BUNDLE_PATH`, and `BUNDLE_SHA256`.

### SOP v2.6 Security Baseline Parity
- **Empty `wheel` Group & Root Key Cleanup (`plugins/01_admin_sudo.sh`)**: Restored original SOP v2.6 invariant keeping `wheel` group empty and removing residual `/root/.ssh/authorized_keys` once `admin_user`'s key is verified present.
- **IPv6 `/64` SSH Rate Limit (`plugins/10_nftables.sh`)**: Restored `ip6 saddr & ffff:ffff:ffff:ffff::` `/64` prefix aggregation and `update ... counter drop` semantics.
- **Zero-Cost Host Posture Checks (`commands/verify.sh`)**: Added `/etc/ld.so.preload`, UID 0 account uniqueness, and `aa-status --enabled` (AppArmor) checks to `system_posture`.

## v4.1.0 (2026-12-15) — Real-Host Field Fixes, Network Adaptability & Mandatory Reboot Guard
- Fixed F-01..F-09, F-12, F-14..F-17 from `report-4.0.2-findings.md`, added `netcheck`, proxy propagation, mandatory off-peak auto-reboot + 30s stop timeout + post-reboot health webhook, and `06_v410_regressions.sh`.

## v4.0.2 (2026-12-14) — Read-Only Verify & Pre-Apply Polish
- Replaced `unattended-upgrade --dry-run` with read-only `apt-config dump`, Docker >=29.3.1 baseline enforcement, full OpenSSH live verify assertions, and controlled failure-injection test coverage.

## v4.0.1 (2026-12-14) — Cross-Audit Hardening & Security Parity Patch
- Fixed `printf '--- EVIDENCE ---\n'` P0 bug, fail-closed `status` readability, `--strict` `required DEGRADED` (`rc=2`), self-contained `02_openssh_pq`, and cloud-init/qemu-ga parity.

## v4.0.0 (2026-12-14) — Disruptive Plugin-Based Architecture Refactor
- Initial pluginized orchestrator (`harden.sh`), subprocess plugins, pure-ASCII English runtime, independent `verify` subsystem, `docs/ARCHITECTURE.md`, and bundled non-destructive test suite.
