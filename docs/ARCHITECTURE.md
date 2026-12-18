# Debian 13 VPS Hardening System — v4.3.1 架构与契约规范

> 本文档为 **v4.3.1 插件化架构** 的权威设计规范与测试验收边界说明，面向维护者、操作员以及独立审计 Agent。自 v4.3.1 起，备份系统已解耦至独立仓库，本仓库聚焦主机安全加固与可审计验收。

---

## 1. 设计目标与核心原则

1. **人机各司其职**：人类操作员只需执行极简命令、仅在防自锁闸门或缺失凭据/告警实收确认时交互；系统自动落盘结构化、分层、纯 ASCII 脱敏的证据包供 Agent 审计与排障。
2. **纯 ASCII 英文运行时**：所有 `.sh` 脚本、终端提示、日志与测试套件严格使用纯 ASCII 英文（字节范围 `0x09 / 0x0A / 0x20-0x7E`），彻底消除串行控制台、最小镜像或 `locale` 缺失引发的乱码与正则失效问题。
3. **子进程强隔离**：每个插件作为独立子进程运行，拥有独立的 `set -Eeuo pipefail`、独立 `trap` 与 PID 级临时文件，杜绝单体脚本中“全局清理误删其他模块临时文件（历史 N7）”等串扰问题。
4. **批次有序、插件自洽**：通过两位数字批次号（`00`、`10`、`20`、`30`、`40`）表达硬性执行优先级；同一批次内按文件名顺序执行且插件本身幂等、可单独重跑（例如 `02_openssh_pq` 优先读取 `HARDEN_ALLOW_USERS` 或 `/var/lib/vps-hardening/admin_user`，缺失时自动从现有 `sudo`/`wheel` 非 root 成员推导并二次确认，不再硬依赖 `01_admin_sudo` 状态文件）。
5. **分级验收（Criticality）**：严格区分 `required` 与 `optional`，非关键模块失败（如 Webhook 暂未配置或 NTS 源短期波动）不再推翻整机安全基线验收。
6. **独立的 `verify` 观测子系统**：`verify` 脱离数字依赖排序，作为顶层活体巡检子系统随时可调用，并面向**人类（一屏概览）**与**Agent（三层索引+下钻证据包）**提供双消费者输出。

---

## 2. 目录结构

```text
vps-hardening-v4.3.1/
  harden.sh                       # 薄总控分发入口（红线 <=200 行，仅负责参数路由、插件发现与日志目录初始化）
  commands/                       # 6 个无优先级子命令模块（按需加载，不带数字批次前缀）
    apply.sh                      # 批次有序插件执行引擎、flock 并发锁与信号收口
    verify.sh                     # 独立只读活体巡检与 system_posture 基线核验
    bundle.sh                     # Agent 专用重型审计与原子 .tar.xz 打包
    netcheck.sh                   # 只读网络/代理/DoT/NTS 连通性预检
    status.sh                     # 零写入、无锁状态查看
    list.sh                       # 零写入、无锁插件清单列举
  lib/
    common.sh                     # 共享纯 ASCII 底层库（日志/safe_timeout/tty_read/用户名校验/统一脱敏与 ASCII 归一化）
  plugins/                        # 12 个离散插件（8 required + 4 optional，均实现 meta | apply | verify）
    00_system_base.sh             # Batch 00 | required
    01_admin_sudo.sh              # Batch 00 | required
    02_openssh_pq.sh              # Batch 00 | required
    10_nftables.sh                # Batch 10 | required
    20_kspp_sysctl.sh             # Batch 20 | required
    20_zram.sh                    # Batch 20 | optional
    20_chrony_nts.sh              # Batch 20 | optional
    20_unbound_dot.sh             # Batch 20 | required
    30_docker_engine.sh           # Batch 30 | required
    30_unattended_upgrades.sh     # Batch 30 | required
    30_debsums.sh                 # Batch 30 | optional
    40_alert_webhook.sh           # Batch 40 | optional
  docs/
    ARCHITECTURE.md               # 本架构文档
  tests/                          # 随包附带的非破坏性 Debian 测试套件（5 个模块）
    run_all.sh
    01_static_and_contract.sh
    02_orchestrator_and_locking.sh
    03_verify_subsystem.sh
    04_sanitization_and_pty.sh
    06_v410_regressions.sh
  README.md
  CHANGELOG.md
  SHA256SUMS
```

---

## 3. 插件分级标准（横向扩展准则）

任何现有或未来新增的插件，均按以下双维度硬准则确定 `PLUGIN_CRITICALITY`：

1. **控制权维度（Control Plane）**：失败或误配会导致失去 VPS 管理权、被锁死或提权防线失效。
2. **攻击面维度（Attack Surface）**：直接决定对外暴露端口、内核利用面、DNS 信任边界或容器逃逸隔离。

- 满足任一条 → **`PLUGIN_CRITICALITY=required`**（执行失败则整轮 `apply` 记为 `FAILED` 并立即阻断后续批次）。
- 两条均不满足 → **`PLUGIN_CRITICALITY=optional`**（执行失败记为告警并继续执行后续模块；若全部 `required` 通过，整轮终态记为 `PASS_DEGRADED`）。
- **Fail-Closed 默认规则**：若插件缺失或声明了非法 `PLUGIN_CRITICALITY`，总控强制按 `required` 处理。

---

## 4. 插件子进程契约（Plugin Contract）

每个位于 `plugins/` 下的可执行 `.sh` 文件必须响应 3 个标准子命令：

| 子命令 | 行为与约束 | 退出码约定 |
| :--- | :--- | :--- |
| `<plugin> meta` | 严格只读，输出 `PLUGIN_ID`、`PLUGIN_BATCH`（两位数字）、`PLUGIN_CRITICALITY`、`PLUGIN_DESCRIPTION` | `0`=有效；非 `0`=拒绝加载 |
| `<plugin> apply` | 幂等应用加固配置；人工交互一律经 `tty_read`/`tty_confirm` 走 `/dev/tty`；临时文件必须含 `$$` PID 后缀 | `0`=成功；非 `0`=失败 |
| `<plugin> verify <detail_file>` | **对系统配置与插件状态严格只读**，直接探测宿主机活体状态并写入调用方指定的 `<detail_file>`，不轻信历史状态文件 | `0`=`PASS`、`1`=`FAIL`、`2`=`DEGRADED`、`3`=`NOT_APPLIED` |

---

## 5. 总控（`harden.sh`）状态机、锁与日志模型

### 5.1 并发锁与写入边界
- `list`、`status` 与 `apply --dry-run` **零磁盘写入**：不获取 `flock`、不安装清理 `trap`、不创建或修改任何状态/日志/临时文件。其中 `status` 读取 `0600` 状态文件时若遇权限不足（包括父目录 `0700` 无法穿透），必须 **fail-closed 报错返回 `rc=1`**（提示使用 `sudo ./harden.sh status`），绝不静默伪造 `PENDING`。
- `verify` **不获取 `flock`、不修改任何系统配置或插件状态文件**；仅在 `/var/log/vps-hardening/verify-<UTC>-pid<PID>/` 写入独立证据包并更新 `latest-verify` 软链（日志目录不可写时降级到 `/run`）。
- `apply` 先获取独占锁 `flock -n 9`（`$HARDEN_LOCK_FILE`）并置 `LOCK_ACQUIRED=1`，**之后**才创建运行日志目录与更新 `latest-apply` 软链。被锁拒绝的重复实例立即返回 `rc=1`，零目录创建、零软链污染、零临时文件副作用。

### 5.2 状态目录与批次停靠
- 状态文件位于 `/var/lib/vps-hardening/state/<PLUGIN_ID>.env`（`0600`），记录 `STATUS=DONE|FAILED`、`CRITICALITY`、`EXIT_CODE`、`UPDATED_UTC`、`RUN_ID`。
- 已 `DONE` 的插件默认自动跳过（`SKIP`）；显式传入 `--force` 时，总控在执行插件前先 **fail-closed** 删除旧状态文件（删除失败则中止，绝不残留旧哨兵）。
- 执行完 Batch `00`（无论是通过 `apply --batch 00` 还是完整 `apply` 首次跑完 Batch `00` 停靠）均自动打印切换新建管理员与内核升级重启提示；随后以新管理员执行 `sudo ./harden.sh apply` 从 Batch `10` 自动续跑。

### 5.3 统一脱敏与纯 ASCII 日志
- 每次 `apply` 创建独立目录 `/var/log/vps-hardening/apply-<UTC>-pid<PID>/`（`0700`）及 `latest-apply` 软链：
  - `summary.env`：结构化终态（`OUTCOME=PASS|PASS_DEGRADED|FAILED|CANCELLED|SIGNALED`、`EXIT_CODE`、`SIGNAL`、`FAILED_PLUGIN`、`SUMMARY_SCOPE=RUN_ONLY`、`TOTAL_PLUGINS`、`PLANNED_COUNT`、`FILTERED_OUT_COUNT`、`NOT_RUN_COUNT`、`OPTIONAL_FAILED_PLUGINS` 及各级别计数）。
  - `plugins/<PLUGIN_ID>.log`（`0600`）：经 `sanitize_stream()` 统一脱敏与纯 ASCII 归一化后的逐插件输出。
- `sanitize_stream()` 强制执行 5 类净化：
  1. 剥离 ANSI 控制序列、将 UTF-8 `→` 归一化为 `->`、剥离 `\r` 及所有非 ASCII 字节（保留 `0x09/0x0A/0x20-0x7E`）；
  2. `https://user:pass@host` → `https://***:***@host`；
  3. 含 `webhook|hook|bot|token|key` 的 URL → `[REDACTED_URL]`；
  4. URL 敏感查询参数（`sig`/`token`/`key`/`X-Amz-Signature` 等）→ `[REDACTED]`；
  5. `Authorization: Bearer ...` 与 `PASSWORD/PASSWD/SECRET/TOKEN/API_KEY/WEBHOOK_URL=...` → `[REDACTED]`。

---

## 6. 独立 `verify` 观测子系统

`verify` 脱离数字批次依赖，随时可调用：

| 模式 | `required` 出现 `FAIL` | `required` 出现 `NOT_APPLIED` | `required` 出现 `DEGRADED` | 仅 `optional` 异常 | 全部通过 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 默认模式（`verify`） | `OVERALL=FAIL` (`rc=1`) | `OVERALL=INCOMPLETE` (`rc=0`) | `OVERALL=PASS_DEGRADED` (`rc=0`) | `OVERALL=PASS_DEGRADED` (`rc=0`) | `OVERALL=PASS` (`rc=0`) |
| 严格终审（`verify --strict`） | `OVERALL=FAIL` (`rc=1`) | 自动升级为 `FAIL` → `OVERALL=FAIL` (`rc=1`) | 阻断签收 → `OVERALL=FAIL_DEGRADED` (`rc=2`) | 不阻断 → `OVERALL=PASS_DEGRADED` (`rc=0`) | `OVERALL=PASS` (`rc=0`) |

- **双消费者输出**：
  - **人类（stdout）**：≤ 25 行纯 ASCII 摘要表，按 `[REQUIRED]` / `[OPTIONAL]` 分组，末尾输出 `OVERALL`（含 `req` 四态计数）与 `AGENT_EVIDENCE_DIR`。
  - **Agent（磁盘三层证据包 `/var/log/vps-hardening/verify-<UTC>-pid<PID>/` + `latest-verify`）**：
    1. `summary.env`（总判定、`EXIT_CODE`、各级别计数、内核版本、最近 `LATEST_APPLY_ID`）；
    2. `checks.tsv`（每项一行：`id | criticality | status | summary | detail_file`）；
    3. `details/<id>.txt`（按模块拆分的脱敏活体证据 + 内置跨模块 `system_posture` 巡检；`verify --strict` 升级 `NOT_APPLIED -> FAIL` 时同步回写头部 `STATUS=FAIL`、`ORIGINAL_STATUS=NOT_APPLIED`、`STRICT_OVERRIDE=1`）。

---

## 7. 已知高价值防线（吸取 v3.x 与 v4.x 实机经验）

- **PTY 免疫（A1）**：所有限时探测统一经 `safe_timeout()`（`timeout --foreground "$@" </dev/null`），避免在 `script(1)`/`tmux` 伪终端下触发 `read: Input/output error`。
- **防火墙防清表与冲突守卫**：`10_nftables.sh` 严禁调用 `nft flush ruleset`，且拒绝覆盖含 `cn_ipv4` 或 `dport 443` 的既有规则集，仅原子重建 `table inet host_fw`，保留 Docker 网络表并自带 5 分钟自动回滚 + 240s 实时倒计时闸门。
- **DoT 过渡期原子回滚与上游留证**：`20_unbound_dot.sh` 在 `apply` 失败时完整回滚新增配置并停用 `unbound`，记录实际 DoT 上游与 `do-not-query-localhost` 策略，并在 `verify` 中留证 `UNBOUND_FORWARD_ADDRS` 与 `UNBOUND_DO_NOT_QUERY_LOCALHOST`。
- **NTS 时钟质量闸门**：`20_chrony_nts.sh` 不仅校验 NTS 认证，还核验可用同步源数量（`>= 2` 且 `Reach != 0`）、`Leap status == Normal`、`Root dispersion < 2.0s` 与 `Skew < 100 ppm`，未收敛时降级为 `DEGRADED` 并输出 `chronyc sourcestats`。
- **Docker 29.x 前置锁定与活体隔离检查**：`30_docker_engine.sh` 在 `apt install` 前写入 `/etc/apt/preferences.d/docker-major-pin`（可通过 `HARDEN_PIN_DOCKER_29=0` 移除既有 pin 并关闭，且无论是否锁定均强制校验 `>=29.3.1`），安装后校验版本并在 `verify` 中验证 `docker info` 活体 `userns`、`/srv/*` 权限 `0750` 以及管理员未加入 `docker` 组。
- **告警通道端到端实收验收**：`40_alert_webhook.sh` 捕获并记录 HTTP 状态码（`-o /dev/null -w '%{http_code}\n'`），收到 HTTP 2xx 后强制由操作员交互确认终端设备已实际收到告警（`tty_confirm` `y/n`，仅允许通过 `HARDEN_WEBHOOK_ASSUME_RECEIVED=1` 显式绕过）；未确认则回滚或删除未提交的 `/etc/alert-webhook.env` 并退出。

---

## 8. 审计与测试范围边界（供新 auditAgent 参考）

为保证审计聚焦真实生产风险、避免陷入低收益边角发散，本套脚本的验收范围明确限定为：
1. **必测核心不变量**（已全部固化在 `tests/run_all.sh` 的 5 个模块中，建议以非 root 用户在 Debian 13 VM 一键复跑交叉验证）：
   - 纯 ASCII、纯 LF、`0755` 权限、`bash -n` 静态完整、`harden.sh` 行数红线（`<= 200` 行）、`commands/bundle.sh` 显式加载 `commands/verify.sh`；
   - 插件契约（12 插件 `meta`、fail-closed 默认级别、批次排序、`required` 阻断 vs `optional` 降级、`apply --batch` 计数口径、`HARDEN_ADMIN_USER=root` 拒绝、zram 空 swap 防误报）；
   - `flock` 并发拒绝不污染 `latest-apply`、`status` 无权读取或父目录 `0700/0000` 时 fail-closed 报错；
   - `write_detail_header` 单元测试、`verify` 默认 `NOT_APPLIED` vs `--strict` `FAIL` (`rc=1`) vs `--strict` `required DEGRADED` (`rc=2`)、以及真实 12 插件 `verify` 详情与 `--strict` 拒签断言；
   - `sanitize_stream` 覆盖 ANSI + UTF-8 `→` 归一化 + `\r` 剥离 + 纯 ASCII + URL/查询参数/Bearer/键值凭据；`safe_timeout` 在 `script(1)` PTY 下零 EIO；`SIGTERM` 返回 `143` 并释放锁；
   - 完整非 `--skip-deep` 的 `harden.sh bundle` 集成测试（覆盖 `PASS`/`DEGRADED`/`--allow-degraded`/`FAIL`、`00_verify_strict.txt`、纯净 `SSH_AUDIT_VERSION` 与 `*.tar.xz`/`*.tar` 排除）。
2. **明确不纳入脚本侧范围（Out of Scope）**：
   - 离线/云端备份系统（已解耦至独立备份仓库）；
   - 非 Debian 13 或非 amd64 发行版适配；
   - 宿主侧人机 harness、Windows/PowerShell 封箱脚本或 tmux 编排（属外部 ops 工具层）；
   - 在已损坏的根文件系统或人为破坏 `/bin`/`/usr` 基础工具的极端故障注入。

---

## 9. v4.1.0 – v4.3.1 架构演进与 `bundle` 判定表

- **轻量化网络探测 (`harden.sh netcheck`)**：只读检查代理、APT/Docker 镜像源、DoT 853 与显式 IPv4 NTS-KE 4460 连通性（缺失 `curl` 时自动回退 TCP/443）；支持 `HARDEN_HTTP_PROXY` / `HARDEN_HTTPS_PROXY` 透传（强制附带本地回环 `NO_PROXY` 且日志自动脱敏凭据）。
- **低峰窗口强制自动重启**：`30_unattended_upgrades` 强制启用低峰自动重启（默认 `04:30`，无关闭开关），配合 `harden-reboot-guard.timer`（重启前 5 分钟 Webhook 预警）、`DefaultTimeoutStopSec=30s` 快速收敛与 `harden-boot-notify.service` 重启后回执。
- **Agent 专用重型审计与打包 (`harden.sh bundle`)**：显式加载 `commands/verify.sh` 执行最新 `verify --strict`（输出归档至 `00_verify_strict.txt`），随后执行 `ssh-audit`、`debsums -s`、容器 DNS 实测与脱敏主机快照归档至 `/var/log/vps-hardening/deep-audit-<UTC>-pid<PID>/`，再将整个 `/var/log/vps-hardening/`（排除历史 `*.tar.xz` 与 `*.tar`）原子打包为 `.tar.xz` 并输出绝对路径与 SHA-256。
- **薄总控与 `commands/` 无序子命令拆分**：`harden.sh` 严格控制在 `<= 200` 行薄分发器红线内，6 个平等无优先级的子命令（`apply`、`verify`、`bundle`、`netcheck`、`status`、`list`）独立拆至 `commands/*.sh` 按需加载，与严格按数字批次排序的 `plugins/<NN>_*.sh` 形成清晰边界。

### 9.1 `bundle` 深度审计判定表（v4.3.1）

| `DEEP_AUDIT_OVERALL` | 触发条件 | 默认退出码 | `--allow-degraded` 退出码 |
| :--- | :--- | :---: | :---: |
| `PASS` | `VERIFY_STRICT_RC=0`、`SSH_AUDIT_STATUS=PASS`、`DEBSUMS_RC=0`、`DOCKER_DNS_RC=0` | `0` | `0` |
| `DEGRADED` | 无 `FAIL` 项，但 `VERIFY_STRICT_RC=2`，或 `SSH_AUDIT_STATUS` 为 `WARN`/`CONNECTION_ERROR`/`SKIPPED`/`UNKNOWN`，或 `DEBSUMS_RC=skipped` / `DOCKER_DNS_RC=skipped` | `2` | `0` |
| `FAIL` | `VERIFY_STRICT_RC` 非 `0` 且非 `2`，或 `DEBSUMS_RC` 非 `0`（且非 `skipped`），或 `SSH_AUDIT_STATUS=FAIL`（`rc=3`），或 `DOCKER_DNS_RC` 非 `0`（且非 `skipped`） | `1` | `1` |
| `SKIPPED` | 显式传入 `--skip-deep`（仅打包历史日志） | `0` | `0` |

> 无论 `DEEP_AUDIT_OVERALL` 为 `PASS`、`DEGRADED` 还是 `FAIL`，`bundle` 均会照常完成 `.tar.xz` 打包并输出 `BUNDLE_COMPLETE=1`、`DEEP_AUDIT_OVERALL`、`BUNDLE_PATH` 与 `BUNDLE_SHA256`，确保离线排障与 Agent 审计证据始终可拉取。
