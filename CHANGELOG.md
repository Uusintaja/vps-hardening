# Changelog — Debian 13 (Trixie) VPS 安全加固脚本套件

## v3.3.2 (2026-12-14) — Vendor 1 核验收口补丁版（N7 / A9 / A10 / N2·N5 边界）

`03_vps_verify.sh`、`04_nas_backup_ops.sh` 与 `AGENT_RUNBOOK.md` 继续保持与 v3.3.0/v3.3.1 逐字节一致（`03`/`04` 亦与 v3.1.4/v3.2.0 逐字节一致）；仅覆盖 Vendor 1 脚本侧整改项（C1/C2/D1、A5 证据侧与 A12-helper 仍属 Vendor 2 权责，本版不声称关闭）：

### `02_vps_harden_stack.sh`
- **[N7 修复 / P1] `cleanup_on_exit()` 增加 `LOCK_ACQUIRED` / `STATUS_ONLY` 守卫**：仅在持有单实例锁且非 `--status` 模式时才执行回滚与临时文件清理；`--status` 与锁拒绝的重复启动彻底零副作用，不再误删活动实例的 `/run/resolv.conf.pre-hardening`、`/run/unbound-00-hardening.conf.pre-hardening` 与 `/etc/alert-webhook.env.tmp`。
- **[A9 收口 / P1] 补齐脱敏原始输出尾部**：`init_run_logging()` 创建 `0600` 的 `raw-output.log` 并通过 `tee` 记录原始 stdout/stderr；非零退出时 `write_failure_diag()` 在 `failure-diag.txt` 中追加脱敏后的 `RAW_OUTPUT_TAIL`（最后 40 行，剥离 ANSI 转义并脱敏 URL 凭据与 Webhook 路径）。
- **[A10 收口 / P1] `preflight()` 增加 Restic 仓库只读可达性探测**：当 `phase6_alerts_restic` 待执行且 `restic`、`/etc/restic/env`、`/etc/restic/rclone.conf` 已就绪时，在 Phase 2 变更防火墙前执行 `safe_timeout 15` 包装的只读 `restic cat config`（遵守 `SKIP_NET_PREFLIGHT=1`，区分“存储可达但未初始化”与网络/鉴权故障，不打印凭据）。
- **[N2 边界修复 / P2]** `run_phase()` 删除旧哨兵失败时改为 fail-closed 返回 1，杜绝只读/权限异常导致旧哨兵残留。
- **[N5 边界修复 / P2]** 日志目录降级至 `/run` 时显式提示持久化软链 `latest-02` 未更新。

### `01_vps_bootstrap_ssh.sh`
- **[N5 边界修复 / P2]** 日志目录降级至 `/run` 时显式提示持久化软链 `latest-01` 未更新。

## v3.3.1 (2026-12-14) — Vendor 1 核验整改补丁版（N1–N5 / A9 / A10 / A11）

`03_vps_verify.sh`、`04_nas_backup_ops.sh` 与 `AGENT_RUNBOOK.md` 保持与 v3.3.0 逐字节一致（`03`/`04` 亦与 v3.1.4/v3.2.0 逐字节一致）；仅覆盖 Vendor 1 脚本侧整改项（C1/C2/D1、A5 证据侧与 A12-helper 属 Vendor 2 权责，本版不声称关闭）：

### `02_vps_harden_stack.sh`
- **[N2 修复 / P1] `--force-phase` 失败不再残留旧哨兵**：`run_phase()` 执行前先清除该阶段旧哨兵，成功后才重落盘；Gate 3 取消/超时同步清除 `phase2_nftables` 哨兵，确保下次普通运行必然重跑该失败阶段而非 `CANCELLED`。
- **[N1 修复 / P1] 先获取 `flock` 再初始化日志目录**：被拒绝的并发实例不再创建目录或抢占 `latest-02` 软链。
- **[N3 修复 / P2] 消除取消时的假 `[ERROR]`**：`pause_confirm()` 改为显式 `if/return`、`confirm_guard()` 用 `if` 捕获返回码，回答 `n` 时零 `[ERROR]` 噪音。
- **[N4 + A9 修复 / P1/P2] 明确事件日志定位并补强持久化失败诊断**：说明 `events.log` 为脚本事件流（完整终端输出仍可配合外部录屏）；非零退出时自动在运行目录生成 `failure-diag.txt`（含 `events.log` 尾部 30 行、`RESTIC_CAT_CONFIG_RC`、`nft list table inet host_fw` 摘要），并在 `summary.env` 记录 `FAILURE_DIAG_FILE`。
- **[N5 修复 / P2] 运行目录创建失败不再静默**：`/var/log/vps-hardening` 不可写时输出告警并降级至 `/run/vps-hardening-02-*`，若均不可写则 fail-closed 退出。
- **[A10 补强 / P1] `preflight()` 扩展前置校验**：新增 `/var` 分区可用空间 fail-closed 检查（≥ 1024 MiB）、已预置 `/etc/restic/rclone.conf` 的权限/非空/非符号链接校验，以及脱敏代理环境提示。
- **[A11 补强 / P2] Gate 3 实时倒计时**：输出 `T0_EPOCH` / `T0_UTC`，每 15 秒刷新当前 UTC 与剩余秒数，保持 240s 总窗口。

### `01_vps_bootstrap_ssh.sh`
- **[N3 / N5 修复]** 同步消除 `confirm_guard()` 取消时的假 `[ERROR]`，并消除 `init_run_logging()` 目录创建失败时的静默吞错。

## v3.3.0 (2026-12-14) — 轻量架构重构版（逐 Phase 哨兵续跑 + 内置持久化脱敏日志）

`03_vps_verify.sh` 与 `04_nas_backup_ops.sh` 保持与 v3.1.4 / v3.2.0 逐字节一致；将 `01` 与 `02` 升级为更简洁的模块化与可观测架构，同时清零 v3.2.0 独立核验报告中的全部脚本侧缺陷（R1–R8 / A3 / A5 / A9 / A10 / A11 / B1）：

### 架构级改进（`01_vps_bootstrap_ssh.sh` & `02_vps_harden_stack.sh`）
- **逐 Phase 完成哨兵调度器（`02`）**：将 Phase 2–6 拆分为 5 个独立阶段（`phase2_nftables`、`phase3_kspp_zram`、`phase4_dns_chrony`、`phase5_docker`、`phase6_alerts_restic`），每阶段完成后落盘 `/var/lib/vps-hardening/done/<phase>`。默认重跑自动跳过已完成阶段直接从失败点续跑（彻底消除 Gate 3 后重跑误按回车重开 22/TCP 的 R3 风险）；新增只读 `--status` 与显式 `--force-phase <phase|all>`。
- **内置持久化脱敏运行目录（`01` & `02`）**：每次运行自动创建唯一目录 `/var/log/vps-hardening/<01|02>-<UTC>-pid<PID>/`（`0700`，永不覆盖历史 attempt，重启不丢）并更新 `latest-01` / `latest-02` 软链，自动产出无 ANSI 噪音的 `events.log` 与结构化终态 `summary.env`（显式区分 `OUTCOME=COMPLETED | CANCELLED | FAILED | SIGNALED`、真实 `EXIT_CODE`、`SIGNAL`、`FAILED_PHASE`、`COMPLETED_PHASES`、服务/定时器状态与 `RESOLV_HEAD`），无需依赖外部 `script` 录屏。

### 脚本侧缺陷清零（对照 v3.2.0 核验报告 R1–R8）
- **[R1 修复]** `preflight()` 磁盘可用空间检查改为 fail-closed（`df` 返回空或非数字直接判 FAIL）。
- **[R2 修复]** `preflight()` 网络探测由 HEAD 升级为真实字节 GET（Docker GPG 校验含 `BEGIN PGP PUBLIC KEY BLOCK`，Debian 源用 `--range 0-255` 探测真实 `InRelease`）。
- **[A10 补强]** 若 `/etc/restic/env` 已存在，`preflight()` 同步校验其 `RESTIC_PASSWORD_FILE` 指向有效文件。
- **[R4 修复]** `01` 与 `02` 均显式捕获 `INT`（130）与 `TERM`（143）信号，终态输出精确记录 `OUTCOME=SIGNALED` 与真实退出码，不再打印误导性的 `RC=0`。
- **[R5 修复]** `confirm_guard()` 在用户取消时标记 `OUTCOME=CANCELLED`，与 `OUTCOME=COMPLETED` 严格区分。
- **[R7 / R8 修复]** 封装 `svc_state()` 消除 `inactive` 重复输出；`EXIT` trap 开头 `trap - ERR; set +e` 消除退出时多余的假 `[ERROR]` 噪音行。
- **[A11 补强]** Gate 3 提示输出 `T0_UTC` 并明确强调“脚本本身不会自动测试 SSH 连通性，请人工实测后再输入 y”。

## v3.2.0 (2026-12-14) — Stage A/B 手动实机测试问题全收口版（A1–A12 / B1 / D7）

`03_vps_verify.sh`、`04_nas_backup_ops.sh` 与 `AGENT_RUNBOOK.md` 保持与 v3.1.4 逐字节一致；基于 Stage A（PASS）与 Stage B 三轮手动实机测试报告收口全部核心脚本阻塞项：

### `02_vps_harden_stack.sh`
- **[A1 + A12 修复 / P0] 根治 `timeout` 破坏 `script` PTY 导致 `read` 报 `EIO`**：封装 `safe_timeout()`（`timeout --foreground "$@" </dev/null`），全面替换 Phase 4.2（IPv6 NTS-KE 探测）与 Phase 6.3（`restic cat config` 探测）中的 `timeout` 调用，消除 `script` 伪终端下后续 `pause_confirm` 触发 `Input/output error` 的阻塞缺陷。
- **[A2 + A10 修复 / P0] 移除明文密码生成打印路径 + Phase 2 前 `preflight()`**：彻底移除脚本内生成并 `cat /etc/restic/pass` 的代码路径（防止主密码落入 `script` 日志）；在进入 Phase 2 前集中校验 `/etc/restic/pass`（存在、普通文件、非空、`0600`、`root:root`）、根分区可用空间（≥ 1536 MiB）以及 `deb.debian.org`/`security.debian.org`/`download.docker.com` 连通性，不满足即 fail-fast 并给出预置指引。
- **[A3 + A4 + A8 修复 / P0] 状态文件守卫 + `--resume` 断点续跑 + Gate 3 磁盘同步**：
  - 引入 `/var/lib/vps-hardening/stage2.state` 记录运行状态与最后 Phase，取代单纯以 `table inet host_fw` 判重；
  - Gate 3 超时/中止时自动将 `/etc/nftables.rollback.conf` 同步回 `/etc/nftables.conf` 并标记 `ABORTED_GATE3`，下次重试不再误触发重复执行禁止提示；
  - Gate 3 通过后若因网络等外部原因中止，支持直接重跑或 `--resume` 跳过已固化的 Phase 2 续跑后续幂等 Phase。
- **[A6 + A7 + A9 + D7 修复 / P1] 单实例锁、APT 有限重试与脱敏失败快照**：
  - 增加 `/run/vps-harden-02.lock` `flock -n` 并发锁，防止粘贴失误重复启动；
  - 封装 `apt_retry()`（`Acquire::Retries=3` + 3 次指数退避重试）与 Docker GPG `curl --retry 3`，抵御代理瞬时 502；
  - 异常退出时自动生成脱敏诊断文件 `/run/vps-harden-02-failure.txt` 并稳定输出 `02_RC=<rc>`；设置 `DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a` 减少日志噪音。

### `01_vps_bootstrap_ssh.sh`
- **[B1 + D7 修复 / P1]** 新增 `EXIT` trap 自动打印 `01_RC=<rc>`，消除 `01.log` 缺失退出码标记的问题；顶部设置 `DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a`。

## v3.1.4 (2026-12-13) — 事务回滚全收口版（R5-INTERRUPT / R5-EXISTING-VALID / NFT-COMMENT / O2-EOF / R4-BACKUP-MISSING）

`01_vps_bootstrap_ssh.sh`、`03_vps_verify.sh`、`04_nas_backup_ops.sh` 与 `AGENT_RUNBOOK.md` 保持与 v3.1.3 逐字节一致；收口 v3.1.3 独立复核报告发现的 1 项 P3 与 4 项 P4 代码边界：

### `02_vps_harden_stack.sh`
- **[R5-INTERRUPT 修复] 消除 Webhook 原子替换后、自检前中断的回滚缺口**：新增 `WEBHOOK_ENV_PENDING_COMMIT` 状态标志；在 `mv -f /etc/alert-webhook.env.tmp /etc/alert-webhook.env` 前置 `1`，自检通过后置 `0`；若期间触发 `SIGTERM` 或 `vps-notify.sh` 写入/`chmod` 失败，`cleanup_on_exit()` 自动从 `$WEBHOOK_ENV_BACKUP` 恢复原 `/etc/alert-webhook.env` 并清理临时文件。
- **[R5-EXISTING-VALID 修复]** 既有 `/etc/alert-webhook.env` 校验复用 `^https?://[^[:space:]]+$` 正则，格式非法的非空旧 URL 不再被误判为有效，强制引导重新录入并先备份原文件。
- **[NFT-COMMENT 修复]** `table inet host_fw` 重跑守卫同步先以 `grep -v '^[[:space:]]*#'` 过滤注释行，消除注释导致的假阳性提示。
- **[O2-EOF 修复]** `restic init` 交互确认显式捕获 `pause_confirm` 退出码，非交互 EOF 返回 `2` 中止，用户选 `n` 优雅跳过。
- **[R4-BACKUP-MISSING 修复]** `restore_dns_if_needed()` 在 `UNBOUND_PREEXISTING=1` 且原 `00-hardening.conf` 备份意外缺失时，移除本次新写入的 drop-in 再重启 `unbound`，避免加载坏配置。

## v3.1.3 (2026-12-13) — 幂等性边界全收口版（R-4 / R-5 / O-1 / O-2 / M-4）

`03_vps_verify.sh` 与 `04_nas_backup_ops.sh` 保持与 v3.1.1 / v3.1.2 逐字节一致；收口 v3.1.2 独立复核报告发现的全部 5 项代码与文档告警：

### `02_vps_harden_stack.sh`
- **[R-5 修复] 告警 Webhook 幂等保留 + 非空协议校验 + 自检失败回滚**：
  - 检测到既有有效的 `/etc/alert-webhook.env` 时，提示是否保留现有配置（默认不回显 URL）；
  - 重新录入时强制校验 `WEBHOOK_URL` 匹配 `^https?://[^[:space:]]+$`（拒绝空回车覆盖），先写临时文件再原子替换；
  - 若新配置自检推送失败，自动恢复原有 `/etc/alert-webhook.env` 并清理临时备份，杜绝监控通道被意外清空。
- **[R-4 修复] 无 `00-hardening.conf` 既有 Unbound 边界保护**：
  - 引入 `UNBOUND_HAD_HARDENING_CONF` 标记；若宿主机原本运行手工配置的 Unbound（无 `00-hardening.conf`），失败回滚时自动删除本次新写入的坏 drop-in 再重启 `unbound`，并在重启仍失败时显式报错提示排查。
- **[O-1 修复] 守卫区分用户取消（`exit 0`）与非交互 EOF（`exit 2`）**：新增 `confirm_guard()`，确保管道/CI 遇到 EOF 时返回非零 `2` 而非静默成功。
- **[O-2 修复] Restic 仓库配置与初始化幂等**：已有 `/etc/restic/env` 时默认保留不覆盖；询问 `restic init` 前先用 `timeout 20 ... restic cat config` 探测远端仓库，已初始化则自动跳过。

### `01_vps_bootstrap_ssh.sh` & `AGENT_RUNBOOK.md`
- **[O-1 修复]** `01` 顶层重跑守卫同步改用 `confirm_guard()`，区分取消（`exit 0`）与 EOF（`exit 2`）。
- **[M-4 修复]** 更新 `AGENT_RUNBOOK.md` 第 43 行停机条件描述，明确区分首次安装（恢复 `systemd-resolved`）与已加固主机重跑（保留 `unbound`）两条回滚路径。

## v3.1.2 (2026-12-13) — 重复运行幂等性加固版（R-3 修复与防误覆盖守卫）

`03_vps_verify.sh`、`04_nas_backup_ops.sh` 与 `AGENT_RUNBOOK.md` 保持与 v3.1.1 逐字节一致；重点补齐已加固主机重复运行时的安全回滚与防误覆盖保护：

### `02_vps_harden_stack.sh`
- **[R-3 修复] 已加固主机重跑 Phase 4.1 的 DNS 自保**：
  - 进入 Phase 4.1 前自动识别 `UNBOUND_PREEXISTING=1`（`unbound` 处于 active 且 `/etc/resolv.conf` 已指向 `127.0.0.1`）与 `RESOLV_WAS_IMMUTABLE=1`（原文件带 `+i` 属性），并备份既有 `/etc/unbound/unbound.conf.d/00-hardening.conf` 至 `/run/unbound-00-hardening.conf.pre-hardening`；
  - 若重跑期间在加锁前任意窗口失败或收到 `INT`/`TERM`，`cleanup_on_exit` 绝不停止既有 Unbound，而是恢复原 `00-hardening.conf`、重启/保持 `unbound` 运行，并恢复 `/etc/resolv.conf` 及原 `+i` 不可变锁；
  - 新机首次安装（`UNBOUND_PREEXISTING=0`）仍完整保留 v3.1.1 的 R-1 回退语义（停 Unbound、恢复 `systemd-resolved` 与原 `resolv.conf`）。
- **[幂等性] 保留原始 `/etc/fstab.bak`**：Phase 3 改为 `[[ -f /etc/fstab.bak ]] || cp -a /etc/fstab /etc/fstab.bak` 后再原地 `sed -i`，避免重复执行用已注释 Swap 的 `/etc/fstab` 覆盖出厂原始备份。
- **[防误覆盖守卫] 顶层重跑与文档 2 冲突检测**：启动时若检测到 `/etc/nftables.conf` 含文档 2 规则标记（`cn_ipv4` 或 `dport 443`）则触发高危冲突二次确认（防止重跑阶段 2 意外重新开放公网 `22/TCP`）；若仅检测到 `table inet host_fw` 则提示已加固主机重跑确认；同时补齐 `pause_confirm` 非交互 EOF 显式报错返回 `2`。

### `01_vps_bootstrap_ssh.sh`
- **[防误覆盖守卫]** 启动时若检测到 `/etc/ssh/sshd_config.d/00-hardening.conf` 已存在，输出重复运行提示并要求交互确认后方可继续。

## v3.1.1 (2026-12-13) — v3.1.0 独立审查缺陷修复版（R-1 / R-2 / M-1 / M-3）

`01_vps_bootstrap_ssh.sh` 保持与 v3.1.0 逐字节一致；定点修复 v3.1.0 静态与故障注入审查发现的 4 项问题：

### `02_vps_harden_stack.sh`
- **[R-1 修复] 消除 rewrite 后、加锁前中断导致 DNS 断开的条件性回归**：
  - 改写 `/etc/resolv.conf` 前通过 `cp -a` 备份至 `/run/resolv.conf.pre-hardening`；
  - 拆分为 `RESOLV_CONF_REWRITTEN` 与 `RESOLV_CONF_LOCKED` 状态机，并结合 `lsattr -d /etc/resolv.conf` 检查 `i` 属性：
    - rewrite 前中断：停 Unbound、恢复 `systemd-resolved`，原 `resolv.conf` 不动；
    - rewrite 后、加锁前中断或 `chattr +i` 失败：先恢复原 `resolv.conf` 备份，再恢复 `systemd-resolved` 并停 Unbound；
    - `chattr +i` 已生效后中断：保留 Unbound 运行，绝不拆掉已生效的 DNS。

### `04_nas_backup_ops.sh`
- **[R-2 修复] 并发守卫升级为 fail-closed 并增加远端 `locks/` 活动备份检测**：
  - 移除步 `⓪` 与步 `③-b` 中 `rclone lsf` 的 `|| true`，网络/认证异常直接中止（不再 fail-open）；
  - 回推前强制检查 `${REMOTE_REPO}/locks` 为空（fail-closed），拦截 VPS 正在上传 data/index 但尚未写 snapshot 的 in-flight 备份；
  - 交互提示明确建议生产 prune 前先暂停 VPS 侧 `restic-backup.timer` / `restic-check.timer`（注：Google Drive 无原生分布式锁，此优化大幅收窄窗口但仍需遵守运维窗口规范）。

### `03_vps_verify.sh` & 文档
- **[M-1 修复]** `/etc/logrotate.d/sudo` 与 `/etc/ssh/sshd_config.d/00-hardening.conf` 权限检查改为八进制位掩码断言 `(( (8#${PERM} & 8#022) == 0 ))`，合法的 `0640`/`0644`/`0600` 均通过，拒绝任何 group/other writable。
- **[M-3 修复]** 更新 `AGENT_RUNBOOK.md` 与 `README.md` 版本号引用至 `v3.1.x` / `v3.1.1`。

## v3.1.0 (2026-12-13) — Stage A + B 实机验收后全链路优化版

基于 v3.0.1 在 Debian 13.8 VM 完成 Stage A（PASS）与 Stage B（PASS with approved WARN）实机测试后的发现与残余风险收口：

### `01_vps_bootstrap_ssh.sh`
- **[实机 P1 修复] `umask 022` 与显式 `0644`**：脚本顶部强制 `umask 022` 与 `export SYSTEMD_PAGER=""`，并对 `/etc/logrotate.d/sudo` 及 `/etc/ssh/sshd_config.d/00-hardening.conf` 显式执行 `chmod 0644`，根治 root shell 继承 `umask 0002` 导致 `logrotate.service` 拒载报错退出（`status=1/FAILURE`）的问题。
- **[防自锁闭环] 延迟删除 SSH 备份目录**：Gate 2 确认后先完成过渡期 `AllowUsers` 收紧、`sshd -t` 与 `systemctl reload ssh`（失败时自动调用 `rollback.sh` 回滚），确认成功后再删除 `/root/.ssh-hardening-backup`。

### `02_vps_harden_stack.sh`
- **[P0-2 彻底闭环] 事务化 `EXIT`/`INT`/`TERM` 回滚**：引入 `DNS_TRANSITION_IN_PROGRESS` 状态机与 `EXIT`/`INT`/`TERM` trap，无论 Phase 4.1 在任何位置因 `ERR`、`Ctrl-C` 或 `SIGTERM` 中断（只要 `/etc/resolv.conf` 尚未锁死），均自动停止 Unbound 并恢复 `systemd-resolved`。
- **[实机 P2 修复] Restic 持久化缓存目录**：为 `restic-backup.service` 与 `restic-check.service` 增加 `CacheDirectory=restic`、`CacheDirectoryMode=0700` 与 `Environment=XDG_CACHE_HOME=/var/cache/restic`，消除 systemd 下 `unable to open cache` 警告并显著减少重复拉取云端索引的 API 消耗。
- **[冷启动弹性] DoT 预检预算提升**：Phase 4.1 锁前 `dig` 预检由 `+time=5 +tries=2`（10s）提升至 `+time=5 +tries=3`（15s 上限；正常网络下仍 <1s 返回）。
- 顶部统一设置 `umask 022` 与 `export SYSTEMD_PAGER=""`。

### `03_vps_verify.sh`
- 第 02 节新增 `/etc/logrotate.d/sudo` 与 `/etc/ssh/sshd_config.d/00-hardening.conf` 权限防回归校验（拒绝 group/world writable）；顶部设置 `export SYSTEMD_PAGER=""`。

### `04_nas_backup_ops.sh`
- **[P0-3 乐观并发防护]**：`cmd_prune` 在步 `⓪` 拉取前记录云端 `snapshots/` 清单，在步 `③-b` 执行破坏性 `rclone sync --drive-use-trash=false` 前再次比对；若窗口期内检测到 VPS 新写入快照，立即中止回推并报错，将跨主机竞态窗口从数分钟人工审核期压缩至约 1 秒（注：Google Drive 无原生分布式锁，仍建议避开 02:00 UTC 备份窗口）。

## v3.0.1 (2026-12-10 / BUILD_ID: v3.0.1-vm-test-03) — Stage A P0-1 修复版

仅修改 `01_vps_bootstrap_ssh.sh`（`02`/`03`/`04`/`README.md`/`AGENT_RUNBOOK.md` 零改动、哈希保持不变）：

### `01_vps_bootstrap_ssh.sh`
- **[P0-1] 修复旧 `sudo` 账户清理静默跳过**：原 `while ... done <<< "$OTHER_SUDO_USERS"` 占用了循环体内的 `stdin`，导致 `pause_confirm` 读到 EOF 静默跳过清理。改为 `mapfile -t LEGACY_USERS_ARR <<< "$OTHER_SUDO_USERS"` + `for` 循环，彻底释放 `stdin`。
- **[P0-1] 显式拦截非交互/EOF 场景**：`pause_confirm` 在 `read` 遇到 EOF 时输出 `[ERROR]` 并返回 `2`；旧账户清理循环捕获 `confirm_rc == 2` 时判定失败并以非零退出，禁止静默跳过。
- **[P0-1] 移除 `|| true` 并增加清理后强自检**：移除 `gpasswd -d` 与 `passwd -l` 的 `|| true` 静默吞错；清理后强制复核 `getent group sudo` 不含旧账户且 `passwd -S` 状态为 `L`，任一失败输出 `[ERROR]` 并以非零退出，绝不伪造 `[OK]`。

## v3.0 (2026-12-10) — 生产发布版

基于 v2.7 的第二轮零上下文独立盲审，落地 9 项高价值改进（6 项必采纳 + 3 项加分项），同时明确拒绝破坏三端零知识模型或过度工程化的提案：

### `01_vps_bootstrap_ssh.sh`
- **[P1-1] 全链路回滚覆盖**：将 10 分钟 `ssh-rollback.timer` 的挂载点提前至 `disable/mask ssh.socket` 与可选主机密钥重建之前，并在 Gate 2 验证前重新刷新 10 分钟窗口，杜绝中途异常导致自锁。
- **[P0-1 / P1-2] `AllowUsers` 过渡期闭环**：盘点除新建管理员外的其余 `sudo` 组成员（如预装 `ops`）；支持在 SSH 硬化过渡期临时放行旧账户，待 Gate 2 确认新通道可用后自动收紧为仅 `ADMIN_USER` 并重载 `sshd`，随后引导将旧账户移出 `sudo` 组并锁定密码。
- **[P2-1] 消除 SIGPIPE (141)**：将 Phase 0.1 的 `systemctl list-unit-files ... | head -n 40` 替换为 `| sed -n '1,40p'`，消除 `set -Eeuo pipefail` 下的管道早退误报。

### `02_vps_harden_stack.sh`
- **[P0-2] `systemd-resolved` 自动回退**：停用 `systemd-resolved` 前记录其初始 `active`/`enabled` 状态；若 Unbound 语法检查、启动或锁前 DNS 预检失败，自动停止 Unbound 并恢复 `systemd-resolved`，避免宿主机陷入无 DNS 半成品状态。
- **[P1-3] DNS 预检加固**：锁死 `/etc/resolv.conf` 前新增 `registry-1.docker.io` 解析预检，并对 `example.com +dnssec` 显式断言 `flags:.* ad`，确认 DNSSEC 信任锚真正生效。
- **[P1-4] Chrony IPv6 双源探测**：将 IPv6 TCP 4460 (NTS-KE) 探测从单点 Cloudflare (`2606:4700:f1::1`) 扩展为双源（Cloudflare + `nts.netnod.se` AAAA），任一不可达即自动为 `chronyd` 启用 `-4` 防失步。

### `03_vps_verify.sh`
- 在第 06 节加密 DNS 验收中同步加入 `registry-1.docker.io` 解析校验，与 `02_vps_harden_stack.sh` 锁前基线对齐。

### `04_nas_backup_ops.sh`
- **[P1-6] 单次内存口令输入**：`prune` 与 `restore-test` 启动时通过 `read -r -s` 仅交互输入一次 `RESTIC_PASSWORD`（仅驻留当前进程内存，不落盘），并在 `EXIT` `cleanup()` 中强制 `unset RESTIC_PASSWORD`，消除单次操作 5–6 次重复输密码的痛点。
- **[P0-3] 云端回推前 `--dry-run` 预演**：`prune` 在执行破坏性 `rclone sync --drive-use-trash=false` 前，先输出 `--dry-run` 计划变更清单并要求二次 `y/N` 确认。
- **[P1-7] 顶层依赖预检**：启动时校验 `rclone`、`jq`、`flock`、`restic`（维护模式）及 GNU `find -regextype`（`pull` 模式），在 Synology/BusyBox 环境下快速报错并给出修复指引。

---

## v2.7 (2026-12-10) — 实机测试与审计优化版

基于 Debian 13 (trixie, kernel 6.12) 1c1g VMware 实机测试与首轮审计报告修复：
- **`03_vps_verify.sh` [P0]**：修复 `nft list table inet host_fw | grep -q` 在 `pipefail` 下触发 SIGPIPE (141) 假阴性；新增 Unbound/Docker 开机预热等待、分离 `alpine` 拉取与 DNS 测试、补齐 `sudo` 组与公网监听审计、Chrony 深度检查与 `--strict` 模式。
- **`04_nas_backup_ops.sh` [P0]**：修复 `cmd_restore_test` 中 `EXIT` trap 引用函数内 `local tmp_dir` 在 `set -u` 下报 `unbound variable`；新增 `flock` 并发排他锁、`--keep-last 1` 保底线与测试替身后端告警。
- **`02_vps_harden_stack.sh`**：修复裸 Swap 分区 UUID 单元名 `systemctl mask` 不匹配；增加锁前 DNS 预检、Chrony 5 源与 IPv6 `-4` 自动回退。
- **`01_vps_bootstrap_ssh.sh`**：新增 10 分钟 `ssh-rollback.timer`、可选主机密钥原子重建、既有 `sudo` 组成员盘点与 Debian 13 `adduser --comment` 适配。

---

## v2.6 → 初版脚本套件

- 落地首轮盲审全部 P0–P3 修复：Restic `--keep-within` 抗 `--time` 未来时间投毒、APT `check-apt-upgrade.sh` 真实失败巡检、NAS 48h 死人开关（64 位 hex + `>=200B`）与 20% 骤降拦截、排除 `/locks/**`、`vps-notify.sh` URL 换行净化。
