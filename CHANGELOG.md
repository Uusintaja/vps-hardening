# Changelog — Debian 13 VPS Hardening System

## v4.0.0 (2026-12-14) — 插件化颠覆式重构版

### 架构升级
- **单体拆分 → 薄总控 + 13 个离散子进程插件**：将原 `01_vps_bootstrap_ssh.sh` 与 `02_vps_harden_stack.sh` 彻底拆分为 `harden.sh`（总控）+ `lib/common.sh`（纯 ASCII 底层库）+ `plugins/`（13 个高内聚、幂等、进程隔离的插件），按数字批次 `00 -> 10 -> 20 -> 30 -> 40` 严格有序执行，批次内互无依赖。
- **纯 ASCII 英文运行时**：全部 `.sh` 脚本、提示与日志改为纯 ASCII 英文，彻底消除非 UTF-8 控制台与 `locale` 兼容隐患；`04_nas_backup_ops.sh` 同步升级为纯 ASCII 英文版并保留三端零知识防勒索铁律。
- **分级验收（`required` vs `optional`）**：以“控制权 + 攻击面”为标准划分关键/可选插件，缺失声明默认 fail-closed 为 `required`；可选插件失败记为 `PASS_DEGRADED`，不阻断后续批次，可随时 `--only <id> --force` 补跑。
- **独立 `verify` 观测子系统**：彻底脱离数字依赖排序，随时可调用；支持默认模式（区分 `NOT_APPLIED`）与 `--strict` 终审模式（`required` 的 `NOT_APPLIED` 判 `FAIL`）；同时输出面向人类的一屏摘要表与面向 Agent 的三层证据包（`summary.env` / `checks.tsv` / `details/<id>.txt`）及内置 `system_posture` 巡检。
- **历史实机缺陷根治**：
  - 子进程 PID 级临时文件 + 只读命令无锁无 trap，架构级根治 N7 副作用；
  - 统一 `sanitize_stream()` 同步覆盖 ANSI、URL 凭据、Webhook URL、Bearer 与常见键值凭据（收口 A9 P2）；
  - `probe_restic_repo()` 严格以 `rc=10` + 明确缺仓库提示区分未初始化，彻底修复 v3.3.2 A10 网络/超时/401 假放行；
  - 保留 `safe_timeout()` PTY 免疫（A1）、`flock` 先于日志目录（N1）、哨兵/状态删除 fail-closed（N2）、`/run` 降级明确告警（N5）。
- **随包交付架构文档与非破坏性测试套件**：新增 `docs/ARCHITECTURE.md` 与 `tests/run_all.sh`（5 个测试模块），便于在真实 Debian 13 VM 一键复跑交叉验证并限定审计边界。
