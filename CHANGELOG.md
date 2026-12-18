# Changelog — Debian 13 VPS Hardening System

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
- 将原 `harden.sh` 中 6 个无执行优先级的 CLI 子命令拆分为独立模块 `commands/{apply,verify,bundle,netcheck,status,list}.sh` 按需加载，`harden.sh` 重新收敛为 156 行薄总控分发入口，与按数字批次排序的 `plugins/<NN>_*.sh` 职责彻底解耦。
- `tests/01_static_and_contract.sh` 新增薄总控行数红线（`<= 200` 行）与 `commands/` 无数字前缀契约断言。 (2026-12-15) — Agent Deep-Audit Bundler, SOP Parity & R-01..R-04 Polish
Based on real-host v4.1.0 testing (`report-4.1.0-findings.md`) and SOP v2.6 Final retrospective:

### New Agent-Oriented Capability
- **`harden.sh bundle` (`harden.sh`, `plugins/00_system_base.sh`)**:
  - Runs fresh `verify --strict` plus heavy deep-audit checks (`ssh-audit`, `debsums -s`, container-to-host Unbound DNS via `alpine nslookup`, and full sanitized host posture snapshot) into `${LOG_BASE}/deep-audit-<UTC>-pid<PID>/` (symlinked as `latest-deep-audit`).
  - Packs the entire `$LOG_BASE` directory into a single `.tar.xz` archive (excluding nested `*.tar.xz`), prints `BUNDLE_COMPLETE=1`, exact absolute `BUNDLE_PATH`, size, and `BUNDLE_SHA256` for immediate `scp` download to local Agent workflows. Supports `--skip-deep` and `--out <dir>`.
  - Added `ssh-audit` and `xz-utils` to `00_system_base.sh` base packages.

### SOP v2.6 Security Baseline Parity
- **Empty `wheel` Group & Root Key Cleanup (`plugins/01_admin_sudo.sh`)**: Restored original SOP v2.6 invariant keeping `wheel` group empty (no longer adding `admin_user` to `wheel`, draining all non-root `wheel` members, and failing `verify` if `wheel` is non-empty) so all privilege escalation is forced through `sudo` (`/var/log/sudo.log`); removes residual `/root/.ssh/authorized_keys` once `admin_user`'s key is verified present.
- **IPv6 `/64` SSH Rate Limit (`plugins/10_nftables.sh`)**: Restored `ip6 saddr & ffff:ffff:ffff:ffff::` `/64` prefix aggregation and `update ... counter drop` semantics for SSH rate limiting.
- **Zero-Cost Host Posture Checks (`harden.sh`)**: Added `/etc/ld.so.preload` non-empty check, UID 0 account uniqueness check, and `aa-status --enabled` (AppArmor) check to `system_posture`.

### Diagnostics & Network Polish (R-01 .. R-04)
- **R-01 (`lib/common.sh`, `plugins/40_restic_backup.sh`)**: `probe_restic_repo()` now returns distinct `rc=12` for wrong password / no matching key and captures sanitized `RESTIC_PROBE_LAST_ERR`, cleanly separating password mismatches from network/proxy/timeout errors.
- **R-02 & R-04 (`harden.sh netcheck`)**: Explicit IPv4 NTS-KE TCP/4460 checks (`162.159.200.1`, `192.53.103.108`) with informational IPv6 check (eliminating false-alarm IPv6 jitter warnings), plus graceful TCP/443 fallback when `curl` is not yet installed.
- **R-03 (`plugins/20_unbound_dot.sh`)**: Automatically sets `do-not-query-localhost: no` only when `HARDEN_DOT_UPSTREAMS` explicitly targets loopback (`127.*` or `::1@`), enabling clean local relay testing with zero production impact.
- **Test Suite (`tests/05_restic_preflight_a10.sh`, `tests/06_v410_regressions.sh`)**: Added regressions for R-01 `rc=12`, empty `wheel`, IPv6 `/64` `update`, loopback DoT auto-allow, and `harden.sh bundle` `.tar.xz` creation & recursion exclusion.

## v4.1.0 (2026-12-15) — Real-Host Field Fixes, Network Adaptability & Mandatory Reboot Guard
- Fixed F-01..F-09, F-12, F-14..F-17 from `report-4.0.2-findings.md`, added `netcheck`, proxy propagation, mandatory off-peak auto-reboot + Restic collision guard + 30s stop timeout + post-reboot health webhook, and `06_v410_regressions.sh`.

## v4.0.2 (2026-12-14) — Read-Only Verify & Pre-Apply Polish
- Replaced `unattended-upgrade --dry-run` with read-only `apt-config dump`, added `--no-cache` to Restic probe, Docker >=29.3.1 baseline enforcement, full OpenSSH live verify assertions, and controlled failure-injection test coverage.

## v4.0.1 (2026-12-14) — Cross-Audit Hardening & Security Parity Patch
- Fixed `printf '--- EVIDENCE ---\n'` P0 bug, fail-closed `status` readability, `--strict` `required DEGRADED` (`rc=2`), self-contained `02_openssh_pq`, cloud-init/qemu-ga parity, and fail-closed `rclone.conf`.

## v4.0.0 (2026-12-14) — Disruptive Plugin-Based Architecture Refactor
- Initial pluginized orchestrator (`harden.sh`), 13 subprocess plugins, pure-ASCII English runtime, independent `verify` subsystem, standalone `04_nas_backup_ops.sh`, `docs/ARCHITECTURE.md`, and bundled non-destructive test suite.
