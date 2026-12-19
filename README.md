# Debian 13 (Trixie) VPS Hardening System (v4.3.2)

面向高敏个人 **Debian 13 "Trixie" (x86_64)** KVM VPS（官方 Debian 13 内核 `linux-image-amd64` / `linux-image-cloud-amd64`，无外层云安全组，主机原生 `nftables` 为唯一边界）的 **插件化安全加固套件**。

> 注：自 **v4.3.1** 起，离线/云端备份体系已正式从本仓库解耦至独立备份仓库；本仓库专注主机安全加固与可审计验收（12 个离散插件：8 `required` + 4 `optional`，外加内置 `required` 级 `system_posture` 基线检查）。

完整设计规范、插件契约与审计边界详见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 快速上手

### 1. 完整性校验与网络预检（零磁盘写入、不加锁）
```bash
sha256sum -c SHA256SUMS
./harden.sh netcheck
./harden.sh list
sudo ./harden.sh status
```
> 注：如处于代理或受限网络环境，可先导出 `HARDEN_HTTP_PROXY` / `HARDEN_HTTPS_PROXY` / `HARDEN_NO_PROXY`（支持自动透传给 `apt-get`、`curl` 并自动脱敏凭据），或通过 `HARDEN_DOT_UPSTREAMS` 指定可达的 DoT 上游（必须符合 `ip@port#sni` 格式，与 `netcheck` 严格共用同一校验逻辑；指向 `127.0.0.1`/`::1` 本地 relay 时自动放行 `do-not-query-localhost: no`）。

### 2. VPS 端分阶段执行
```bash
# 第一阶段（以 root 运行）：执行 Batch 00（基础加固 + cloud-init 禁用 + 管理员/sudo 严格排空 + wheel 置空 + OpenSSH PQ）
./harden.sh apply --batch 00

# 切换至新建管理员并通过 sudo 续跑：自动跳过已 DONE 的 Batch 00，依次完成 Batch 10 -> 40
sudo ./harden.sh apply
```
> 注：
> - 复用既有无口令云账户时，`01_admin_sudo` 会强制先设置可用口令再移除 `90-cloud-init-users`；`/root/.ssh/authorized_keys` 会在 `02_openssh_pq` Gate 2 确认“新 SSH + sudo 均成功”后再安全移除。
> - `40_alert_webhook` 严格校验 HTTP 2xx 响应后，强制要求操作员交互确认终端设备已**实际收到**告警（`y/n`）；未确认将回滚凭据并中止（自动化场景可通过 `HARDEN_WEBHOOK_ASSUME_RECEIVED=1` 显式跳过）。

### 3. 独立验收与 Agent 深度审计打包
```bash
# 轻量只读验收（需 root / sudo，随时可跑，零副作用）
sudo ./harden.sh verify
sudo ./harden.sh verify --strict

# 面向 Agent 的重型深度审计 + 全量日志 .tar.xz 一键打包
# 依次执行 verify --strict / ssh-audit 127.0.0.1 / debsums -s / 容器 DNS 实测 / 系统快照，
# 归档至 deep-audit-* 并将整个 /var/log/vps-hardening/（排除 *.tar.xz 与 *.tar）原子打包
sudo ./harden.sh bundle
# 如需在存在降级项（如容器 DNS skipped）时仍返回 0：
sudo ./harden.sh bundle --allow-degraded
# 如仅打包现有日志不跑重型实测：
sudo ./harden.sh bundle --skip-deep
```

`bundle` 深度审计判定与退出码：

| `DEEP_AUDIT_OVERALL` | 含义 | 默认退出码 | `--allow-degraded` 退出码 |
| :--- | :--- | :---: | :---: |
| `PASS` | `verify --strict`、`ssh-audit`、`debsums -s`、容器 DNS 全部通过 | `0` | `0` |
| `DEGRADED` | 无 `FAIL` 项，但存在 `verify --strict` 降级（`rc=2`）或重型项为 `WARN`/`SKIPPED` | `2` | `0` |
| `FAIL` | 存在任意 `FAIL` 项（`verify --strict` `rc=1`、`ssh-audit` `rc=3`、`debsums`/`docker_dns` 非 0） | `1` | `1` |
| `SKIPPED` | 使用 `--skip-deep` 仅打包历史日志 | `0` | `0` |

无论判定结果如何，`bundle` 均会完成 `.tar.xz` 打包并在终端输出 `BUNDLE_COMPLETE=1`、`DEEP_AUDIT_OVERALL`、`BUNDLE_PATH` 与 `BUNDLE_SHA256`。如需用普通管理员 `scp` 下载，按终端提示执行 `sudo install -m 0600 -o <admin> <BUNDLE_PATH> /home/<admin>/` 即可。

### 4. 运行随包自测套件（非破坏性，建议以非 root 用户运行）
```bash
./tests/run_all.sh
```
