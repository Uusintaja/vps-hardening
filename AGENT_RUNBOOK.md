# Agent 执行约束手册（AGENT_RUNBOOK — 配合 v3.3.x 脚本使用）

> **受众**：执行 VPS 加固或测试任务的 AI Agent。
> **设计原则**：只写会真正导致失控、自锁、泄密或造假的**硬红线与停机条件**，不堆砌人类官僚审批流程。

---

## 1. 绝对红线（触碰即立即中止并回报人类）

1. **严禁篡改或跳过安全基线**：
   - 禁止降级 SSH `KexAlgorithms`（必须保留 `mlkem768x25519-sha256`）或放宽 `PermitRootLogin` / `PasswordAuthentication`。
   - 禁止调用 `nft flush ruleset`（会清空 Docker 网络表）。
   - 禁止将管理用户加入 `docker` 组。
   - 禁止在 NAS 磁盘写入 Restic 主密码（维持三端零知识模型）。
2. **严禁生产密钥进入 Agent 上下文**：
   - 生产环境的 `root` 逃生密码、管理员密码、私有 Webhook URL/Token、Restic 主密码、Google Drive `rclone.conf` **只能由人类在独立终端输入或通过安全通道下发**。
   - 若本轮仅为 VM 沙箱演练，必须显式使用一次性假凭据，且报告中标注 `[TEST-ONLY]`。
3. **严禁擅自修改已交付脚本**：
   - 执行前先核对 `sha256sum -c SHA256SUMS`。
   - 若脚本报错或卡死，**停止执行并原样上报报错行号、退出码与上下文**，禁止 Agent 自行魔改脚本逻辑继续硬跑。
4. **严禁伪造或掩盖验收结果**：
   - 任何命令非 0 退出、`WARN` 或超时必须如实记录；禁止用 `|| true` 吞掉失败，禁止把未实测项写成 `PASS`。

---

## 2. 必须暂停交由人类操作/确认的 4 个硬闸门

| 闸门 | 触发时机 | 人类必须完成的动作 | Agent 行为 |
| :--- | :--- | :--- | :--- |
| **Gate 0** | 执行 `01` 之前 | 实测云商网页 VNC 可用 + 确认本地客户端支持 PQ KEX | 仅做只读环境盘点，等待人类放行 |
| **Gate 1** | `01` 创建管理员并写入公钥后 | 人类另开新终端实测新用户公钥登录 + `sudo id` | 保持原会话不关闭，等待确认 |
| **Gate 2** | `01` 重载 `sshd` 后（10 分钟回滚中） | 人类用生产客户端实测 PQ KEX 登录与密码登录被拒 | 未收到人类确认前**严禁**输入 `Y` 拆除回滚定时器 |
| **Gate 3** | `02` 加载 `nftables` 后（5 分钟回滚中） | 人类另开新终端实测 SSH 连通 | 未收到人类确认前**严禁**输入 `Y` 拆除回滚定时器 |

> **附**：生产凭据录入点（`passwd root`、告警 Webhook URL、`rclone.conf` 上传与 Restic 主密码抄录）同样必须交由人类独立终端完成。

---

## 3. 异常停机条件（Stop Conditions）

出现以下任一情况，Agent **必须立即停止后续阶段**，保留现场日志并回报人类：
- `01` 或 `02` 任一步骤触发 `ERR` trap 或回滚定时器被触发。
- `02` Phase 4.1 预检提示 Unbound DNSSEC `AD` 失败或关键域名解析失败（首次安装脚本会自动尝试恢复 `systemd-resolved`；已加固主机重跑会恢复原有 Unbound 配置并保持 `unbound` 运行；两种路径停机后均须核查 `systemctl is-active unbound` 与 `/etc/resolv.conf`）。
- `reboot` 后超过 180 秒新管理员 SSH 仍无法连通（禁止盲目强行硬重启多次，立即通知人类通过带外 VNC 介入）。
- `03_vps_verify.sh` 出现任意 `FAIL > 0`（或生产验收要求 `--strict` 时 `WARN > 0`）。

---

## 4. 最小证据回执（每次执行后交付给人类）

Agent 完成全部阶段或触发停机时，只需输出一份简明回执，包含以下 5 项原始证据（严禁贴入任何密码、私钥或 Webhook URL）：
1. **脚本版本与校验**：`sha256sum -c SHA256SUMS` 结果。
2. **关键状态快照**：`uname -r`、`sshd -T | grep -E 'permitrootlogin|passwordauthentication|allowusers|kexalgorithms'`、`swapon --show`。
3. **DNS 与授时快照**：`dig @127.0.0.1 example.com +dnssec`（含 `ad` 行）、`chronyc -N authdata`、`chronyc tracking`。
4. **终审验收输出**：`sudo ./03_vps_verify.sh --strict` 完整原始输出及退出码，以及 `/var/log/vps-hardening/latest-01/summary.env` 与 `/var/log/vps-hardening/latest-02/summary.env`。
5. **偏差与未完成项**：列出任何跳过的可选步骤、遗留 `WARN` 及原因。
