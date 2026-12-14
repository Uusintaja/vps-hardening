# Debian 13 (Trixie) 高敏私人 VPS 加固脚本套件 (v3.3.1)

本压缩包为《01_debian13_docker_hardening_final.md》的配套生产执行脚本（v3.3.1），适用于全新交付的 **Debian 13 "Trixie" (x86_64)** KVM VPS（无外层云安全组，主机原生 `nftables` 为唯一防线）及本地 NAS 抗勒索备份节点。

## 文件清单

| 文件 | 运行位置 | 权限 | 用途 |
| :--- | :--- | :--- | :--- |
| `01_vps_bootstrap_ssh.sh` | VPS | `root` | Phase 0 + Phase 1：交房盘点、云代理收紧、冻结 cloud-init、UTC、创建管理员、sudoers/PAM、OpenSSH 10.0+ 抗量子硬化（带 10 分钟自动回滚） |
| `02_vps_harden_stack.sh` | VPS | `sudo` | Phase 2 ~ 6：nftables（带 5 分钟自动回滚）、KSPP + zram、Unbound DoT+DNSSEC、Chrony NTS、Docker Engine 29.x、自动补丁、4 平台告警、Restic 备份 |
| `03_vps_verify.sh` | VPS | `sudo` | Phase 7：重启后 10 项持久化终审验收（支持 `--strict`） |
| `04_nas_backup_ops.sh` | 本地 NAS | 普通/备份用户 | 三端零知识抗勒索备份闭环：`pull`（每日无密码冷拉取 + 48h 死人开关）、`prune`（月度人工瘦身 + `--dry-run` 回推）、`restore-test`（抽样还原） |
| `AGENT_RUNBOOK.md` | 控制端 | 只读 | 给执行型 AI Agent 使用的精简硬约束执行规范（红线、停机条件、凭据隔离与人工闸门） |
| `CHANGELOG.md` | — | — | v2.6 → v3.3.1 完整变更记录 |
| `SHA256SUMS` | — | — | 包内所有脚本与文档的 SHA-256 校验值 |

## 快速部署步骤

1. **校验完整性**
   ```bash
   sha256sum -c SHA256SUMS
   chmod +x 01_vps_bootstrap_ssh.sh 02_vps_harden_stack.sh 03_vps_verify.sh 04_nas_backup_ops.sh
   ```

2. **前置确认（防自锁铁律）**
   - 实测云商网页 VNC / 串行控制台可用。
   - 确认本地 SSH 客户端支持 `mlkem768x25519-sha256`（**Windows 自带 OpenSSH 9.5p2 不支持**，请使用 Win32-OpenSSH 10.4+ / Git OpenSSH 10.3+ / NyaTerm 2.0.9+）。

3. **VPS 端执行顺序**
   ```bash
   # 阶段 1（以 root 运行；若提示内核升级，完成后立即 reboot）
   ./01_vps_bootstrap_ssh.sh

   # 阶段 2 前先预置 Restic 主密码（0600 root:root，抄录进离线 Vaultwarden 后清屏）
   sudo install -d -m 0700 /etc/restic && sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/restic/pass'

   # 阶段 2（以新建普通管理员通过 sudo 运行；若中途因网络中断，直接重跑将自动跳过已完成阶段）
   sudo ./02_vps_harden_stack.sh
   # 可选：查看阶段进度 / 强制重跑指定阶段
   sudo ./02_vps_harden_stack.sh --status
   sudo ./02_vps_harden_stack.sh --force-phase phase5_docker
   sudo reboot

   # 阶段 3（重启后终审验收）
   sudo ./03_vps_verify.sh --strict
   ```

4. **NAS 端执行顺序**
   - 修改 `04_nas_backup_ops.sh` 顶部变量（`RCLONE_CONFIG`、`REMOTE_REPO`、`MIRROR`、`MAX_DAILY_TRANSFER`）。
   - **安全铁律**：严禁在 NAS 磁盘存放 Restic 主密码；日常 `pull` 定时任务零密码运行，`prune` 与 `restore-test` 仅在人工值守时从离线 Vaultwarden 交互粘贴一次主密码（仅驻留进程内存，退出自动清除）。
   ```bash
   ./04_nas_backup_ops.sh pull          # 每日定时任务（紧接 NAS 只读快照）
   ./04_nas_backup_ops.sh restore-test  # 定期抽样还原演练
   ./04_nas_backup_ops.sh prune         # 月度人工空间回收
   ```
