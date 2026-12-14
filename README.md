# Debian 13 (Trixie) VPS Hardening System (v4.0.0)

面向高敏个人 **Debian 13 "Trixie" (x86_64)** KVM VPS（无外层云安全组，主机原生 `nftables` 为唯一边界）与本地 NAS 抗勒索备份节点的 **插件化安全加固套件**。

完整设计规范、插件契约与审计边界详见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 快速上手

### 1. 完整性校验
```bash
sha256sum -c SHA256SUMS
```

### 2. 查看插件清单与当前状态（只读、零副作用）
```bash
./harden.sh list
./harden.sh status
```

### 3. VPS 端分阶段执行
```bash
# 第一阶段（以 root 运行）：执行 Batch 00（基础加固 + 管理员/sudo + OpenSSH PQ 抗量子硬化）
# 完成后自动停靠并提示切换到新建管理员账号（若升内核请先 reboot）
./harden.sh apply --batch 00

# 预置 Restic 主密码（若需启用 40_restic_backup；抄录进离线 Vaultwarden 后清屏）
sudo install -d -m 0700 /etc/restic && sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/restic/pass'

# 第二阶段（以新建管理员通过 sudo 运行）：自动跳过已 DONE 的 Batch 00，依次完成 Batch 10 -> 40
sudo ./harden.sh apply

# 可选：单独重跑某个可选插件（例如补配 Webhook 或 Restic）
sudo ./harden.sh apply --only 40_restic_backup --force
```

### 4. 独立验收（随时可跑，人类摘要 + Agent 三层证据包）
```bash
# 中途阶段性检查（未执行项标为 NOT_APPLIED）
sudo ./harden.sh verify

# 重启后终审签收（required 的 NOT_APPLIED 一律判 FAIL）
sudo ./harden.sh verify --strict
```
Agent 审计证据默认落盘于 `/var/log/vps-hardening/latest-verify/`（`summary.env` + `checks.tsv` + `details/*.txt`）。

### 5. 运行随包自测套件（非破坏性，可在任意 Debian 13 VM 交叉验证）
```bash
./tests/run_all.sh
```

### 6. 本地 NAS 侧抗勒索备份闭环
编辑 `04_nas_backup_ops.sh` 顶部路径变量后运行（严禁在 NAS 落盘 Restic 主密码）：
```bash
./04_nas_backup_ops.sh pull          # 每日无密码冷拉取 + 48h 死人开关
./04_nas_backup_ops.sh restore-test  # 定期抽样还原演练（内存输入密码）
./04_nas_backup_ops.sh prune         # 月度人工空间回收（--dry-run 二次确认）
```
