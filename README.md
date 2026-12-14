# Debian 13 (Trixie) VPS Hardening System (v4.1.0)

面向高敏个人 **Debian 13 "Trixie" (x86_64)** KVM VPS（无外层云安全组，主机原生 `nftables` 为唯一边界）与本地 NAS 抗勒索备份节点的 **插件化安全加固套件**。

完整设计规范、插件契约与审计边界详见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 快速上手

### 1. 完整性校验与网络预检（零磁盘写入、不加锁）
```bash
sha256sum -c SHA256SUMS
./harden.sh netcheck
./harden.sh list
sudo ./harden.sh status
```
> 注：如处于代理或受限网络环境，可先导出 `HARDEN_HTTP_PROXY` / `HARDEN_HTTPS_PROXY` / `HARDEN_NO_PROXY`（支持自动透传给 `apt-get`、`curl`、`rclone` 并自动脱敏凭据），或通过 `HARDEN_DOT_UPSTREAMS` 指定可达的 DoT 上游。状态文件权限为 `0600 root:root`，非 root 运行 `status` 会 fail-closed 报错提醒加 `sudo`。

### 2. VPS 端分阶段执行
```bash
# 第一阶段（以 root 运行）：执行 Batch 00（基础加固 + cloud-init 禁用 + 管理员/sudo 严格排空 + OpenSSH PQ）
# 完成后自动提示切换到新建管理员账号（若升内核请先 reboot）
./harden.sh apply --batch 00

# 预置 Restic 主密码与 rclone.conf（若需启用 40_restic_backup；主密码抄录进离线 Vaultwarden 后清屏）
sudo install -d -m 0700 /etc/restic && sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/restic/pass'
# 上传 rclone.conf 至 /etc/restic/rclone.conf 并设为 0600 root:root

# 第二阶段（以新建管理员通过 sudo 运行）：自动跳过已 DONE 的 Batch 00，依次完成 Batch 10 -> 40
sudo ./harden.sh apply

# 可选：单独重跑某个可选插件（支持 HARDEN_RESTIC_INIT=1 免交互首次 init）
sudo ./harden.sh apply --only 40_restic_backup --force
```

### 3. 独立验收（随时可跑，人类摘要 + Agent 三层证据包）
```bash
# 中途阶段性检查（未执行项标为 NOT_APPLIED，rc=0）
sudo ./harden.sh verify

# 重启后终审签收：required NOT_APPLIED -> FAIL (rc=1)；required DEGRADED -> FAIL_DEGRADED (rc=2)
sudo ./harden.sh verify --strict
```
`verify` 不会修改系统配置或插件状态，仅在 `/var/log/vps-hardening/latest-verify/` 写入独立证据包（`summary.env` + `checks.tsv` + `details/*.txt`）。

### 4. 运行随包自测套件（非破坏性，建议以非 root 用户运行以覆盖权限测试）
```bash
./tests/run_all.sh
```

### 5. 本地 NAS 侧抗勒索备份闭环
编辑 `04_nas_backup_ops.sh` 顶部路径变量后运行（严禁在 NAS 落盘 Restic 主密码）：
```bash
./04_nas_backup_ops.sh pull          # 每日无密码冷拉取 + 48h 死人开关
./04_nas_backup_ops.sh restore-test  # 定期抽样还原演练（内存输入密码）
./04_nas_backup_ops.sh prune         # 月度人工空间回收（--dry-run 二次确认）
```
