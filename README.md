# Debian 13 (Trixie) VPS Hardening System (v4.2.0)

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
> 注：如处于代理或受限网络环境，可先导出 `HARDEN_HTTP_PROXY` / `HARDEN_HTTPS_PROXY` / `HARDEN_NO_PROXY`（支持自动透传给 `apt-get`、`curl`、`rclone` 并自动脱敏凭据），或通过 `HARDEN_DOT_UPSTREAMS` 指定可达的 DoT 上游（指向 `127.0.0.1`/`::1` 本地 relay 时自动放行 `do-not-query-localhost: no`）。

### 2. VPS 端分阶段执行
```bash
# 第一阶段（以 root 运行）：执行 Batch 00（基础加固 + cloud-init 禁用 + 管理员/sudo 严格排空 + wheel 置空 + OpenSSH PQ）
./harden.sh apply --batch 00

# 预置 Restic 主密码与 rclone.conf（若需启用 40_restic_backup；主密码抄录进离线 Vaultwarden 后清屏）
sudo install -d -m 0700 /etc/restic && sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/restic/pass'
# 上传 rclone.conf 至 /etc/restic/rclone.conf 并设为 0600 root:root

# 第二阶段（以新建管理员通过 sudo 运行）：自动跳过已 DONE 的 Batch 00，依次完成 Batch 10 -> 40
sudo ./harden.sh apply
```

### 3. 独立验收与 Agent 深度审计打包
```bash
# 轻量只读验收（随时可跑，零副作用）
sudo ./harden.sh verify
sudo ./harden.sh verify --strict

# 面向 Agent 的重型深度审计 + 全量日志 .tar.xz 一键打包
# 执行 ssh-audit / debsums -s / 容器 DNS 实测 / 系统快照，保存到 deep-audit-* 并打包整个 /var/log/vps-hardening/
sudo ./harden.sh bundle
# 如仅打包现有日志不跑重型实测：
sudo ./harden.sh bundle --skip-deep
```
打包完成后终端直接输出 `BUNDLE_PATH` 绝对路径与 `BUNDLE_SHA256`，直接 `scp` 下载交由本地 Agent 分析即可。

### 4. 运行随包自测套件（非破坏性，建议以非 root 用户运行）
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
