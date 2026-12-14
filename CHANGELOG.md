# Changelog — Debian 13 VPS Hardening System

## v4.1.0 (2026-12-15) — Real-Host Field Fixes, Network Adaptability & Mandatory Reboot Guard
Based on real-host Debian 13 end-to-end manual testing (`report-4.0.2-findings.md`):

### Deterministic Bug Fixes (F-01 .. F-05)
- **F-01 (`plugins/10_nftables.sh`)**: Stripped `#` comments before checking for forbidden `flush ruleset` in `/etc/nftables.conf` (preventing self-comment false positives in `verify --strict`) and scoped `policy drop` assertion specifically to `nft list chain inet host_fw input`.
- **F-02 (`lib/common.sh`, `plugins/40_restic_backup.sh`)**: Added `--no-lock` to `probe_restic_repo()` (`restic --no-cache --no-lock cat config`) so read-only probes never create/leak remote locks on high-latency WAN/Google Drive, and raised default probe timeout from 10s/15s to 30s (`HARDEN_RESTIC_TIMEOUT`).
- **F-03 & F-04 (`plugins/20_unbound_dot.sh`, `plugins/40_alert_webhook.sh`)**: Promoted EXIT trap state variables (`TRANSITION_ACTIVE`, `PENDING_COMMIT`, backup/temp paths) from function-local to script scope with `${VAR:-0}` guards so `set -u` never throws `unbound variable` and `/run` temp/backup cleanup always succeeds.
- **F-05 (`harden.sh`, `plugins/40_restic_backup.sh`)**: Switched orchestrator plugin loops to read `plugins_tsv` on FD 3 (`read -u 3 ... 3<<< "$plugins_tsv"`) so child plugins inherit real stdin instead of EOF; added optional `HARDEN_RESTIC_INIT=1` for non-interactive initial `restic init`.

### Security-First Hardening & Mandatory Reboot Pipeline (F-06, F-09, F-12, F-16)
- **F-06 (`plugins/01_admin_sudo.sh`)**: Immediately drains all non-`admin_user` members from `sudo` and `wheel` groups right after `admin_user` creation, SSH key installation, and `visudo -c` validation; `verify` now strictly fails (`FAIL`) if any extra privileged member remains.
- **F-09 (`plugins/20_kspp_sysctl.sh`)**: Expanded live `verify` sysctl assertions from 5 to 21 core KSPP/network keys.
- **F-12 (`plugins/30_unattended_upgrades.sh`)**: Extended read-only `apt-config dump` verify check to confirm both Debian Security origin and Docker CE origin.
- **F-16 & Mandatory Windowed Auto-Reboot (`plugins/30_unattended_upgrades.sh`, `plugins/40_alert_webhook.sh`)**:
  - Enforces mandatory off-peak unattended reboot (`Automatic-Reboot "true"`, configurable window via `HARDEN_REBOOT_TIME`, default `04:30`; no disable toggle) plus `Remove-Unused-Kernel-Packages "true"` (retaining current + previous kernel for GRUB rollback).
  - Adds `/etc/systemd/system.conf.d/90-harden-fast-reboot.conf` (`DefaultTimeoutStopSec=30s`) for fast 20–35s KVM reboots.
  - Adds `harden-reboot-guard.timer` (5m prior to reboot window) to defer reboot if `restic-backup.service` / `restic-check.service` is active and emit a best-effort pre-reboot webhook notice.
  - Adds `harden-boot-notify.service` in `40_alert_webhook.sh` to send a sanitized post-reboot health summary (kernel, nftables/ssh/unbound/docker states, failed unit count) after boot.

### Lightweight Network Adaptability & Tuning (F-07, F-08, F-14, F-15, F-17)
- **Proxy Propagation (`lib/common.sh`, `harden.sh`)**: Propagates `HARDEN_HTTP_PROXY` / `HARDEN_HTTPS_PROXY` / `HARDEN_NO_PROXY` to `apt-get`, `curl`, `restic`, and `rclone`, keeping loopback in `NO_PROXY` and redacting proxy credentials (including `socks5h://`) in `sanitize_stream`.
- **Network Preflight (`harden.sh netcheck`)**: Read-only zero-write preflight checking HTTPS repos, DoT TCP/853, and Chrony NTS TCP/4460 with actionable hints.
- **F-07 / F-08 / F-15 (`plugins/20_unbound_dot.sh`)**: Added `HARDEN_DOT_UPSTREAMS` override, recent `journalctl -u unbound` diagnostic output on AD probe failure, idempotent `nohook resolv.conf` in `/etc/dhcpcd.conf`, and `so-sndbuf: 0` / `so-rcvbuf: 0` to eliminate kernel buffer warnings.
- **F-14 (`plugins/30_docker_engine.sh`)**: Upgraded Docker GPG `curl` fetch to `--retry 3 --retry-delay 2 --retry-all-errors --connect-timeout 10 --max-time 30`.
- **F-17 (`plugins/10_nftables.sh`)**: Relaxed default SSH new-connection rate limit to `10/minute burst 15` (configurable via `HARDEN_SSH_RATE_LIMIT` / `HARDEN_SSH_BURST`) and added optional `HARDEN_SSH_ALLOWLIST`.
- **Regression Suite (`tests/06_v410_regressions.sh`)**: Added dedicated regression module covering F-01..F-08, F-14..F-16, proxy redaction, FD 3 stdin preservation, and `netcheck`.

## v4.0.2 (2026-12-14) — Read-Only Verify & Pre-Apply Polish
Based on v4.0.1 real-VM cross-audit (`v4.0.1-verification-20261214T111310Z.md`):

### P2 Fixes
- **30_unattended_upgrades (`plugins/30_unattended_upgrades.sh`)**: Replaced `unattended-upgrade --dry-run` in `cmd_verify` (which upstream `2.12` still uses to touch `/var/lib/apt/periodic/unattended-upgrades-stamp` and acquire dpkg locks) with strictly read-only `apt-config dump` effective-config verification, eliminating 48h stale-alert masking and lock contention.
- **Test Suite State Assertions (`tests/03_verify_subsystem.sh`)**: Added controlled copy-tree real-plugin failure injection test (`15_injected_fail.sh` -> exact `REQUIRED_FAIL` delta + `OVERALL=FAIL`) and exact unhardened host `REQUIRED_FAIL` / `REQUIRED_DEGRADED` / `REQUIRED_NOT_APPLIED` count assertions.

### P3 Fixes
- **Restic Zero-Cache Probe (`lib/common.sh`)**: Added `--no-cache` to `restic --no-cache cat config` in `probe_restic_repo()` so `verify` writes zero cache files outside its evidence bundle.
- **Docker >=29.3.1 Baseline & Pin Removal (`plugins/30_docker_engine.sh`)**: Enforced `dpkg --compare-versions ge 29.3.1` in both `apply` and `verify` (independent of pinning), and explicitly removed `/etc/apt/preferences.d/docker-major-pin` when `HARDEN_PIN_DOCKER_29=0`.
- **Full OpenSSH Live Assertions (`plugins/02_openssh_pq.sh`)**: Extended `sshd -T` live `verify` assertions to cover `CASignatureAlgorithms`, `PerSourceNetBlockSize`, `PerSourcePenaltyExemptList`, `AuthenticationMethods`, and `AllowUsers`.
- **CLI & nftables Polish (`harden.sh`, `plugins/10_nftables.sh`)**: `apply --dry-run` now returns `rc=2` on unmatched `--only`/`--batch` filters (zero disk writes), missing `--batch`/`--only` values fail with explicit `rc=2` errors, and `10_nftables.sh` strips inline `#` comments before matching `cn_ipv4`/`dport 443`.

## v4.0.1 (2026-12-14) — Cross-Audit Hardening & Security Parity Patch
Based on real-VM Debian 13 cross-audit (`v4.0.0-verification-20261214T100302Z.md`):

### P0 Fix (Release Blocker)
- **V4-P0-01 / V4-P3-04 (`lib/common.sh`, `harden.sh`)**: Replaced `printf '--- EVIDENCE ---\n'` and `printf '--- LISTENING_SOCKETS ---\n'` with `printf '%s\n' ...`.

### P1–P3 Fixes
- Fail-closed `status` readability check, `--strict` `required DEGRADED` -> `FAIL_DEGRADED (rc=2)`, self-contained `02_openssh_pq` `AllowUsers` fallback, cloud-init/qemu-ga/old-account parity, fail-closed missing `rclone.conf`, zram empty-swap fix, full OpenSSH algorithms/penalties, and comprehensive test coverage.

## v4.0.0 (2026-12-14) — Disruptive Plugin-Based Architecture Refactor
- Initial pluginized orchestrator (`harden.sh`), 13 subprocess plugins, pure-ASCII English runtime, independent `verify` subsystem, standalone `04_nas_backup_ops.sh`, `docs/ARCHITECTURE.md`, and bundled non-destructive test suite.
