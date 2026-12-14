# Changelog — Debian 13 VPS Hardening System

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
- **V4-P0-01 / V4-P3-04 (`lib/common.sh`, `harden.sh`)**: Replaced `printf '--- EVIDENCE ---\n'` and `printf '--- LISTENING_SOCKETS ---\n'` with `printf '%s\n' ...`. Bash previously parsed leading `---` as an invalid option (`rc=2`), causing all 13 real plugins to exit `2` (`DEGRADED`) and bypass `verify --strict`.

### P1 Fixes
- **V4-P1-01 (`harden.sh`, `README.md`)**: `status` now fails closed (`rc=1`) with an explicit permission-denied error when `$STATE_DIR` or any existing `<plugin>.env` is unreadable (instead of silently displaying `PENDING` with `rc=0`).
- **V4-P1-02 (`harden.sh`, `docs/ARCHITECTURE.md`)**: Strengthened `verify --strict` sign-off gate so `required DEGRADED` blocks sign-off (`OVERALL=FAIL_DEGRADED`, `rc=2`), while `required NOT_APPLIED` promotes to `FAIL` (`rc=1`) and `optional` anomalies remain non-blocking (`PASS_DEGRADED`, `rc=0`).
- **V4-P1-03 (`plugins/02_openssh_pq.sh`)**: Removed hard intra-batch dependency on `01_admin_sudo` state file; `02_openssh_pq` now resolves `AllowUsers` from `HARDEN_ALLOW_USERS` -> `/var/lib/vps-hardening/admin_user` -> existing non-root `sudo`/`wheel` members (with operator confirmation and non-root validation).
- **V4-P1-04 (`tests/03_verify_subsystem.sh`)**: Closed test blind spots by adding direct `write_detail_header` unit tests, `--strict` `required DEGRADED` (`rc=2`) tests, and full real 13-plugin assertions checking `--- EVIDENCE ---`, `--- LISTENING_SOCKETS ---`, zero `invalid option` errors, and `--strict` rejection (`rc=1`) on unhardened hosts.
- **V4-P1-05 (`plugins/00_system_base.sh`, `plugins/01_admin_sudo.sh`)**: Restored v3.3.x security baseline: `/etc/cloud/cloud-init.disabled` creation & verify check, `qemu-guest-agent` RPC tightening (`/etc/qemu/qemu-ga.conf`), interactive `debian` / `90-cloud-init-users` cleanup, and legacy `sudo` group user inventory.
- **V4-P1-06 (`plugins/40_restic_backup.sh`)**: Missing `/etc/restic/rclone.conf` now fails closed (`exit 1`) before enabling timers so `harden.sh` records `STATUS=FAILED` (not `DONE`); added live `probe_restic_repo` check to `cmd_verify`.

### P2 & P3 Fixes
- **V4-P2-01 (`plugins/20_zram.sh`)**: Guarded empty `swap_out` against false-positive `disk-swap-still-active`.
- **V4-P2-02 (`plugins/02_openssh_pq.sh`)**: Restored `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms`, `PerSourcePenalties`, `PerSourceNetBlockSize`, and `PerSourcePenaltyExemptList` + live `sshd -T` verify checks.
- **V4-P2-03 (`plugins/10_nftables.sh`)**: Restored `dport 443` alongside `cn_ipv4` in `/etc/nftables.conf` conflict guard.
- **V4-P2-04**: Restored stronger live `verify` checks in `20_chrony_nts` (>=2 valid NTS peers + tracking/sources), `20_unbound_dot` (`dnssec-failed.org` SERVFAIL + `registry-1.docker.io`), `30_docker_engine` (live `docker info` `userns`, `/srv/*` `0750`, admin not in `docker` group), and `30_unattended_upgrades` (`unattended-upgrade --dry-run` + timers + configs).
- **V4-P2-05 (`lib/common.sh`, `plugins/01_admin_sudo.sh`)**: Extracted `validate_admin_username()` and enforced it on both `HARDEN_ADMIN_USER` env var and interactive input (rejecting `root` and malformed names fail-closed).
- **V4-P2-06 (`docs/ARCHITECTURE.md`)**: Clarified write boundaries (`list`/`status`/`apply --dry-run` zero writes vs `verify` writing only its isolated evidence bundle).
- **V4-P3-01 (`harden.sh`)**: `apply --batch 00` now prints the Batch 00 admin handoff reminder consistently with full `apply`.
- **V4-P3-02 (`plugins/30_docker_engine.sh`)**: Moved `/etc/apt/preferences.d/docker-major-pin` before `apt install` and added post-install version verification.
- **V4-P3-03 (`tests/02_orchestrator_and_locking.sh`)**: Skips `chmod 0555` / `0000` DAC tests cleanly when run as `root` (`CAP_DAC_OVERRIDE`) with explicit guidance to run as non-root.

## v4.0.0 (2026-12-14) — Disruptive Plugin-Based Architecture Refactor
- Initial pluginized orchestrator (`harden.sh`), 13 subprocess plugins, pure-ASCII English runtime, independent `verify` subsystem, standalone `04_nas_backup_ops.sh`, `docs/ARCHITECTURE.md`, and bundled non-destructive test suite.
