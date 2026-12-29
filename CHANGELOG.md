# Changelog -- Debian 13 VPS Hardening System

## v4.4.2 (SSH Auth Anomaly Watcher, IPv4-Pinned Webhook & 3-Day Unbound Resilience)

Security hardening release driven by Test2 external audit arbitration on top of
`05a0557` (keeps exact 12-plugin count, zero `.github/*` modifications, 100%
English + pure ASCII LF):

- **Unbound RFC 8767 Resilience Extended (`plugins/20_unbound_dot.sh`)**:
  Extended `serve-expired-ttl` from `86400` (1 day) to `259200` (3 days) so
  low-frequency admin hosts do not evict cached records between sessions.
- **Webhook IPv4 Pinning, Identity Redaction & Timing Jitter (`plugins/40_alert_webhook.sh`)**:
  - Pinned all 4 `curl` branches (`ntfy`, `telegram`, `gotify`, `bark`) in
    `/usr/local/sbin/vps-notify.sh` with `-4` to avoid dual-stack IPv6 leaks
    under root UID.
  - Redacted `${PAM_USER}` to `acct=admin` in `/usr/local/sbin/ssh-login-notify.sh`
    and added non-blocking random delay (`HARDEN_SSH_NOTIFY_JITTER_MAX`, default
    `20`, effective `5-24s` delay via `(RANDOM % jmax) + 5`; `0` disables delay)
    inside `systemd-run --no-block`. Both `HARDEN_SSH_NOTIFY_JITTER_MAX` and
    `HARDEN_SSH_ALERT_COOLDOWN` can be persisted in `/etc/alert-webhook.env`
    (sourced only when verified `600:root:root`; explicit process env overrides
    still take precedence).
- **Out-of-Band SSH Auth Failure & Preauth Probe Watcher (`plugins/40_alert_webhook.sh`, `commands/bundle.sh`)**:
  - Added `/usr/local/sbin/ssh-auth-watch.sh` (`0700 root:root`) and
    `harden-ssh-auth-watch.{service,timer}` (`OnBootSec=2min`,
    `OnUnitActiveSec=5min`) inside the existing `40_alert_webhook` plugin without
    touching `/etc/pam.d/sshd` `auth` or whitelisting `127.0.0.1` / `::1`.
  - Preserves `/var/lib/vps-hardening` at strict `0700` (`install -d -m 0700`
    in both plugin setup and the watcher's cursor-directory helper).
  - Emits pure-ASCII aggregated counts (`auth_fail`, `invalid_user`,
    `preauth_probe`) with zero raw usernames/IPs, at-most-once cursor delivery
    semantics, and a `300s` cooldown window (`HARDEN_SSH_ALERT_COOLDOWN`).
  - `commands/bundle.sh` writes its PID into `/run/vps-harden-ssh-audit.lock`
    around `ssh-audit -n 127.0.0.1` (the watcher ignores stale locks whose PID
    is no longer alive), waits `1s` for async journald flush, and drains all
    pending `ssh.service` entries through the cursor (`--cursor-file` without
    `-n 0`) before removing the lock so operator self-tests do not trigger false
    alarms.
  - `cmd_verify()` enforces `700:root:root` / existence for `ssh-auth-watch.sh`,
    `curl -4` pinning (`notify-not-ipv4-pinned`), and timer enabled/active state.
- **Upgrade Note for Existing v4.4.1 Hosts**:
  Re-apply the two modified plugins (`sudo ./harden.sh apply --only 20_unbound_dot --force`
  and `sudo ./harden.sh apply --only 40_alert_webhook --force`, which runs the
  webhook self-test and receipt prompt), then run `sudo ./harden.sh verify`.
- **Regression Suite Extended (`tests/06_v410_regressions.sh`)**:
  Updated `serve-expired-ttl: 259200` check and added Test 27 covering Webhook
  `-4` pinning, `acct=admin` redaction, `0700` state-dir enforcement, `bundle.sh`
  full cursor drain, active/stale audit lock gating, deterministic `journalctl`
  cursor seeding & advancement, normal-login zero false positives, redacted
  aggregated anomaly alerts, and `300s` cooldown suppression (total: 5 modules,
  174 assertions).

## v4.4.1 (Docker 29.10.2 Baseline, Batch 00 Reboot Check, /opt Install Flow & Test Isolation)

Maintenance hardening and operator-UX release based on `9cce3ea` (zero `.github/*`
modifications; all runtime scripts and docs remain 100% English + pure ASCII LF):

- **Docker Engine Minimum Baseline Raised (`plugins/30_docker_engine.sh`)**:
  Raised the required Docker Engine floor from `>= 29.3.1` to `>= 29.10.2` in
  both `cmd_apply` and `cmd_verify` (`docker-ver<29.10.2:<ver>`) to cover 2026
  `AF_ALG`/containerd/BuildKit security patches while retaining the `5:29.*` pin.
- **Automatic Batch 00 Reboot-Required Indicator (`commands/apply.sh`)**:
  `print_batch00_handoff()` now checks `/var/run/reboot-required` directly and
  prints an explicit `NEED REBOOT` warning or `NO REBOOT NEEDED` info line,
  alongside the `/opt/vps-hardening` continuation command.
- **Streamlined Operator Manual Flow (`docs/OPERATOR_MANUAL.md`)**:
  Added an explicit `apt update && apt install -y curl` + `curl --version`
  preflight before downloading releases, moved the recommended extraction path
  from `/root` to `/opt/vps-hardening` with `chmod -R a+rX /opt/vps-hardening`
  (eliminating the post-Batch-00 copy to `/home/<admin_user>` while preserving
  `0644` permissions on non-script files), and restored the explicit
  `test -f /var/run/reboot-required` check command in Step 3.
- **Non-Destructive Test Isolation & Dynamic Version Check (`tests/06_v410_regressions.sh`)**:
  - Test 22 now isolates `/etc/nftables.conf`, `/etc/systemd/system/nftables.service.d`,
    `/run/systemd/system`, and a stub `systemctl` inside `${TMP}/nft_test`,
    guaranteeing zero real filesystem writes or `daemon-reload` when running
    `./tests/run_all.sh` as `root` on a systemd VPS.
  - Test 25 now reads `HARDEN_VERSION` dynamically from `lib/common.sh` and
    validates `harden.sh`, `commands/*.sh`, and present top-level docs
    (`README.md`, `CHANGELOG.md`) safely across full clones, minimal `tar.gz`,
    and human `zip` bundles.
  - Added Test 26 verifying Docker `>= 29.10.2` floor enforcement and Batch 00
    `/var/run/reboot-required` handoff detection (total: 5 modules, 173 assertions).

## v4.4.0 (Docker-Safe nftables, Guarded Skip, DNS Resilience & Journald Retention)

Targeted OS-baseline hardening release driven by real-host simulation and
independent security audit findings (zero business/proxy coupling; all runtime
scripts and docs remain 100% English + pure ASCII LF):

- **Docker-Safe `nftables.service` `ExecStop` Drop-in (`plugins/10_nftables.sh`)**:
  Debian 13's stock `nftables.service` runs `ExecStop=/usr/sbin/nft flush ruleset`,
  which silently wipes Docker `ip nat`/`ip filter` tables on `systemctl restart nftables`.
  `10_nftables.sh` now installs `/etc/systemd/system/nftables.service.d/no-flush-all.conf`
  via an idempotent `install_docker_safe_dropin()` helper overriding `ExecStop`
  with `ExecStop=-/usr/sbin/nft delete table inet host_fw` (the `-` prefix
  prevents stop errors when the table is absent). On existing hosts that hit
  `GUARDED_SKIP`, `install_docker_safe_dropin()` still runs under root+systemd
  before exiting `75` so upgrades never stall on `missing:nftables-no-flush-dropin`.
- **Non-Destructive `GUARDED_SKIP` Exit Contract (`plugins/10_nftables.sh`, `commands/apply.sh`)**:
  `10_nftables.sh` now recognizes the explicit `# vps-hardening:externally-managed`
  comment marker alongside `cn_ipv4`/`dport 443` and exits with reserved code `75`
  (`GUARDED_SKIP`) instead of `1`. `commands/apply.sh` treats `rc=75` as a
  non-fatal guarded skip, preserving `STATUS=DONE` (with `GUARDED_SKIP=1`) in the
  state file instead of overwriting it with `STATUS=FAILED`.
- **Baseline Firewall Defense-in-Depth (`plugins/10_nftables.sh`)**:
  Added `ip protocol tcp ip hdrlength > 5 counter drop` in `chain input` (before
  `ct state established,related accept`) to drop IPv4 TCP packets with IP options,
  and added outbound/forward rejection for high-risk mail/SMB ports
  `{ 465, 587, 135, 137-139, 445 }` while preserving the standalone
  `tcp dport 25 reject` line.
- **Unbound RFC 8767 Resilience & Lab Upstream Guard (`plugins/20_unbound_dot.sh`)**:
  Enabled `serve-expired: yes` (`serve-expired-ttl: 86400`,
  `serve-expired-client-timeout: 1800`) in `00-hardening.conf` so transient
  upstream DoT stalls do not break local resolution. `cmd_verify` now flags
  loopback (`127.0.0.0/8`, `::1`) or RFC1918 private `forward-addr` entries as
  `DEGRADED (lab-private-dot-upstream)` by default to prevent lab DNS configs
  from leaking into production; local lab simulations can explicitly opt in with
  `HARDEN_ALLOW_LAB_DOT=1` when running `verify --strict`.
- **Journald Retention Cap & Explicit UTC Reboot Clarity (`plugins/30_unattended_upgrades.sh`)**:
  Added configurable `MaxRetentionSec` (default `7day` via
  `HARDEN_JOURNAL_RETENTION`) to `/etc/systemd/journald.conf.d/00-limits.conf`
  with strict systemd timespan validation and `cmd_verify` enforcement
  (`missing:journald-max-retention`). Preserved the globally neutral `04:30`
  default for `HARDEN_REBOOT_TIME` while explicitly labeling the reboot and guard
  windows as UTC so operators in non-UTC timezones can tune `HARDEN_REBOOT_TIME`
  intentionally.
- **Test suite**: 5 modules / 172 assertions PASS.

## v4.3.3-baseline (Public GitHub Repository Baseline)

- Converted all `HEAD` repository documentation (`README.md`, `CHANGELOG.md`,
  `docs/ARCHITECTURE.md`) to 100% English + pure ASCII (LF) to match the
  pure-ASCII shell runtime (earlier historical commits remain in Git history for
  design traceability).
- Added `docs/OPERATOR_MANUAL.md`: beginner-friendly step-by-step operator guide
  for standard Debian 13 KVM VPSes, including pre-hardening snapshot guidance,
  GitHub Release download/verification instructions, full rollback notes, and
  network/Docker proxy workarounds isolated in Appendix A.
- Added `AGENTS.md`, `SECURITY.md`, `.gitattributes`, expanded `.gitignore`,
  MIT `LICENSE`, and SHA-pinned GitHub Actions workflows (`ci.yml`,
  `release.yml`, `dependabot.yml`) for automated verification and clean
  `git archive` Release packaging (`.tar.gz`, `.zip`, `.sha256`).
- Fixed assertion count typo in `docs/ARCHITECTURE.md` (`166` -> `167`).
- Zero changes to any `.sh` runtime or test script (all 26 `.sh` files remain
  byte-for-byte identical to `v4.3.3`).

## v4.3.3 (Hardened Baseline Release)

Surgical closure patch following `v4.3.2` static and container review (zero
architecture changes; note that `./tests/run_all.sh` validates static contracts,
mocks, and regression behavior offline -- always test on a disposable Debian 13
KVM VM before production use):

- **N-01 (Explicit AppArmor package)**: `plugins/00_system_base.sh` explicitly
  installs `apparmor` and verifies `aa-status` and `apparmor_parser`, preventing
  `verify --strict` failures on minimal cloud images with
  `APT::Install-Recommends=0`.
- **N-02 (Single-owner root key verification & multi-user AllowUsers)**:
  Moved `root-authorized-keys-present` verification to `plugins/02_openssh_pq.sh`
  (matching cleanup ownership), iterated all `AllowUsers` members before
  removing `/root/.ssh/authorized_keys`, and added `PermitOpen` runtime checks.
- **N-03 (KSPP precheck ordering & `ipv6.disable=1`)**: Moved the
  `/proc/sys/kernel/unprivileged_userns_clone` check to the top of `cmd_apply()`
  before writing any files; gracefully skips 4 `net.ipv6.*` keys when
  `/proc/sys/net/ipv6` is absent.
- **N-04..N-08 & P2-2/P2-4**: Added non-root `EUID` gate, temp-file cleanup
  trap, and `SSH_AUDIT_RATE_NOTE` to `commands/bundle.sh`; extended
  `sanitize_stream()` for `$'...\''` escaped single quotes and private CSI
  sequences; tightened `resolve_dot_upstreams()` port (`1..65535`) and IPv4
  octet (`0..255`) validation; added 3-try interactive `passwd` loop in
  `01_admin_sudo.sh`; tightened `40_alert_webhook.sh` verify to `600:root:root`
  and helper scripts to `700:root:root`; added `chain output`/`fd00:ec2::254`
  check in `10_nftables.sh` and `ptbtime2.ptb.de`/unquoted `DAEMON_OPTS`
  handling in `20_chrony_nts.sh`.
- **Test suite**: 5 modules / 167 assertions PASS.

## v4.3.2 (Dual-Audit Hardened Baseline Candidate)

- **F-01**: `bundle --out` only creates non-existent target directories (`0700`)
  and never chmods existing directories such as `/tmp` (`1777`).
- **F-02**: `30_docker_engine.sh` added `verify_single_gpg_key()` asserting
  exactly one `pub:` key matching the exact primary fingerprint before atomic
  install.
- **F-03**: Hoisted `resolve_dot_upstreams()` into `lib/common.sh` shared by
  `netcheck` and `20_unbound_dot` with synchronous error capture.
- **F-04**: `01_admin_sudo.sh` verifies `passwd -S == P` on existing admin
  accounts before removing `90-cloud-init-users`; deferred
  `/root/.ssh/authorized_keys` deletion to `02_openssh_pq` Gate 2 confirmation.
- **F-05 / F-06 / F-07 / F-08 / F-09 / F-10 / F-11..F-16**: Added `::1/128` and
  `[::1]:*` loopback exemptions; single-quote and `ntfy.sh`/`api.day.app`
  redaction; promoted `system_posture` to `required` with AppArmor check; atomic
  `10_nftables` staging + immediate Gate 3 rollback + full table evidence;
  `/dev/tty` open-test fallback in `tty_read()`; IPv6 literal filtering in
  `20_chrony_nts`; full 36-key KSPP verification; non-root `verify` gate;
  `--only` pre-validation; cleaned `30_unattended_upgrades` monitoring; strict
  HTTP `2xx` in `40_alert_webhook`.

## v4.3.1 (Backup Decoupling)

- Decoupled offline/cloud backup tooling (`40_restic_backup.sh`,
  `04_nas_backup_ops.sh`, `05_restic_preflight_a10.sh`, `probe_restic_repo()`,
  `restic`/`rclone` base packages) into a separate repository; converged this
  repo to 12 hardening plugins (8 `required` + 4 `optional`).
- Fixed `commands/bundle.sh` sourcing `commands/verify.sh` and `VERIFY_STRICT_RC=2`
  classification; added interactive operator `y/n` receipt confirmation to
  `40_alert_webhook.sh`, chrony quality gate, and pure-ASCII log normalization.

## v4.3.0

- Fixed `status` fail-closed behavior on unreadable parent directories (`0700`);
  added `bundle` deep-audit rubric, single-pass `ssh-audit` classification,
  live container DNS diagnostic, `20_unbound_dot` full rollback, `verify --strict`
  detail header sync, and URL query-parameter redaction.

## v4.2.0

- Refactored 6 unordered CLI subcommands into `commands/*.sh` keeping
  `harden.sh <= 200` lines; added `harden.sh bundle`; enforced empty `wheel`
  group invariant, IPv6 `/64` SSH rate limiting, and `system_posture` checks.

## v4.1.0 -- v4.0.0

- Complete plugin-based rewrite (`harden.sh` + isolated `plugins/<NN>_*.sh` +
  pure-ASCII runtime + independent `verify` subsystem + `netcheck` + proxy
  passthrough + mandatory off-peak auto-reboot + non-destructive test suite).

## v3.3.2 -- v3.0

- Initial monolithic Debian 13 hardening scripts (`01_vps_bootstrap_ssh.sh`,
  `02_vps_harden_stack.sh`, `03_vps_verify.sh`, `04_nas_backup_ops.sh`) with
  iterative improvements to rollback safety, sanitization, and verification.
