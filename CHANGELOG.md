# Changelog -- Debian 13 VPS Hardening System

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
