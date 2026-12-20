# Debian 13 VPS Hardening System -- Architecture & Contract Specification (v4.3.3)

This document is the authoritative design and contract reference for the
**v4.3.3 plugin-based architecture**, intended for maintainers, operators, and
independent audit agents. Since `v4.3.1`, offline/cloud backup tooling has been
decoupled into a separate repository; this repository focuses exclusively on
host security hardening and auditable verification.

---

## 1. Design Goals & Core Principles

1. **Human / Agent Division of Labor**: Human operators run minimal commands and
   interact only at anti-lockout rollback gates or credential/alert-receipt
   prompts. The system automatically writes structured, layered, sanitized
   pure-ASCII evidence for automated audit and troubleshooting.
2. **100% English + Pure ASCII**: All `.sh` scripts, terminal output, logs,
   tests, and documentation strictly use pure ASCII bytes (`0x09`, `0x0A`,
   `0x20-0x7E`) and LF line endings, eliminating locale/encoding breakage on
   minimal cloud images and serial consoles.
3. **Subprocess Isolation**: Every plugin executes in its own subprocess with an
   independent `set -Eeuo pipefail`, independent traps, and PID-scoped temporary
   files, preventing cross-module state or cleanup interference.
4. **Batch Ordering & Plugin Self-Containment**: Two-digit batch prefixes (`00`,
   `10`, `20`, `30`, `40`) encode hard execution ordering. Within a batch,
   plugins run in lexical order and remain idempotent and independently
   re-runnable.
5. **Graded Criticality (`required` vs. `optional`)**: Non-critical failures
   (such as unconfigured webhooks or transient NTS fluctuations) do not
   invalidate the host security baseline. The built-in cross-module
   `system_posture` check is `required`, ensuring extra `UID 0` accounts,
   `/etc/ld.so.preload`, or disabled AppArmor block strict sign-off.
6. **Independent `verify` Subsystem**: `verify` is decoupled from batch order
   and can be invoked at any time (with `root`/`sudo`), delivering a concise
   summary to humans on stdout and a 3-layer evidence tree on disk for agents.

---

## 2. Directory Structure

```text
vps-hardening/
  harden.sh                       # Thin dispatcher (<= 200 lines; 156 lines)
  commands/                       # 6 unordered CLI command modules
    apply.sh                      # Batch-ordered execution engine, flock, traps
    verify.sh                     # Read-only live verification + required system_posture
    bundle.sh                     # Agent deep-audit runner + atomic .tar.xz packager
    netcheck.sh                   # Read-only network/proxy/DoT/NTS preflight
    status.sh                     # Lockless, zero-write saved state viewer
    list.sh                       # Lockless, zero-write plugin metadata lister
  lib/
    common.sh                     # Shared pure-ASCII utilities, sanitization, TTY & DoT checks
  plugins/                        # 12 discrete plugins (8 required + 4 optional)
    00_system_base.sh             # Batch 00 | required
    01_admin_sudo.sh              # Batch 00 | required
    02_openssh_pq.sh              # Batch 00 | required
    10_nftables.sh                # Batch 10 | required
    20_kspp_sysctl.sh             # Batch 20 | required
    20_zram.sh                    # Batch 20 | optional
    20_chrony_nts.sh              # Batch 20 | optional
    20_unbound_dot.sh             # Batch 20 | required
    30_docker_engine.sh           # Batch 30 | required
    30_unattended_upgrades.sh     # Batch 30 | required
    30_debsums.sh                 # Batch 30 | optional
    40_alert_webhook.sh           # Batch 40 | optional
  docs/
    OPERATOR_MANUAL.md            # Step-by-step beginner operator manual
    ARCHITECTURE.md               # This specification
  tests/                          # Non-destructive test suite (5 modules, 167 assertions)
    run_all.sh
    01_static_and_contract.sh
    02_orchestrator_and_locking.sh
    03_verify_subsystem.sh
    04_sanitization_and_pty.sh
    06_v410_regressions.sh
  AGENTS.md
  README.md
  CHANGELOG.md
  LICENSE
  SHA256SUMS
```

---

## 3. Plugin Criticality Criteria

Every existing or future plugin determines `PLUGIN_CRITICALITY` along two axes:

1. **Control Plane**: Failure or misconfiguration could cause loss of VPS
   administrative access, lockout, or privilege-escalation boundary failure.
2. **Attack Surface**: Directly governs exposed ports, kernel exploit surface,
   DNS trust boundaries, or container escape isolation.

- Meets either axis -> `PLUGIN_CRITICALITY=required` (failure marks `apply` as
  `FAILED` and halts subsequent batches).
- Meets neither axis -> `PLUGIN_CRITICALITY=optional` (failure logs a warning
  and continues; if all `required` plugins succeed, final outcome is
  `PASS_DEGRADED`).
- **Fail-Closed Default**: Missing or invalid `PLUGIN_CRITICALITY` is forced to
  `required`.

---

## 4. Plugin Subprocess Contract

Every executable `.sh` under `plugins/` must implement 3 subcommands:

| Subcommand | Behavior & Constraints | Exit Codes |
| :--- | :--- | :--- |
| `<plugin> meta` | Strictly read-only; prints `PLUGIN_ID`, `PLUGIN_BATCH` (2 digits), `PLUGIN_CRITICALITY`, `PLUGIN_DESCRIPTION` | `0`=valid; non-`0`=reject |
| `<plugin> apply` | Idempotently applies hardening; interactive prompts use `tty_read`/`tty_confirm` (`/dev/tty` with safe `stdin` fallback); temp files must be cleaned up | `0`=success; non-`0`=failure |
| `<plugin> verify <detail_file>` | Strictly read-only on host config and state; probes live system state and writes evidence to `<detail_file>` | `0`=`PASS`, `1`=`FAIL`, `2`=`DEGRADED`, `3`=`NOT_APPLIED` |

---

## 5. Orchestrator (`harden.sh`) State Machine, Locking & Logging

### 5.1 Locking & Write Boundaries
- `list`, `status`, and `apply --dry-run` perform **zero disk writes**: no
  `flock`, no temp files, no log dirs. If `status` encounters unreadable state
  files or parent directories (`0700`), it fails closed (`rc=1`) instead of
  printing misleading `PENDING`.
- `verify` and `bundle` require `EUID == 0` (overridable in unit tests via
  `HARDEN_ALLOW_NONROOT=1`). `verify` never acquires `flock` and never modifies
  system config or plugin state; `--only` match counts are pre-validated before
  creating log dirs or updating `latest-verify`.
- `apply` pre-validates filter match counts (`rc=2`, zero writes on zero
  matches), acquires exclusive `flock -n 9` (`$HARDEN_LOCK_FILE`), and only then
  creates the run log directory and updates `latest-apply`.

### 5.2 State Files & Batch 00 Handoff
- Saved state lives in `/var/lib/vps-hardening/state/<PLUGIN_ID>.env` (`0600`)
  recording `STATUS=DONE|FAILED`, `CRITICALITY`, `EXIT_CODE`, `UPDATED_UTC`, and
  `RUN_ID`.
- Plugins marked `DONE` are skipped by default (`SKIP`). With `--force`, the
  orchestrator deletes the old state file fail-closed before re-running.
- Completing Batch `00` prints a clear reminder to switch to the new admin user
  and reboot if `/var/run/reboot-required` is present; running
  `sudo ./harden.sh apply` afterward resumes cleanly from Batch `10`.

### 5.3 Unified Sanitization & Pure-ASCII Logs
- Each `apply` run creates `/var/log/vps-hardening/apply-<UTC>-pid<PID>/`
  (`0700`) and updates `latest-apply`:
  - `summary.env`: structured outcome (`PASS|PASS_DEGRADED|FAILED|CANCELLED|SIGNALED`),
    `EXIT_CODE`, `SIGNAL`, `FAILED_PLUGIN`, `SUMMARY_SCOPE=RUN_ONLY`,
    `TOTAL_PLUGINS`, `PLANNED_COUNT`, `FILTERED_OUT_COUNT`, `NOT_RUN_COUNT`,
    `OPTIONAL_FAILED_PLUGINS`, and per-criticality counters.
  - `plugins/<PLUGIN_ID>.log` (`0600`): sanitized pure-ASCII output.
- `sanitize_stream()` enforces 5 sanitization passes:
  1. Strips ANSI CSI sequences (including private `?` mode), normalizes UTF-8
     arrow to `->`, strips `\r` and all non-ASCII bytes;
  2. Redacts `https://user:pass@host` -> `https://***:***@host`;
  3. Redacts URLs containing `webhook|hook|bot|token|key` and `ntfy.sh` /
     `api.day.app` endpoints -> `[REDACTED_URL]`;
  4. Redacts sensitive query parameters (`token`, `key`, `sig`, `secret`,
     `X-Amz-Signature`, etc.) -> `[REDACTED]`;
  5. Redacts `Authorization: Bearer ...` and double-quoted, single-quoted,
     ANSI-C `$'...'` (including escaped `\'`), and unquoted `PASSWORD/PASSWD/
     SECRET/TOKEN/API_KEY/WEBHOOK_URL` values -> `[REDACTED]`.

---

## 6. Independent `verify` Subsystem

| Mode | Any `required` `FAIL` | Any `required` `NOT_APPLIED` | Any `required` `DEGRADED` | Only `optional` non-PASS | All PASS |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Default (`verify`) | `OVERALL=FAIL` (`rc=1`) | `OVERALL=INCOMPLETE` (`rc=0`) | `OVERALL=PASS_DEGRADED` (`rc=0`) | `OVERALL=PASS_DEGRADED` (`rc=0`) | `OVERALL=PASS` (`rc=0`) |
| Strict (`verify --strict`) | `OVERALL=FAIL` (`rc=1`) | Promoted to `FAIL` -> `OVERALL=FAIL` (`rc=1`) | Blocked -> `OVERALL=FAIL_DEGRADED` (`rc=2`) | Non-blocking -> `OVERALL=PASS_DEGRADED` (`rc=0`) | `OVERALL=PASS` (`rc=0`) |

- **Human stdout**: `<= 25` lines pure-ASCII table grouped by `[REQUIRED]` and
  `[OPTIONAL]`, ending with `OVERALL` (full `req` and `opt` counts including
  `opt_na`) and `AGENT_EVIDENCE_DIR`.
- **Agent disk tree** (`/var/log/vps-hardening/verify-<UTC>-pid<PID>/` +
  `latest-verify`):
  1. `summary.env` (overall verdict, `EXIT_CODE`, counts, kernel, `LATEST_APPLY_ID`);
  2. `checks.tsv` (`id | criticality | status | summary | detail_file`);
  3. `details/<id>.txt` (per-plugin live evidence + `required` `system_posture`;
     `verify --strict` syncs promoted `NOT_APPLIED -> FAIL` headers with
     `ORIGINAL_STATUS=NOT_APPLIED` and `STRICT_OVERRIDE=1`).

---

## 7. Key Hardened Defenses

- **PTY & No-CTTY Safety**: `safe_timeout()` wraps `timeout --foreground "$@" </dev/null`;
  `tty_read()` probes `/dev/tty` via `{ true </dev/tty >/dev/tty; } 2>/dev/null`
  and falls back cleanly to `stdin` when no controlling terminal exists.
- **Anti-Lockout Admin & SSH Flow**: `01_admin_sudo.sh` requires `passwd -S == P`
  (with 3-try interactive retry) before removing `90-cloud-init-users`;
  `/root/.ssh/authorized_keys` removal and verification belong to
  `02_openssh_pq.sh` after Gate 2 confirms new admin SSH + `sudo`.
- **OpenSSH Dual-Stack Loopback & Port 22 Architecture**: TCP 22 is intentionally
  retained (hardcoded in `10_nftables.sh` and `bundle.sh`) with `PerSourcePenalties`
  (`32:64`), `PerSourcePenaltyExemptList 127.0.0.0/8,::1/128`, and
  `PermitOpen 127.0.0.1:* [::1]:*`. `fail2ban` is intentionally omitted because
  kernel `nftables` rate limiting + OpenSSH 10.0 `PerSourcePenalties` cover SSH
  synchronously with zero extra root Python daemon.
- **Atomic `nftables` & Rollback**: Never runs `flush ruleset`; stages configs
  in temp files verified by `nft -c -f` before atomic install; Gate 3 rejection
  immediately restores rollback rules and stops `nft-rollback.timer`.
- **DoT Validation & Trust Anchor**: `resolve_dot_upstreams()` in `lib/common.sh`
  enforces port (`1..65535`) and IPv4 octet (`0..255`) bounds across both
  `netcheck` and `20_unbound_dot`; `unbound-helper root_trust_anchor_update` runs
  before `unbound-checkconf`.
- **36-Key KSPP & AppArmor**: `00_system_base.sh` explicitly installs `apparmor`
  and verifies `aa-status`/`apparmor_parser`; `20_kspp_sysctl.sh` pre-checks
  `/proc/sys/kernel/unprivileged_userns_clone` before writing disk and skips the
  4 `net.ipv6.*` keys if `/proc/sys/net/ipv6` is absent.
- **Single-Key Atomic Docker GPG Verification**: `verify_single_gpg_key()`
  asserts exactly one `pub:` key matching the exact primary fingerprint before
  atomic install; `verify` checks `userns`, `apparmor`, `/srv/*` `0750`, and
  zero non-root `docker` group members.
- **End-to-End Webhook Delivery Confirmation**: `40_alert_webhook.sh` requires
  HTTP `^2[0-9][0-9]$` and interactive operator `y/n` confirmation (rollback on
  `n`), and verifies `600:root:root` on `/etc/alert-webhook.env` and
  `700:root:root` on helper scripts.

---

## 8. Audit & Test Scope Boundaries

1. **Automated Regression Invariants (`tests/run_all.sh`: 5 modules, 167 assertions)**:
   Static syntax/LF/ASCII/`0755`/thin-orchestrator/backup-decoupling checks;
   orchestrator batching, `flock`, fail-closed `status`, and `--force`; `verify`
   strict promotions and `system_posture` AppArmor gating; `sanitize_stream`,
   PTY `script(1)`, `setsid` no-CTTY fallback, and `SIGTERM` handling; and
   v4.1.0--v4.3.3 regression vectors.
2. **Explicitly Out of Scope**:
   Offline/cloud backup tooling (separate repository), non-Debian 13 distros or
   non-official kernels, external Windows/PowerShell host wrappers, and
   corrupted root filesystems.

---

## 9. `bundle` Deep-Audit Rubric (v4.3.3)

| `DEEP_AUDIT_OVERALL` | Trigger Condition | Default Exit Code | `--allow-degraded` Exit Code |
| :--- | :--- | :---: | :---: |
| `PASS` | `VERIFY_STRICT_RC=0`, `SSH_AUDIT_STATUS=PASS`, `DEBSUMS_RC=0`, `DOCKER_DNS_RC=0` | `0` | `0` |
| `DEGRADED` | No `FAIL` items, but `VERIFY_STRICT_RC=2`, or `SSH_AUDIT_STATUS` is `WARN`/`CONNECTION_ERROR`/`SKIPPED`/`UNKNOWN`, or `DEBSUMS_RC=skipped` / `DOCKER_DNS_RC=skipped` | `2` | `0` |
| `FAIL` | `VERIFY_STRICT_RC` not in `{0,2}`, or `DEBSUMS_RC` non-zero (not `skipped`), or `SSH_AUDIT_STATUS=FAIL` (`rc=3`), or `DOCKER_DNS_RC` non-zero (not `skipped`) | `1` | `1` |
| `SKIPPED` | Explicit `--skip-deep` (pack existing logs only) | `0` | `0` |

Regardless of verdict, `bundle` always writes the atomic `.tar.xz` archive,
prints `BUNDLE_COMPLETE=1`, `DEEP_AUDIT_OVERALL`, `BUNDLE_PATH`, and
`BUNDLE_SHA256`, and never modifies permissions on an existing `--out` directory.
