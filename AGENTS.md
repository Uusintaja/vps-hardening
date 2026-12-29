# AGENTS.md -- Coding & Audit Agent Guidelines

This document defines the hard invariants, architecture boundaries, and
verification workflow for AI coding agents and audit agents working on
`vps-hardening`.

---

## 1. Repository Scope & Target Platform

- **Target Host**: Debian 13 "Trixie" (`x86_64`) KVM VPS with an official Debian
  13 kernel (`linux-image-amd64` or `linux-image-cloud-amd64`) and no external
  cloud security group (host `nftables` is the sole boundary).
- **Backup Decoupled**: Offline/cloud backup tooling (`restic`, `rclone`, NAS
  ops) was removed in `v4.3.1` and moved to a separate repository. **Zero
  references to `restic` or `rclone` may appear in runtime scripts** (enforced
  by `tests/01_static_and_contract.sh`).
- **Out of Scope**: Non-Debian 13 distros, non-`amd64` architectures, custom
  non-Debian kernels missing `/proc/sys/kernel/unprivileged_userns_clone`,
  Windows/PowerShell host wrappers, and `fail2ban` (intentionally omitted;
  replaced by `nftables` per-source rate limits + OpenSSH 10.0+
  `PerSourcePenalties`).

---

## 2. Non-Negotiable Engineering Invariants

1. **100% English + Pure ASCII Everywhere**:
   - All `.sh` runtime/test scripts, terminal messages, log outputs, and repo
     documentation must contain ONLY ASCII bytes (`0x09`, `0x0A`, `0x20-0x7E`),
     pure LF line endings (zero `\r`), and zero BOM.
   - All `.sh` files must have mode `0755`; non-`.sh` files must have mode `0644`.
2. **Thin Orchestrator (`harden.sh <= 200` lines)**:
   - `harden.sh` must stay a thin dispatcher (`<= 200` lines; currently 156).
   - Unordered CLI commands belong in `commands/{apply,verify,bundle,netcheck,status,list}.sh`.
   - Batch-ordered hardening steps belong in `plugins/<NN>_<name>.sh` (12 plugins:
     8 `required` + 4 `optional`).
3. **Plugin Subprocess Contract**:
   - Every plugin must implement `meta`, `apply`, and `verify <detail_file>`.
   - `meta` and `verify` must be strictly read-only on system state.
   - `verify` exit codes: `0=PASS`, `1=FAIL`, `2=DEGRADED`, `3=NOT_APPLIED`.
   - Missing or invalid `PLUGIN_CRITICALITY` must fail closed to `required`.
4. **Security Iron Laws**:
   - **NEVER** execute `nft flush ruleset` anywhere in config or runtime (Docker
     coexistence invariant; only manage `table inet host_fw`).
   - Keep `wheel` group **empty** (`pam_wheel.so use_uid group=wheel` blocks
     direct `su`, forcing all privilege escalation through audited `sudo`).
   - OpenSSH must stay on TCP 22 (hardcoded in `10_nftables.sh` and `bundle.sh`),
     require `AuthenticationMethods publickey`, `PasswordAuthentication no`,
     `PermitRootLogin no`, PQ KEX `mlkem768x25519-sha256`, and loopback
     exemptions (`127.0.0.0/8,::1/128`, `PermitOpen 127.0.0.1:* [::1]:*`).
   - Off-peak unattended security reboot (`04:30 UTC` default, tunable via
     `HARDEN_REBOOT_TIME`) is mandatory (no disable toggle).
   - Docker APT GPG key must pass `verify_single_gpg_key()` (exactly one `pub:`
     key matching exact primary fingerprint) on a temp file before atomic install.
   - `40_alert_webhook` must require HTTP `^2[0-9][0-9]$` AND interactive
     operator `y/n` delivery confirmation (`HARDEN_WEBHOOK_ASSUME_RECEIVED=1`
     override for automation).
   - `system_posture` in `commands/verify.sh` is `required`: extra `UID 0` users
     or `/etc/ld.so.preload` -> `FAIL`; AppArmor not `enabled` -> `DEGRADED`.
5. **Zero-Write & Fail-Closed CLI Rules**:
   - `list`, `status`, and `apply --dry-run` must perform zero disk writes and
     never acquire `flock`.
   - `status` must fail closed (`rc=1`) if state files or parent dirs are
     unreadable -- never print misleading `PENDING`.
   - `verify` and `bundle` require `EUID == 0` unless `HARDEN_ALLOW_NONROOT=1`.
   - `apply --only` and `verify --only` must pre-validate match count before
     creating log dirs or touching `latest-*` symlinks.

---

## 3. Verification Commands (Run After Any Edit)

Run these from the repository root (prefer a non-root user so DAC permission
tests execute instead of skipping):

```bash
# 1. Verify file manifest
sha256sum -c SHA256SUMS

# 2. Run the full 5-module, 174-assertion test suite
./tests/run_all.sh

# 3. Optional static analysis (if shellcheck is installed)
shellcheck -S warning harden.sh lib/*.sh commands/*.sh plugins/*.sh tests/*.sh

# 4. Verify pure-ASCII and LF across the entire repo
python3 -c '
import pathlib, sys
bad = []
for p in sorted(pathlib.Path(".").rglob("*")):
    if not p.is_file() or ".git" in p.parts:
        continue
    b = p.read_bytes()
    if any(x not in (9, 10) and not (32 <= x <= 126) for x in b):
        bad.append(str(p))
if bad:
    print("NON-ASCII:", bad); sys.exit(1)
print("ALL REPO FILES PURE ASCII + LF")
'
```

Whenever any tracked file changes, regenerate `SHA256SUMS` (covering all tracked
files except `SHA256SUMS` itself) before committing or releasing.

---

## 4. Audit Agent Guidance

When auditing a real-host log archive produced by `sudo ./harden.sh bundle`:
1. Start with `latest-deep-audit/summary.env` and `latest-deep-audit/00_verify_strict.txt`.
2. Inspect `latest-verify/summary.env` and `latest-verify/checks.tsv`, then drill
   into `latest-verify/details/<id>.txt` only for non-`PASS` or high-interest items.
3. Check `latest-apply/summary.env` and `latest-apply/plugins/*.log` for warnings
   or skipped batches.
4. Distinguish clearly between **verified runtime evidence** (logs/hashes),
   **static code guarantees**, and **unverified environmental limits** (e.g.,
   private LAN DoT relay vs. public DoT, short chrony observation window,
   webhook end-to-end delivery receipt).
