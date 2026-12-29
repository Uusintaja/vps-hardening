# Debian 13 (Trixie) VPS Hardening System (v4.4.1)

A plugin-based, auditable security hardening suite for personal high-sensitivity
**Debian 13 "Trixie" (`x86_64`) KVM VPS** instances running an official Debian 13
kernel (`linux-image-amd64` or `linux-image-cloud-amd64`), where host `nftables`
is the sole network boundary (no external cloud security group assumed).

Every file at current `HEAD` -- scripts, tests, workflows, and documentation --
is **100% English and pure ASCII** (LF line endings) for maximum portability
across minimal images, serial consoles, and automated agents. Earlier
pre-baseline commits remain preserved in Git history for design traceability.

> **Personal Tool & Maintenance Notice**
>
> This is a personal infrastructure tool built for my own Debian 13 VPSes.
> **Forks are very welcome** under the MIT License, and you are free to adapt it
> to your own setup. However, I am lazy about maintaining public repos and **do
> not guarantee reviewing/merging Pull Requests or responding to Issues**.
> Provided strictly **AS IS**, without warranty of any kind -- always test on a
> disposable VM before running on a production server.

---

## Key Features

- **Thin Orchestrator + Modular Plugins**: `harden.sh` (`<= 200` lines) routes to
  6 unordered command modules (`commands/*.sh`) and 12 batch-ordered plugins
  (`plugins/<NN>_*.sh`: 8 `required` + 4 `optional`), each running in an isolated
  subshell with independent `set -Eeuo pipefail` and PID-scoped temp files.
- **Anti-Lockout Rollback Gates**:
  - **Gate 2 (`02_openssh_pq`)**: 10-minute `systemd-run` rollback timer + manual
    double-terminal SSH + `sudo` confirmation before disarming and cleaning
    `/root/.ssh/authorized_keys`.
  - **Gate 3 (`10_nftables`)**: `nft -c -f` syntax pre-check + atomic install +
    5-minute rollback timer + immediate rollback on rejection; never uses
    `nft flush ruleset` (preserves Docker rules).
- **Modern Defense-in-Depth Stack**:
  - OpenSSH 10.0+ with post-quantum KEX (`mlkem768x25519-sha256`), public-key
    only, `AllowUsers`, and native `PerSourcePenalties` (`32:64`).
  - Host `nftables` (`table inet host_fw`) with per-source SSH rate limiting
    (`10/min burst 15`, IPv4 `/32` & IPv6 `/64`), cloud metadata egress block,
    and outbound SMTP port 25 rejection.
  - 36-key KSPP `sysctl` baseline, AppArmor enforcement, Unbound DNS-over-TLS +
    DNSSEC, Chrony NTS time sync, ZRAM swap, Docker Engine `>= 29.10.2` with
    single-key GPG fingerprint verification & `userns-remap`, mandatory off-peak
    unattended security upgrades + reboot (`04:30 UTC`, configurable via `HARDEN_REBOOT_TIME`), `journald` `MaxRetentionSec=7day`, `debsums`, and optional
    webhook alerting with HTTP `2xx` + interactive receipt confirmation (`y/n`).
- **Dual-Consumer Verification & Agent Audit Bundle**:
  - `sudo ./harden.sh verify --strict` produces a concise human summary on stdout
    and a 3-layer sanitized pure-ASCII evidence tree on disk (including the
    built-in `required` `system_posture` audit).
  - `sudo ./harden.sh bundle` runs heavy deep-audit checks (`verify --strict`,
    `ssh-audit`, `debsums -s`, live Docker container DNS lookup, system snapshot)
    and packs `/var/log/vps-hardening/` into an atomic `.tar.xz` with SHA-256.
- **Backup System Decoupled**: Since `v4.3.1`, offline/cloud backup tooling is
  maintained in a separate repository (earlier `40_restic_backup.sh` and
  `04_nas_backup_ops.sh` remain preserved in Git history up to tag `v4.3.0`).

---

## Documentation

- **New to this tool?** Start with the step-by-step beginner guide:
  [`docs/OPERATOR_MANUAL.md`](docs/OPERATOR_MANUAL.md)
  (covers normal VPS setup from scratch, with network/Docker proxy workarounds
  in Appendix A).
- **Architecture, contracts, and audit rubric**:
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **For AI coding / audit agents**:
  [`AGENTS.md`](AGENTS.md)
- **Security policy & reporting**:
  [`SECURITY.md`](SECURITY.md)
- **Version history**:
  [`CHANGELOG.md`](CHANGELOG.md)

---

## Quick Start (Experienced Operators)

```bash
# 1. Verify file integrity and run the non-destructive self-test suite (non-root recommended)
sha256sum -c SHA256SUMS
./tests/run_all.sh

# 2. Check network connectivity and plugin list (read-only, zero disk writes)
./harden.sh netcheck
./harden.sh list

# 3. Phase 1 (as root): base packages, admin user + sudo, OpenSSH PQ (Gate 2)
./harden.sh apply --batch 00

# 4. Log in as your new admin user via SSH, then run remaining batches (10 -> 40)
sudo ./harden.sh apply

# 5. Reboot, wait 10-15 minutes for chrony NTS convergence, then run final sign-off
sudo reboot
# (after reconnecting)
sudo ./harden.sh verify --strict
sudo ./harden.sh bundle
```

---

## Repository Layout

```text
vps-hardening/
  harden.sh               # Thin orchestrator (156 lines, <= 200 line invariant)
  lib/common.sh           # Shared pure-ASCII utilities, sanitization, TTY & DoT validation
  commands/               # 6 unordered CLI command modules (apply, verify, bundle, netcheck, status, list)
  plugins/                # 12 batch-ordered hardening plugins (8 required + 4 optional)
  tests/                  # 5-module, 173-assertion non-destructive verification suite
  docs/
    OPERATOR_MANUAL.md    # Step-by-step beginner operator manual (proxies in Appendix A)
    ARCHITECTURE.md       # System design, plugin contract, state machine, audit rubric
  .github/                # CI verification, Release packaging, and Dependabot workflows
  AGENTS.md               # Invariants and workflow instructions for AI coding/audit agents
  SECURITY.md             # Vulnerability reporting scope and log-sanitization notice
  CHANGELOG.md            # Release history from v3.0 through v4.4.1
  SHA256SUMS              # Recursive SHA-256 manifest
  .gitattributes          # Enforces LF line endings across platforms
  LICENSE                 # MIT License
```

---

## License

Released under the [MIT License](LICENSE).
