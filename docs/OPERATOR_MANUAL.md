# Debian 13 VPS Hardening v4.4.1 -- Operator Manual

A step-by-step, beginner-friendly guide to hardening a fresh **Debian 13
"Trixie" (`x86_64`) KVM VPS** using `harden.sh`.

This manual assumes a **normal VPS with direct internet access**. If your VPS
requires an HTTP/HTTPS proxy or a local DoT relay just to get through package
installation, see **Appendix A** at the end of this document.

---

## Before You Start (Prerequisites)

Make sure you have all 5 items below before touching the VPS:

1. **A VPS snapshot / backup and a maintenance window**: Take a full provider
   snapshot before running any hardening command, and test on a disposable VM
   first if this is your first time using the toolkit.
2. **A fresh Debian 13 (`amd64`) KVM VPS** running an official Debian 13 kernel
   (`linux-image-amd64` or `linux-image-cloud-amd64`).
   - OpenVZ / LXC containers and custom non-Debian kernels are NOT supported.
3. **Working `root` SSH access** (or an initial cloud user with `sudo`) plus
   your VPS provider's web console / VNC handy as an emergency backup.
4. **An Ed25519 SSH key pair on your local computer** (you will paste the
   *public* key during Batch 00; password SSH login will be permanently disabled).
   If you do not have one yet, generate it on your local machine:
   ```bash
   # Works on Linux, macOS, and Windows PowerShell (OpenSSH)
   ssh-keygen -t ed25519 -a 64 -f ~/.ssh/id_ed25519_vps -C "vps-admin"
   ```
   View your public key (keep this text ready to copy-paste):
   ```bash
   cat ~/.ssh/id_ed25519_vps.pub
   ```
   It should start with `ssh-ed25519 AAAA...`.
5. **Optional: A webhook endpoint** (`ntfy`, `telegram`, `gotify`, or `bark`) if
   you want SSH login and boot-health notifications in Batch 40. If you do not
   have one yet, you can skip Batch 40 or configure it later.

---

## Step 1: Upload, Verify Integrity, and Run Preflight Checks

Log in to your fresh VPS as `root` (or your initial cloud user with `sudo`) and
sanity-check the OS and kernel first:

```bash
cat /etc/os-release | grep -E '^(ID|VERSION_ID)='
uname -m
uname -r
test -e /proc/sys/kernel/unprivileged_userns_clone && echo "KERNEL_OK"
```

Expected output:
- `ID=debian` and `VERSION_ID="13"`
- `x86_64`
- `6.12.*+deb13-amd64` or `6.12.*+deb13-cloud-amd64`
- `KERNEL_OK`

Minimal Debian 13 cloud images may not include `curl`. Install and verify it
first:

```bash
apt update && apt install -y curl
curl --version
```

Now download the latest Release tarball and detached `.sha256` checksum directly
into `/opt` so both `root` (Batch 00) and your new `<admin_user>` (Batch 10+)
share one directory without moving files later (replace `<OWNER>` and `<TAG>`,
for example `v4.4.1`; alternatively you may `git clone` into `/opt/vps-hardening`):

```bash
cd /opt
TAG="v4.4.1"
BASE="https://github.com/<OWNER>/vps-hardening/releases/download/${TAG}"

# Download the clean release tarball and its external SHA-256 checksum
curl -fsSLO "${BASE}/vps-hardening-${TAG}.tar.gz"
curl -fsSLO "${BASE}/vps-hardening-${TAG}.sha256"

# Verify the archive checksum BEFORE extracting
grep '\.tar\.gz$' "vps-hardening-${TAG}.sha256" | sha256sum -c -

# Extract into /opt/vps-hardening and ensure shared read/execute access
# (a+rX grants execute only on directories and existing 0755 .sh scripts)
tar -xzf "vps-hardening-${TAG}.tar.gz"
chmod -R a+rX /opt/vps-hardening
cd /opt/vps-hardening

# 1. Verify every internal file matches SHA256SUMS (all files must print OK)
sha256sum -c SHA256SUMS

# 2. Run the non-destructive self-test suite (zero changes to your VPS)
./tests/run_all.sh

# 3. Inspect discovered plugins (zero disk writes)
./harden.sh list

# 4. Test outbound HTTPS, DoT (853/TCP), and NTS (4460/TCP) reachability
./harden.sh netcheck
```

Check the output before continuing:
- `sha256sum -c SHA256SUMS` must report `OK` for every file.
- `./tests/run_all.sh` must finish with `OVERALL: PASS` (`MODULES_PASS=5 MODULES_FAIL=0`).
- `./harden.sh netcheck` should show `https_fail=0` and reachable DoT/NTS endpoints.
  (If your VPS cannot reach public HTTPS/DoT directly, jump to **Appendix A**.)

---

## Step 2: Phase 1 -- Bootstrap Admin User & Hardened SSH (Batch 00)

Batch 00 runs 3 `required` plugins:
1. `00_system_base`: disables `cloud-init`, sets UTC timezone, upgrades base
   packages, and installs core dependencies (including `apparmor`, `nftables`,
   `unbound`, `chrony`, `ssh-audit`, `xz-utils`).
2. `01_admin_sudo`: creates your dedicated non-root admin user, enforces a
   strong `sudo` password, drains extra `sudo` members, keeps `wheel` empty
   (blocking direct `su`), and installs your SSH public key.
3. `02_openssh_pq`: enables OpenSSH 10.0+ post-quantum KEX, disables root and
   password SSH logins, activates `PerSourcePenalties`, and guards you with a
   10-minute automatic rollback timer (**Gate 2**).

Run Batch 00 as `root`:

```bash
./harden.sh apply --batch 00
```

Follow the prompts carefully:

1. **Admin username**: Enter a lowercase username (for example, `opsadmin`). Do
   NOT use `root`.
2. **Admin password**: Enter and confirm a strong password for `sudo`. (Write it
   in your password manager immediately -- you will need it for `sudo`, not for
   SSH login.)
3. **SSH public key**:
   - If `/root/.ssh/authorized_keys` already contains your key, you may answer
     `y` to copy it.
   - Otherwise paste your `ssh-ed25519 ...` public key line and press Enter.
4. **Default cloud user cleanup**: If prompted to remove `debian` and
   `/etc/sudoers.d/90-cloud-init-users`, answer `y`.
5. **AllowUsers**: Press Enter to accept the default (your new admin username).
6. **[GATE 2] Double-Terminal Anti-Lockout Test (CRITICAL)**:
   - **DO NOT close your current terminal!**
   - Open a **SECOND terminal** on your local computer and test logging in as
     your new admin user with your private key:
     ```bash
     ssh -i ~/.ssh/id_ed25519_vps <admin_user>@<VPS_IP>
     ```
   - Inside that second terminal, verify `sudo` works:
     ```bash
     sudo -v && sudo id
     ```
     It must ask for your new admin password and print `uid=0(root)`.
   - ONLY after both SSH login and `sudo id` succeed in the second terminal, go
     back to the first terminal and answer `y` to cancel the 10-minute rollback
     timer and clean up `/root/.ssh/authorized_keys`.
   - If anything went wrong, answer `n` (or wait 10 minutes) -- SSH will roll
     back automatically so you cannot lock yourself out.

---

## Step 3: Check Reboot Requirement and Switch to Your Admin User

Batch 00 is now complete. Because the toolkit lives in `/opt/vps-hardening`
with shared read/execute permissions, you do not need to copy it into
`/home/<admin_user>`.

Batch 00 automatically prints `NEED REBOOT` or `NO REBOOT NEEDED` at the end of
its run. You can also verify manually at any time:

```bash
test -f /var/run/reboot-required && echo "NEED REBOOT" || echo "NO REBOOT NEEDED"
```

If it prints `NEED REBOOT`, reboot before continuing to Batch 10+:

```bash
sudo reboot
```

Reconnect via SSH as `<admin_user>`:
```bash
ssh -i ~/.ssh/id_ed25519_vps <admin_user>@<VPS_IP>
cd /opt/vps-hardening
sudo ./harden.sh status
```

You should see the 3 Batch 00 plugins marked `DONE` and the remaining 9 plugins
marked `PENDING`.

---

## Step 4: Phase 2 -- Run Remaining Hardening Batches (10 -> 40)

Run the orchestrator without `--batch`. It automatically skips Batch 00 (`DONE`)
and executes Batches 10, 20, 30, and 40 in order:

```bash
sudo ./harden.sh apply
```

Here is what happens at each interactive point:

### Batch 10: Host Firewall (`10_nftables`) -- Gate 3
- Installs `table inet host_fw` with default-drop inbound policy, per-source
  SSH rate limiting (`10/minute burst 15`, IPv4 `/32` and IPv6 `/64`), cloud
  metadata egress blocking (`169.254.169.254` and `fd00:ec2::254`), and outbound
  SMTP port 25 rejection.
- **[GATE 3] Double-Terminal Test (CRITICAL)**:
  - Keep your current terminal open.
  - Open a **NEW terminal** and verify you can still establish a fresh SSH
    connection:
    ```bash
    ssh -i ~/.ssh/id_ed25519_vps <admin_user>@<VPS_IP>
    ```
  - Only after the new SSH connection succeeds, return to the first terminal and
    answer `y` to persist `/etc/nftables.conf` and disarm the 5-minute rollback
    timer. (Answering `n` immediately restores the rollback ruleset.)

### Batch 20: Kernel, ZRAM, Time Sync, and Encrypted DNS (Non-Interactive)
- `20_kspp_sysctl`: applies all 36 KSPP kernel hardening parameters and locks
  `/sys/kernel/security` and `/sys/kernel/debug` (`0700`).
- `20_zram` (`optional`): disables disk swap and activates ZRAM compressed swap.
- `20_chrony_nts` (`optional`): configures 5 NTS-authenticated NTP peers.
- `20_unbound_dot`: configures local Unbound DNSSEC + DNS-over-TLS (`127.0.0.1`
  and `172.17.0.1` for Docker) and locks `/etc/resolv.conf` immutable (`chattr +i`).

### Batch 30: Docker Engine, Unattended Upgrades, and File Integrity (Non-Interactive)
- `30_docker_engine`: verifies Docker's official APT GPG key via strict
  single-key fingerprint matching, installs Docker Engine (`29.x`), configures
  `userns-remap`, `icc: false`, `no-new-privileges`, loopback default bindings,
  and `/srv/*` (`0750`). Note: your admin user is intentionally NOT added to the
  `docker` group (always run `sudo docker ...`).
- `30_unattended_upgrades`: enables automatic daily security patches, mandatory
  off-peak auto-reboot at `04:30 UTC` with reboot guard, and `journald` 300M
  size cap.
- `30_debsums` (`optional`): enables periodic package integrity verification.

### Batch 40: Alert Webhook (`40_alert_webhook`, Optional)
- Prompts you to choose a provider (`1=ntfy`, `2=telegram`, `3=gotify`,
  `4=bark`, or skip/cancel).
- Sends a test alert and requires **HTTP `2xx`** AND your manual **`y/n`
  confirmation** that the alert actually arrived on your phone/client.
- If you answer `n`, credentials are rolled back and the plugin exits non-zero
  (because it is `optional`, the overall run finishes as `PASS_DEGRADED` and
  never blocks the rest of the server).

---

## Step 5: Real Reboot, Convergence Wait, and Final Sign-Off

Always perform one real reboot after all batches finish to prove every service,
firewall rule, sysctl, DNS lock, and swap unit survives a cold boot:

```bash
sudo reboot
```

Reconnect after the VPS comes back online, and **wait 10 to 15 minutes** so
`chronyd` can complete NTS key exchange and stabilize clock skew/dispersion.

Then run strict verification:

```bash
cd /opt/vps-hardening
sudo ./harden.sh verify --strict
```

Expected result:
- `OVERALL: PASS (req: 9 pass / 0 fail / 0 degraded / 0 not_applied; opt: 4 pass / 0 fail / 0 degraded / 0 not_applied)`
- Exit code `0`.

Finally, generate a complete deep-audit bundle (for your records or for an
offline audit agent):

```bash
sudo ./harden.sh bundle
```

This runs `verify --strict`, `ssh-audit -n 127.0.0.1`, `debsums -s`, a live
Docker container DNS test (`alpine` via `172.17.0.1:53`), and a system snapshot,
then packs `/var/log/vps-hardening/` into a `.tar.xz` archive and prints
`BUNDLE_PATH` and `BUNDLE_SHA256`.

To download the bundle to your local computer safely:

```bash
# On the VPS (copy from root-only /var/log/vps-hardening to your home dir):
sudo install -m 0600 -o <admin_user> <BUNDLE_PATH> /home/<admin_user>/

# On your local computer:
scp -i ~/.ssh/id_ed25519_vps <admin_user>@<VPS_IP>:~/vps-hardening-bundle-*.tar.xz .
```

Baseline hardening and local verification steps are now complete.

---

## Step 6: Day-2 Operations Cheat Sheet

- **Check saved plugin states (read-only, lockless)**:
  ```bash
  sudo ./harden.sh status
  ```
- **Run live health check anytime (read-only)**:
  ```bash
  sudo ./harden.sh verify
  sudo ./harden.sh verify --strict
  ```
- **Re-run a single plugin (for example, reconfiguring webhook later)**:
  ```bash
  sudo ./harden.sh apply --only 40_alert_webhook --force
  ```
- **Where files live on the VPS**:
  - State files: `/var/lib/vps-hardening/state/*.env` (`0600`)
  - Logs & audit bundles: `/var/log/vps-hardening/` (`0700`)
  - Latest run symlinks: `latest-apply`, `latest-verify`, `latest-deep-audit`
- **FAQ -- Why is SSH still on port 22, and where is `fail2ban`?**
  - TCP port 22 is intentionally kept (hardcoded in `10_nftables.sh` and
    `bundle.sh`; do NOT change `Port` in `sshd_config` alone or you will lock
    yourself out). Public-key-only auth + `AllowUsers` eliminates password
    brute-forcing; if you want SSH invisible on the public internet later, put
    it behind WireGuard/Tailscale or set `HARDEN_SSH_ALLOWLIST`.
  - `fail2ban` is intentionally omitted: kernel `nftables` per-source rate
    limiting (`10/min burst 15`, IPv4 `/32` & IPv6 `/64`) plus OpenSSH 10.0+
    native `PerSourcePenalties` (`32:64`) handle SSH synchronously without an
    extra root Python log-scraping daemon.

---

## Appendix A: Network Proxy & Docker Proxy Workaround

> **Scope Note**: Network reachability issues (e.g., restricted datacenter
> routes, blocked port 853/4460, or unreachable Docker Hub) are outside the
> scope of host security hardening. The variables below are strictly a
> **bootstrap workaround** so you can complete the hardening script -- they are
> NOT intended to serve as a general-purpose VPS runtime proxy architecture.

### A.1 Passing an HTTP/HTTPS Proxy to `harden.sh`

Export these before running `netcheck` or `apply` (use `sudo -E` when running
via `sudo`):

```bash
export HARDEN_HTTP_PROXY="http://<proxy_host>:<port>"
export HARDEN_HTTPS_PROXY="http://<proxy_host>:<port>"
export HARDEN_NO_PROXY="127.0.0.1,localhost,::1"

./harden.sh netcheck
sudo -E ./harden.sh apply
```

- Proxy credentials (`http://user:pass@host:port`) are automatically redacted in
  all saved logs by `sanitize_stream()`.
- `127.0.0.1`, `localhost`, and `::1` are always preserved in `NO_PROXY`.

### A.2 Using a Local / LAN DoT Relay (`HARDEN_DOT_UPSTREAMS`)

If outbound TCP port `853` to `9.9.9.9` / `1.1.1.1` is blocked and you run a
trusted local or LAN DoT forwarder, override the DoT upstreams using the strict
`ip@port#sni` format (comma-separated):

```bash
export HARDEN_DOT_UPSTREAMS="<relay_ip>@<port1>#<sni1>,<relay_ip>@<port2>#<sni2>"
./harden.sh netcheck
sudo -E ./harden.sh apply --only 20_unbound_dot --force
```

- When pointing at `127.0.0.1` or `::1`, `20_unbound_dot.sh` automatically sets
  `do-not-query-localhost: no` in Unbound.
- By default, `verify` flags loopback/RFC1918 DoT upstreams as `DEGRADED
  (lab-private-dot-upstream)` to prevent lab configs from leaking into
  production. In local lab simulations, pass `HARDEN_ALLOW_LAB_DOT=1` to
  `verify --strict` to explicitly allow a private relay.

### A.3 Docker Proxy / Pre-Pulling `alpine` for `bundle`

`sudo ./harden.sh bundle` tests live container DNS resolution by running
`alpine:latest`. If your VPS cannot pull from Docker Hub directly, you have two
options:

1. **Option 1 (Simplest)**: Skip live container pull degradation with:
   ```bash
   sudo ./harden.sh bundle --allow-degraded
   ```
2. **Option 2 (Temporary `dockerd` proxy drop-in to pull `alpine`)**:
   ```bash
   sudo mkdir -p /etc/systemd/system/docker.service.d
   cat <<'EOF' | sudo tee /etc/systemd/system/docker.service.d/http-proxy.conf
   [Service]
   Environment="HTTP_PROXY=http://<proxy_host>:<port>"
   Environment="HTTPS_PROXY=http://<proxy_host>:<port>"
   Environment="NO_PROXY=127.0.0.1,localhost,::1,172.17.0.1"
   EOF
   sudo systemctl daemon-reload
   sudo systemctl restart docker
   sudo docker pull alpine:latest
   ```
   After `alpine:latest` is cached locally, `sudo ./harden.sh bundle` will run
   `DOCKER_DNS_RC=0` cleanly.

---

## Appendix B: Quick Troubleshooting & Recovery

- **Locked out during Gate 2 (SSH) or Gate 3 (`nftables`)**:
  Do nothing for 10 minutes (Gate 2) or 5 minutes (Gate 3). The armed
  `systemd-run` rollback timer automatically restores the previous SSH config or
  rollback firewall ruleset.
- **`20_chrony_nts` reports `DEGRADED` right after `apply` or `reboot`**:
  Normal during the first few minutes while NTS peers converge. Wait 10--15
  minutes and re-run `sudo ./harden.sh verify --strict`. Check live status with
  `chronyc tracking && chronyc sources`.
- **`verify` or `bundle` exits with `Run 'verify' as root or via sudo`**:
  Both commands require root privileges to read `/etc/nftables.conf`, `sshd -T`,
  and `/var/log/vps-hardening/`. Always invoke them with `sudo`.
- **Inspecting why a check failed**:
  Look at the path printed in `AGENT_EVIDENCE_DIR` (or
  `/var/log/vps-hardening/latest-verify/checks.tsv`), then read the matching
  file under `details/<plugin_id>.txt`.
- **Full rollback or uninstall**:
  The fastest and cleanest way to revert a server completely is to restore the
  pre-hardening VPS snapshot taken in the prerequisites. If you must manually
  undo individual layers from the provider console:
  - Firewall: `sudo nft delete table inet host_fw` (or restore `/etc/nftables.conf`).
  - SSH: remove `/etc/ssh/sshd_config.d/99-hardening.conf` and run `sudo systemctl reload ssh`.
  - DNS: `sudo chattr -i /etc/resolv.conf`, restore your resolver, and disable `unbound`.
  - Sysctl: remove `/etc/sysctl.d/99-kspp-hardening.conf` and reboot.
- **Sharing logs safely**:
  Although `harden.sh` sanitizes common credential patterns, always inspect any
  log or bundle file before posting it publicly and strip real server IPs,
  usernames, hostnames, and webhook endpoints.
