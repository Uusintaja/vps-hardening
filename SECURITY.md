# Security Policy

## Supported Scope

This repository is a personal security hardening toolkit targeting fresh
**Debian 13 "Trixie" (`x86_64`) KVM VPS** instances running an official Debian 13
kernel. Only the latest commit on `main` (and the latest baseline Release tag)
is considered current.

## Reporting a Vulnerability

If you discover a security issue in these scripts (for example, a firewall bypass,
privilege escalation, lockout defect, or credential leak in logs):

1. **Do not open a public Issue** with exploit details or sensitive server output.
2. Use **GitHub Private Vulnerability Reporting** under the repository's
   **Security -> Advisories** tab if enabled.
3. Never include real server IPs, private SSH keys, webhook tokens/URLs, or
   unsanitized logs from `/var/log/vps-hardening/` in any report.

## Maintenance Expectations

This is a personal infrastructure tool provided **AS IS** under the MIT License
without any warranty or guaranteed response SLA. Forks and independent hardening
adaptations are welcome.
