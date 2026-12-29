#!/usr/bin/env bash
# ==============================================================================
# tests/06_v410_regressions.sh
# Regression suite for v4.1.x & v4.2.0 fixes (F-01..F-17, R-01..R-04,
# empty wheel invariant, IPv6 /64 ratelimit, Agent bundle .tar.xz packer)
# ==============================================================================
set -Eeuo pipefail

ROOT_DIR="${1:?root_dir required}"
# shellcheck source=../lib/common.sh
source "${ROOT_DIR}/lib/common.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
pass() { printf '  [PASS] %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }

# 1. F-01: nftables comment containing 'flush ruleset' must NOT trigger forbidden check,
#    while an uncommented 'flush ruleset' MUST trigger it.
NFT_COMMENT="${TMP}/nft_comment.conf"
NFT_ACTIVE="${TMP}/nft_active.conf"
cat > "$NFT_COMMENT" << 'EOF'
#!/usr/sbin/nft -f
# Rebuild only table inet host_fw; NEVER call flush ruleset (preserves Docker tables)
table inet host_fw
EOF
cat > "$NFT_ACTIVE" << 'EOF'
#!/usr/sbin/nft -f
flush ruleset
table inet host_fw
EOF
if ! sed 's/#.*//' "$NFT_COMMENT" | grep -Eq '(^|[[:space:]])flush[[:space:]]+ruleset([[:space:]]|$)' \
   && sed 's/#.*//' "$NFT_ACTIVE" | grep -Eq '(^|[[:space:]])flush[[:space:]]+ruleset([[:space:]]|$)'; then
  pass "F-01 nftables comment 'flush ruleset' ignored; active directive caught"
else
  fail "F-01 nftables flush ruleset comment-stripping check failed"
fi

# 2. P2-6: apply --batch 10 records TOTAL_PLUGINS, PLANNED_COUNT, FILTERED_OUT_COUNT, NOT_RUN_COUNT
PDIR_B="${TMP}/plugins_batch"
mkdir -p "$PDIR_B"
cat > "${PDIR_B}/10_b10.sh" << 'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  meta) printf 'PLUGIN_ID=10_b10\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=b10\n' ;;
  apply|verify) exit 0 ;;
esac
EOF
cat > "${PDIR_B}/20_b20.sh" << 'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  meta) printf 'PLUGIN_ID=20_b20\nPLUGIN_BATCH=20\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=b20\n' ;;
  apply|verify) exit 0 ;;
esac
EOF
chmod 0755 "${PDIR_B}"/*.sh
set +e
HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$PDIR_B" HARDEN_STATE_DIR="${TMP}/st_b" \
  HARDEN_LOG_BASE="${TMP}/lg_b" HARDEN_LOCK_FILE="${TMP}/lk_b" \
  "${ROOT_DIR}/harden.sh" apply --batch 10 >"${TMP}/b10.out" 2>&1
rc_b10=$?
set -e
BSUM="${TMP}/lg_b/latest-apply/summary.env"
if [[ $rc_b10 -eq 0 ]] \
   && grep -q '^TOTAL_PLUGINS=2$' "$BSUM" \
   && grep -q '^PLANNED_COUNT=1$' "$BSUM" \
   && grep -q '^FILTERED_OUT_COUNT=1$' "$BSUM" \
   && grep -q '^NOT_RUN_COUNT=0$' "$BSUM"; then
  pass "P2-6 apply --batch 10 records TOTAL_PLUGINS=2, PLANNED_COUNT=1, FILTERED_OUT_COUNT=1, NOT_RUN_COUNT=0"
else
  fail "P2-6 apply --batch counters failed: rc=${rc_b10} sum=$(cat "$BSUM" 2>/dev/null || true)"
fi

# 3. F-03 & F-04: EXIT trap functions in 20_unbound_dot and 40_alert_webhook
#    run cleanly under set -u with zero unbound variable errors
set +e
bash -u -c '
  source "'"${ROOT_DIR}/lib/common.sh"'"
  RESOLV_BAK="'"${TMP}/r.bak"'"
  UNBOUND_BAK="'"${TMP}/u.bak"'"
  TRANSITION_ACTIVE=0
  eval "$(awk "/^cleanup_dns\(\)/,/^}/" "'"${ROOT_DIR}/plugins/20_unbound_dot.sh"'")"
  cleanup_dns
' >"${TMP}/f03.out" 2>&1
rc_f03=$?
bash -u -c '
  source "'"${ROOT_DIR}/lib/common.sh"'"
  TMP_ENV="'"${TMP}/w.tmp"'"
  BAK_ENV="'"${TMP}/w.bak"'"
  PENDING_COMMIT=0
  eval "$(awk "/^cleanup_webhook\(\)/,/^}/" "'"${ROOT_DIR}/plugins/40_alert_webhook.sh"'")"
  cleanup_webhook
' >"${TMP}/f04.out" 2>&1
rc_f04=$?
set -e
if [[ $rc_f03 -eq 0 && $rc_f04 -eq 0 ]] \
   && ! grep -qi 'unbound variable' "${TMP}/f03.out" "${TMP}/f04.out"; then
  pass "F-03/F-04 EXIT traps execute cleanly under set -u with zero unbound variables"
else
  fail "F-03/F-04 EXIT trap failed: rc_f03=${rc_f03} rc_f04=${rc_f04}"
fi

# 4. F-05: harden.sh apply preserves stdin via FD 3 for interactive child plugins
PDIR="${TMP}/plugins_stdin"
mkdir -p "$PDIR"
cat > "${PDIR}/10_stdin_probe.sh" << EOF
#!/usr/bin/env bash
set -Eeuo pipefail
source "${ROOT_DIR}/lib/common.sh"
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=10_stdin_probe\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Stdin FD3 test\n' ;;
  apply)
    if tty_confirm "Proceed with init?"; then
      echo "CONFIRMED_YES"
      exit 0
    fi
    echo "NOT_CONFIRMED"
    exit 1
    ;;
  verify) exit 0 ;;
esac
EOF
chmod 0755 "${PDIR}/10_stdin_probe.sh"
set +e
printf 'y\n' | HARDEN_FORCE_STDIN=1 HARDEN_ALLOW_NONROOT=1 \
  HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="${TMP}/st_fd3" \
  HARDEN_LOG_BASE="${TMP}/lg_fd3" HARDEN_LOCK_FILE="${TMP}/lk_fd3" \
  "${ROOT_DIR}/harden.sh" apply >"${TMP}/fd3.out" 2>&1
rc_fd3=$?
set -e
if [[ $rc_fd3 -eq 0 ]] && grep -q 'CONFIRMED_YES' "${TMP}/lg_fd3/latest-apply/plugins/10_stdin_probe.log"; then
  pass "F-05 harden.sh apply preserves child stdin via FD 3 (no premature EOF)"
else
  fail "F-05 FD 3 stdin preservation failed: rc=${rc_fd3} out=$(cat "${TMP}/fd3.out")"
fi

# 5. Proxy propagation & credential sanitization
PROXY_OUT="$(
  HARDEN_HTTP_PROXY='http://alice:s3cr3t@proxy.local:8080' \
  HARDEN_HTTPS_PROXY='socks5h://bob:p4ss@proxy.local:1080' \
  bash -c 'source "'"${ROOT_DIR}/lib/common.sh"'"; printf "%s|%s|%s\n" "$HTTP_PROXY" "$HTTPS_PROXY" "$NO_PROXY"'
)"
PROXY_SAN="$(printf '%s\n' "$PROXY_OUT" | sanitize_stream)"
if grep -q '127.0.0.1' <<< "$PROXY_OUT" && grep -q 'localhost' <<< "$PROXY_OUT" \
   && ! grep -q 's3cr3t' <<< "$PROXY_SAN" && ! grep -q 'p4ss' <<< "$PROXY_SAN"; then
  pass "proxy env propagated with loopback NO_PROXY and credentials redacted by sanitize_stream"
else
  fail "proxy propagation/sanitization failed: out=${PROXY_OUT} san=${PROXY_SAN}"
fi

# 6. F-07/F-08/F-15/R-03: 20_unbound_dot validates HARDEN_DOT_UPSTREAMS, loopback dnq_localhost, so-sndbuf, dhcpcd
set +e
HARDEN_DOT_UPSTREAMS="not-a-valid-upstream" "${ROOT_DIR}/plugins/20_unbound_dot.sh" apply >"${TMP}/dot_inv.out" 2>&1
rc_dot=$?
set -e
if [[ $rc_dot -ne 0 ]] && grep -q 'Invalid HARDEN_DOT_UPSTREAMS' "${TMP}/dot_inv.out" \
   && ! grep -q 'Configuring Unbound DoT' "${TMP}/dot_inv.out" \
   && ! grep -q 'Rolling back' "${TMP}/dot_inv.out" \
   && grep -q 'so-sndbuf: 0' "${ROOT_DIR}/plugins/20_unbound_dot.sh" \
   && grep -q 'nohook resolv.conf' "${ROOT_DIR}/plugins/20_unbound_dot.sh" \
   && grep -q 'dnq_localhost="no"' "${ROOT_DIR}/plugins/20_unbound_dot.sh"; then
  pass "F-07/F-08/F-15/R-03 unbound DoT validation, loopback relay auto-allow, so-sndbuf: 0, dhcpcd guard"
else
  fail "F-07/F-08/F-15/R-03 unbound DoT checks failed: rc_dot=${rc_dot}"
fi

# 7. F-14 & v4.2.0 SOP parity: --retry-all-errors, IPv6 /64 update mask, empty wheel invariant
if grep -q -- '--retry-all-errors' "${ROOT_DIR}/plugins/30_docker_engine.sh" \
   && grep -q 'ip6 saddr & ffff:ffff:ffff:ffff::' "${ROOT_DIR}/plugins/10_nftables.sh" \
   && grep -q 'update @ssh_ratelimit_v4' "${ROOT_DIR}/plugins/10_nftables.sh" \
   && ! grep -q 'usermod -aG sudo,wheel' "${ROOT_DIR}/plugins/01_admin_sudo.sh" \
   && grep -q 'wheel-not-empty' "${ROOT_DIR}/plugins/01_admin_sudo.sh"; then
  pass "F-14 + v4.2.0 parity: Docker retry-all-errors, IPv6 /64 update ratelimit, empty wheel invariant"
else
  fail "F-14 / v4.2.0 parity checks failed"
fi

# 8. F-16 / Mandatory Reboot Guard: calc_guard_time midnight wrap & invalid HARDEN_REBOOT_TIME rejection
GUARD_WRAP="$(bash -c 'eval "$(awk "/^calc_guard_time\(\)/,/^}/" "'"${ROOT_DIR}/plugins/30_unattended_upgrades.sh"'")"; printf "%s,%s" "$(calc_guard_time 04:30)" "$(calc_guard_time 00:02)"')"
set +e
HARDEN_REBOOT_TIME="25:99" "${ROOT_DIR}/plugins/30_unattended_upgrades.sh" apply >"${TMP}/reb_inv.out" 2>&1
rc_reb=$?
set -e
if [[ "$GUARD_WRAP" == "04:25,23:57" && $rc_reb -ne 0 ]] \
   && grep -q 'Invalid HARDEN_REBOOT_TIME' "${TMP}/reb_inv.out" \
   && grep -q 'DefaultTimeoutStopSec=30s' "${ROOT_DIR}/plugins/30_unattended_upgrades.sh"; then
  pass "F-16 reboot guard time math (04:25, 23:57), validation, and 30s stop timeout verified"
else
  fail "F-16 reboot guard checks failed: wrap=${GUARD_WRAP} rc_reb=${rc_reb}"
fi

# 9. netcheck CLI contract (--help -> rc=0, unknown option -> rc=2)
set +e
"${ROOT_DIR}/harden.sh" netcheck --help >/dev/null 2>&1
rc_nc_help=$?
"${ROOT_DIR}/harden.sh" netcheck --bogus >/dev/null 2>&1
rc_nc_bad=$?
set -e
if [[ $rc_nc_help -eq 0 && $rc_nc_bad -eq 2 ]]; then
  pass "harden.sh netcheck CLI contract verified (--help rc=0, unknown opt rc=2)"
else
  fail "harden.sh netcheck CLI contract failed: help=${rc_nc_help} bad=${rc_nc_bad}"
fi

# 10. v4.2.0 Agent bundle command: creates deep-audit dir, packs .tar.xz excluding nested .tar.xz,
#     prints BUNDLE_COMPLETE=1, BUNDLE_PATH, BUNDLE_SHA256
BUNDLE_LOGS="${TMP}/vps-hardening"
mkdir -p "${BUNDLE_LOGS}/apply-mock"
printf 'OUTCOME=PASS\n' > "${BUNDLE_LOGS}/apply-mock/summary.env"
# Place a dummy old .tar.xz inside LOG_BASE to verify --exclude='*.tar.xz' prevents recursion
printf 'old-archive' > "${BUNDLE_LOGS}/old-bundle.tar.xz"
set +e
HARDEN_PLUGIN_DIR="$PDIR" HARDEN_ALLOW_NONROOT=1 HARDEN_LOG_BASE="$BUNDLE_LOGS" HARDEN_BUNDLE_OFFLINE=1 \
  "${ROOT_DIR}/harden.sh" bundle --skip-deep >"${TMP}/bundle_skip.out" 2>&1
rc_bskip=$?
set -e
BPATH="$(awk -F= '$1=="BUNDLE_PATH"{print $2}' "${TMP}/bundle_skip.out" 2>/dev/null || true)"
if [[ $rc_bskip -eq 0 && -f "$BPATH" ]] \
   && grep -q '^BUNDLE_COMPLETE=1$' "${TMP}/bundle_skip.out" \
   && grep -q '^BUNDLE_SHA256=[0-9a-f]\{64\}$' "${TMP}/bundle_skip.out" \
   && tar -tJf "$BPATH" | grep -q 'vps-hardening/apply-mock/summary.env' \
   && ! tar -tJf "$BPATH" | grep -q '\.tar\.xz$'; then
  pass "v4.2.0 harden.sh bundle packs valid .tar.xz with SHA256 and excludes nested .tar.xz"
else
  fail "v4.2.0 bundle test failed: rc=${rc_bskip} bpath=${BPATH} out=$(cat "${TMP}/bundle_skip.out")"
fi

# 11. v4.3.0 status fails closed when ancestor directory is 0000/untraversable (no silent all-PENDING)
if (( EUID != 0 )); then
  mkdir -p "${TMP}/locked_parent/state"
  chmod 0000 "${TMP}/locked_parent"
  set +e
  HARDEN_STATE_DIR="${TMP}/locked_parent/state" HARDEN_LOG_BASE="${TMP}/log" HARDEN_ALLOW_NONROOT=1 \
    "${ROOT_DIR}/harden.sh" status >"${TMP}/st_parent.out" 2>&1
  rc_stp=$?
  set -e
  chmod 0700 "${TMP}/locked_parent"
  if [[ "$rc_stp" -eq 1 ]] && grep -q 'permission denied' "${TMP}/st_parent.out" && ! grep -q 'PENDING' "${TMP}/st_parent.out"; then
    pass "v4.3.0 status ancestor 0000 fails closed (rc=1, zero misleading PENDING)"
  else
    fail "v4.3.0 status ancestor fail-closed test failed: rc=${rc_stp} out=$(cat "${TMP}/st_parent.out")"
  fi
else
  pass "v4.3.0 status ancestor check skipped under root (EUID=0)"
fi

# 12. v4.3.0 strict verify syncs details/<id>.txt header (P2-4) + EXIT_CODE (R-3)
mkdir -p "${TMP}/p_strict_det" "${TMP}/log_strict_det" "${TMP}/st_strict_det"
cat <<'EOF' > "${TMP}/p_strict_det/10_na.sh"
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  meta) printf 'PLUGIN_ID=10_na\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=test\n' ;;
  apply) exit 0 ;;
  verify)
    { printf 'PLUGIN_ID=10_na\nUTC=2026-01-01T00:00:00Z\nSTATUS=NOT_APPLIED\nSUMMARY=not applied\n--- EVIDENCE ---\nnone\n'; } > "$2"
    exit 3 ;;
esac
EOF
chmod 0755 "${TMP}/p_strict_det/10_na.sh"
set +e
HARDEN_PLUGIN_DIR="${TMP}/p_strict_det" HARDEN_LOG_BASE="${TMP}/log_strict_det" HARDEN_STATE_DIR="${TMP}/st_strict_det" \
  HARDEN_ALLOW_NONROOT=1 "${ROOT_DIR}/harden.sh" verify --strict >"${TMP}/v_str_det.out" 2>&1
rc_vsd=$?
set -e
if [[ "$rc_vsd" -eq 1 ]] \
   && grep -q '^STATUS=FAIL$' "${TMP}/log_strict_det/latest-verify/details/10_na.txt" \
   && grep -q '^ORIGINAL_STATUS=NOT_APPLIED$' "${TMP}/log_strict_det/latest-verify/details/10_na.txt" \
   && grep -q '^EXIT_CODE=1$' "${TMP}/log_strict_det/latest-verify/summary.env"; then
  pass "v4.3.0 verify --strict syncs detail STATUS=FAIL + ORIGINAL_STATUS + EXIT_CODE"
else
  fail "v4.3.0 verify --strict detail sync failed: rc=${rc_vsd}"
fi

# 13. v4.3.0 apply summary records SUMMARY_SCOPE=RUN_ONLY, OPTIONAL_FAILED_PLUGINS, NOT_RUN_COUNT (P2-2/P2-3)
mkdir -p "${TMP}/p_apply_meta" "${TMP}/log_apply_meta" "${TMP}/st_apply_meta"
cat <<'EOF' > "${TMP}/p_apply_meta/10_opt_fail.sh"
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  meta) printf 'PLUGIN_ID=10_opt_fail\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=optional\nPLUGIN_DESCRIPTION=opt fail\n' ;;
  apply) exit 1 ;;
  verify) exit 0 ;;
esac
EOF
chmod 0755 "${TMP}/p_apply_meta/10_opt_fail.sh"
set +e
HARDEN_PLUGIN_DIR="${TMP}/p_apply_meta" HARDEN_LOG_BASE="${TMP}/log_apply_meta" HARDEN_STATE_DIR="${TMP}/st_apply_meta" \
  HARDEN_LOCK_FILE="${TMP}/lock_apply_meta" HARDEN_ALLOW_NONROOT=1 "${ROOT_DIR}/harden.sh" apply >"${TMP}/am.out" 2>&1
rc_am=$?
set -e
if [[ "$rc_am" -eq 0 ]] \
   && grep -q '^SUMMARY_SCOPE=RUN_ONLY$' "${TMP}/log_apply_meta/latest-apply/summary.env" \
   && grep -q '^OPTIONAL_FAILED_PLUGINS=10_opt_fail$' "${TMP}/log_apply_meta/latest-apply/summary.env" \
   && grep -q '^NOT_RUN_COUNT=0$' "${TMP}/log_apply_meta/latest-apply/summary.env"; then
  pass "v4.3.0 apply summary records SUMMARY_SCOPE=RUN_ONLY, OPTIONAL_FAILED_PLUGINS, NOT_RUN_COUNT"
else
  fail "v4.3.0 apply summary metadata check failed: rc=${rc_am}"
fi

# 14. v4.3.0 bundle excludes *.tar, prints DEEP_AUDIT_OVERALL, + R-2 URL query redaction + P2-1/P2-2 guards
mkdir -p "${TMP}/bundle_log"
touch "${TMP}/bundle_log/legacy.tar"
set +e
HARDEN_LOG_BASE="${TMP}/bundle_log" HARDEN_ALLOW_NONROOT=1 \
  "${ROOT_DIR}/harden.sh" bundle --skip-deep --allow-degraded >"${TMP}/bundle_v43.out" 2>&1
rc_b43=$?
set -e
b43_path="$(awk -F= '$1=="BUNDLE_PATH"{print $2}' "${TMP}/bundle_v43.out" | head -n 1)"
san_q="$(printf 'https://example.com/dl?sig=mysecret123&X-Amz-Signature=deadbeef&ok=1\n' | sanitize_stream)"
if [[ "$rc_b43" -eq 0 && -f "$b43_path" ]] \
   && grep -q '^DEEP_AUDIT_OVERALL=SKIPPED$' "${TMP}/bundle_v43.out" \
   && ! tar -tJf "$b43_path" | grep -q 'legacy\.tar$' \
   && [[ "$san_q" != *"mysecret123"* && "$san_q" != *"deadbeef"* && "$san_q" == *"ok=1"* ]] \
   && grep -q 'systemctl disable --now unbound' "${ROOT_DIR}/plugins/20_unbound_dot.sh"; then
  pass "v4.3.0 bundle --allow-degraded/*.tar exclusion, R-2 query redaction, P2-1/P2-2 guards verified"
else
  fail "v4.3.0 bundle/redaction/guard check failed: rc=${rc_b43} san=${san_q}"
fi

# 15. v4.3.1 P1-2: full non---skip-deep bundle integration (PASS rc=0, DEGRADED rc=2 / --allow-degraded rc=0, FAIL rc=1)
MBIN="${TMP}/mock_bin"
mkdir -p "$MBIN"
cat > "${MBIN}/ssh-audit" << 'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
  printf '\033[0;36m# ssh-audit v3.3.0, https://github.com/jtesta/ssh-audit\033[0m\r\n'
  exit 0
fi
printf 'mock ssh-audit ok\n'
exit 0
EOF
cat > "${MBIN}/aa-status" << 'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MBIN}/debsums" << 'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MBIN}/systemctl" << 'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "is-active" && "${2:-}" == "docker.service" ]]; then
  printf 'active\n'
  exit 0
fi
exit 0
EOF
cat > "${MBIN}/docker" << 'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "image" && "${2:-}" == "inspect" ]]; then
  exit 0
fi
printf 'Name: example.com\nAddress: 93.184.216.34\n'
exit 0
EOF
chmod 0755 "${MBIN}/ssh-audit" "${MBIN}/aa-status" "${MBIN}/debsums" "${MBIN}/systemctl" "${MBIN}/docker"

# 15a. PASS scenario
P_PASS="${TMP}/p_bpass"
L_PASS="${TMP}/l_bpass"
mkdir -p "$P_PASS" "$L_PASS"
cat > "${P_PASS}/10_ok.sh" << EOF
#!/usr/bin/env bash
set -Eeuo pipefail
source "${ROOT_DIR}/lib/common.sh"
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=10_ok\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=ok\n' ;;
  verify) write_detail_header "\$2" "10_ok" "PASS" "all good"; exit 0 ;;
esac
EOF
chmod 0755 "${P_PASS}/10_ok.sh"
set +e
PATH="${MBIN}:$PATH" HARDEN_ALLOW_NONROOT=1 HARDEN_BUNDLE_OFFLINE=1 \
  HARDEN_PLUGIN_DIR="$P_PASS" HARDEN_LOG_BASE="$L_PASS" HARDEN_STATE_DIR="${TMP}/st_bp" \
  "${ROOT_DIR}/harden.sh" bundle >"${TMP}/bpass.out" 2>&1
rc_bpass=$?
set -e
bpass_tar="$(awk -F= '$1=="BUNDLE_PATH"{print $2}' "${TMP}/bpass.out" | head -n 1)"
deep_pass="$(find "$L_PASS" -maxdepth 1 -type d -name 'deep-audit-*' | head -n 1)"
if [[ "$rc_bpass" -eq 0 && -f "$bpass_tar" && -d "${L_PASS}/latest-verify" ]] \
   && grep -q '^DEEP_AUDIT_OVERALL=PASS$' "${TMP}/bpass.out" \
   && grep -q '^VERIFY_STRICT_RC=0$' "${deep_pass}/summary.env" \
   && [[ -s "${deep_pass}/00_verify_strict.txt" ]] \
   && grep -qx 'SSH_AUDIT_VERSION=ssh-audit v3.3.0, https://github.com/jtesta/ssh-audit' "${deep_pass}/01_ssh_audit.txt" \
   && ! grep -qx 'unknown' "${deep_pass}/01_ssh_audit.txt" \
   && ! LC_ALL=C grep -q '[^[:print:][:space:]]' "${deep_pass}/01_ssh_audit.txt"; then
  pass "v4.3.1 P1-2/P2-1 full bundle PASS (rc=0, verify-* created, 00_verify_strict.txt, pure-ASCII ssh-audit)"
else
  fail "v4.3.1 full bundle PASS failed: rc=${rc_bpass} out=$(cat "${TMP}/bpass.out") sa=$(cat "${deep_pass}/01_ssh_audit.txt" 2>/dev/null || true)"
fi

# 15b. DEGRADED scenario (rc=2 by default, rc=0 with --allow-degraded)
P_DEG="${TMP}/p_bdeg"
L_DEG="${TMP}/l_bdeg"
mkdir -p "$P_DEG" "$L_DEG"
cat > "${P_DEG}/10_deg.sh" << EOF
#!/usr/bin/env bash
set -Eeuo pipefail
source "${ROOT_DIR}/lib/common.sh"
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=10_deg\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=deg\n' ;;
  verify) write_detail_header "\$2" "10_deg" "DEGRADED" "clock skew"; exit 2 ;;
esac
EOF
chmod 0755 "${P_DEG}/10_deg.sh"
set +e
PATH="${MBIN}:$PATH" HARDEN_ALLOW_NONROOT=1 HARDEN_BUNDLE_OFFLINE=1 \
  HARDEN_PLUGIN_DIR="$P_DEG" HARDEN_LOG_BASE="$L_DEG" HARDEN_STATE_DIR="${TMP}/st_bd" \
  "${ROOT_DIR}/harden.sh" bundle >"${TMP}/bdeg.out" 2>&1
rc_bdeg=$?
PATH="${MBIN}:$PATH" HARDEN_ALLOW_NONROOT=1 HARDEN_BUNDLE_OFFLINE=1 \
  HARDEN_PLUGIN_DIR="$P_DEG" HARDEN_LOG_BASE="${TMP}/l_bdeg2" HARDEN_STATE_DIR="${TMP}/st_bd2" \
  "${ROOT_DIR}/harden.sh" bundle --allow-degraded >"${TMP}/bdeg_allow.out" 2>&1
rc_bdeg_allow=$?
set -e
if [[ "$rc_bdeg" -eq 2 && "$rc_bdeg_allow" -eq 0 ]] \
   && grep -q '^DEEP_AUDIT_OVERALL=DEGRADED$' "${TMP}/bdeg.out" \
   && grep -q '^DEEP_AUDIT_OVERALL=DEGRADED$' "${TMP}/bdeg_allow.out"; then
  pass "v4.3.1 P1-2 full bundle DEGRADED (rc=2 strict, rc=0 with --allow-degraded)"
else
  fail "v4.3.1 full bundle DEGRADED failed: rc=${rc_bdeg} allow_rc=${rc_bdeg_allow}"
fi

# 15c. FAIL scenario (rc=1 even with --allow-degraded)
P_FAIL="${TMP}/p_bfail"
L_FAIL="${TMP}/l_bfail"
mkdir -p "$P_FAIL" "$L_FAIL"
cat > "${P_FAIL}/10_fail.sh" << EOF
#!/usr/bin/env bash
set -Eeuo pipefail
source "${ROOT_DIR}/lib/common.sh"
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=10_fail\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=fail\n' ;;
  verify) write_detail_header "\$2" "10_fail" "FAIL" "broken"; exit 1 ;;
esac
EOF
chmod 0755 "${P_FAIL}/10_fail.sh"
set +e
PATH="${MBIN}:$PATH" HARDEN_ALLOW_NONROOT=1 HARDEN_BUNDLE_OFFLINE=1 \
  HARDEN_PLUGIN_DIR="$P_FAIL" HARDEN_LOG_BASE="$L_FAIL" HARDEN_STATE_DIR="${TMP}/st_bf" \
  "${ROOT_DIR}/harden.sh" bundle --allow-degraded >"${TMP}/bfail.out" 2>&1
rc_bfail=$?
set -e
if [[ "$rc_bfail" -eq 1 ]] && grep -q '^DEEP_AUDIT_OVERALL=FAIL$' "${TMP}/bfail.out"; then
  pass "v4.3.1 P1-2 full bundle FAIL returns rc=1 even with --allow-degraded"
else
  fail "v4.3.1 full bundle FAIL check failed: rc=${rc_bfail} out=$(cat "${TMP}/bfail.out")"
fi

# 16. v4.3.1 P2-2, P2-3, P2-5 + operator webhook receipt confirmation guards
if grep -q 'sourcestats' "${ROOT_DIR}/plugins/20_chrony_nts.sh" \
   && grep -q 'Root dispersion' "${ROOT_DIR}/plugins/20_chrony_nts.sh" \
   && grep -q 'usable_sources' "${ROOT_DIR}/plugins/20_chrony_nts.sh" \
   && grep -q 'UNBOUND_FORWARD_ADDRS=' "${ROOT_DIR}/plugins/20_unbound_dot.sh" \
   && grep -q 'UNBOUND_DO_NOT_QUERY_LOCALHOST=' "${ROOT_DIR}/plugins/20_unbound_dot.sh" \
   && grep -q '%{http_code}' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && grep -q 'Did you actually receive the self-test alert' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && grep -q 'HARDEN_WEBHOOK_ASSUME_RECEIVED' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && grep -q 'rm -f /etc/alert-webhook.env' "${ROOT_DIR}/plugins/40_alert_webhook.sh"; then
  pass "v4.3.1 P2-2/P2-3/P2-5 chrony quality gate, unbound DoT evidence, webhook HTTP status + y/n receipt check"
else
  fail "v4.3.1 P2-2/P2-3/P2-5 plugin guards missing"
fi

# 17. v4.3.2 F-01: bundle --out <existing_dir> must NEVER chmod existing directory (e.g. 1777/0755 -> 0700)
EXISTING_OUT="${TMP}/existing_out_dir"
mkdir -p "$EXISTING_OUT"
chmod 1777 "$EXISTING_OUT"
perm_before="$(stat -c '%a' "$EXISTING_OUT")"
set +e
HARDEN_LOG_BASE="${TMP}/bundle_log" HARDEN_ALLOW_NONROOT=1 \
  "${ROOT_DIR}/harden.sh" bundle --skip-deep --out "$EXISTING_OUT" >"${TMP}/b_out_perm.out" 2>&1
rc_bperm=$?
set -e
perm_after="$(stat -c '%a' "$EXISTING_OUT")"
if [[ "$rc_bperm" -eq 0 && "$perm_before" == "$perm_after" && "$perm_after" == "1777" ]]; then
  pass "v4.3.2 F-01 bundle --out preserves existing directory permissions (1777 unchanged)"
else
  fail "v4.3.2 F-01 bundle --out altered directory mode: rc=${rc_bperm} before=${perm_before} after=${perm_after}"
fi

# 18. v4.3.2 F-02: verify_single_gpg_key rejects multi-key (bundled) keyring and accepts single valid key
MOCK_GPG="${TMP}/mock_gpg_bin"
mkdir -p "$MOCK_GPG"
cat > "${MOCK_GPG}/gpg" << 'EOF'
#!/usr/bin/env bash
cat "${@: -1}"
EOF
chmod 0755 "${MOCK_GPG}/gpg"
cat > "${TMP}/single.colons" << 'EOF'
pub:-:4096:1:7EA0A9C3F273FCD8:1487785772:::u:::scESC::::::23::0:
fpr:::::::::9DC858229FC7DD38854AE2D88D81803C0EBFCD88:
EOF
cat > "${TMP}/bundled.colons" << 'EOF'
pub:-:4096:1:7EA0A9C3F273FCD8:1487785772:::u:::scESC::::::23::0:
fpr:::::::::9DC858229FC7DD38854AE2D88D81803C0EBFCD88:
pub:-:256:22:DEADBEEF12345678:1700000000:::u:::scESC::::::23::0:
fpr:::::::::002391D82EC9635F360F957B39522D37DBE4E6B6:
EOF
set +e
PATH="${MOCK_GPG}:$PATH" bash -c '
  source "'"${ROOT_DIR}/lib/common.sh"'"
  eval "$(awk "/^verify_single_gpg_key\(\)/,/^}/" "'"${ROOT_DIR}/plugins/30_docker_engine.sh"'")"
  verify_single_gpg_key "'"${TMP}/single.colons"'" "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
' >/dev/null 2>&1
rc_gpg_ok=$?
PATH="${MOCK_GPG}:$PATH" bash -c '
  source "'"${ROOT_DIR}/lib/common.sh"'"
  eval "$(awk "/^verify_single_gpg_key\(\)/,/^}/" "'"${ROOT_DIR}/plugins/30_docker_engine.sh"'")"
  verify_single_gpg_key "'"${TMP}/bundled.colons"'" "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
' >/dev/null 2>&1
rc_gpg_bad=$?
set -e
if [[ "$rc_gpg_ok" -eq 0 && "$rc_gpg_bad" -ne 0 ]]; then
  pass "v4.3.2 F-02 verify_single_gpg_key accepts single valid key and rejects multi-key bundle"
else
  fail "v4.3.2 F-02 GPG check failed: ok=${rc_gpg_ok} bad=${rc_gpg_bad}"
fi

# 19. v4.3.2 F-03/F-11/F-12/P2-7/P2-8: netcheck invalid DoT rejected, non-root verify fail-closed,
#     invalid --only does not clobber latest-verify/latest-apply, webhook 2xx & KSPP 36-key guards
set +e
HARDEN_DOT_UPSTREAMS="9.9.9.9#dns.quad9.net" "${ROOT_DIR}/harden.sh" netcheck >"${TMP}/nc_inv.out" 2>&1
rc_nc_inv=$?
set -e
# Test F-12: latest-verify preserved when verify --only bogus fails
LV_BEFORE="$(readlink -f "${TMP}/log_strict_det/latest-verify")"
set +e
HARDEN_PLUGIN_DIR="${TMP}/p_strict_det" HARDEN_LOG_BASE="${TMP}/log_strict_det" HARDEN_ALLOW_NONROOT=1 \
  "${ROOT_DIR}/harden.sh" verify --only nonexistent_plugin >/dev/null 2>&1
rc_v_inv=$?
set -e
LV_AFTER="$(readlink -f "${TMP}/log_strict_det/latest-verify")"
# Test F-11: non-root verify without HARDEN_ALLOW_NONROOT fails closed
rc_v_nonroot=1
if (( EUID != 0 )); then
  set +e
  HARDEN_LOG_BASE="${TMP}/log_strict_det" "${ROOT_DIR}/harden.sh" verify >/dev/null 2>&1
  rc_v_nonroot=$?
  set -e
fi
kspp_cnt="$(grep -cE '^[[:space:]]+"[a-z0-9_.]+=[a-z0-9]+"$' "${ROOT_DIR}/plugins/20_kspp_sysctl.sh" || echo 0)"
if [[ "$rc_nc_inv" -eq 2 && "$rc_v_inv" -eq 2 && "$LV_BEFORE" == "$LV_AFTER" && "$rc_v_nonroot" -eq 1 ]] \
   && (( kspp_cnt == 36 )) \
   && grep -q '::1/128' "${ROOT_DIR}/plugins/02_openssh_pq.sh" \
   && grep -q 'passwd -S' "${ROOT_DIR}/plugins/01_admin_sudo.sh" \
   && grep -q 'live-apparmor-not-active' "${ROOT_DIR}/plugins/30_docker_engine.sh" \
   && grep -q 'mmin +2880' "${ROOT_DIR}/plugins/30_unattended_upgrades.sh" \
   && grep -q '2\[0-9\]\[0-9\]' "${ROOT_DIR}/plugins/40_alert_webhook.sh"; then
  pass "v4.3.2 F-03/F-11/F-12/P2-7/P2-8 netcheck strict DoT, non-root verify gate, --only symlink safety, 36 KSPP keys"
else
  fail "v4.3.2 regression guard failed: nc_inv=${rc_nc_inv} v_inv=${rc_v_inv} lv_same=$([[ "$LV_BEFORE" == "$LV_AFTER" ]] && echo 1 || echo 0) nonroot=${rc_v_nonroot} kspp=${kspp_cnt}"
fi

# 20. v4.3.3 N-01..N-08: explicit apparmor, KSPP precheck-before-write, bundle non-root gate,
#     DoT port/IPv4 bounds, 02_openssh_pq PermitOpen/root-key ownership, webhook 600:root:root
rc_b_nonroot=1
if (( EUID != 0 )); then
  set +e
  HARDEN_LOG_BASE="${TMP}/log_strict_det" "${ROOT_DIR}/harden.sh" bundle --skip-deep >/dev/null 2>&1
  rc_b_nonroot=$?
  set -e
fi
set +e
HARDEN_DOT_UPSTREAMS="999.999.999.999@853#dns.quad9.net" "${ROOT_DIR}/harden.sh" netcheck >/dev/null 2>&1
rc_dot_ip=$?
HARDEN_DOT_UPSTREAMS="9.9.9.9@99999#dns.quad9.net" "${ROOT_DIR}/harden.sh" netcheck >/dev/null 2>&1
rc_dot_port=$?
set -e
kspp_apply_first="$(awk '/^cmd_apply\(\)/{f=1;next} f && NF{print;exit}' "${ROOT_DIR}/plugins/20_kspp_sysctl.sh")"
if [[ "$rc_b_nonroot" -eq 1 && "$rc_dot_ip" -eq 2 && "$rc_dot_port" -eq 2 ]] \
   && grep -q 'unprivileged_userns_clone' <<< "$kspp_apply_first" \
   && grep -Eq 'dnsutils apparmor' "${ROOT_DIR}/plugins/00_system_base.sh" \
   && grep -q 'aa-status apparmor_parser' "${ROOT_DIR}/plugins/00_system_base.sh" \
   && grep -q 'permitopen-incomplete' "${ROOT_DIR}/plugins/02_openssh_pq.sh" \
   && grep -q 'root-authorized-keys-present' "${ROOT_DIR}/plugins/02_openssh_pq.sh" \
   && ! grep -q 'root-authorized-keys-present' "${ROOT_DIR}/plugins/01_admin_sudo.sh" \
   && grep -q '600:root:root' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && grep -q '700:root:root' "${ROOT_DIR}/plugins/40_alert_webhook.sh"; then
  pass "v4.3.3 N-01..N-08 apparmor pkg, KSPP precheck order, bundle non-root gate, DoT bounds, SSH/webhook verify"
else
  fail "v4.3.3 regression guard failed: b_nonroot=${rc_b_nonroot} dot_ip=${rc_dot_ip} dot_port=${rc_dot_port} kspp_first=${kspp_apply_first}"
fi

# 21. v4.4.0: GUARDED_SKIP (rc=75) in commands/apply.sh preserves STATUS=DONE without FAILED pollution
mkdir -p "${TMP}/p_guard" "${TMP}/st_guard" "${TMP}/log_guard"
cat <<'EOF' > "${TMP}/p_guard/10_mock_guard.sh"
#!/usr/bin/env bash
case "${1:-}" in
  meta)
    printf 'PLUGIN_ID=10_mock_guard\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Mock guarded plugin\n'
    ;;
  apply)
    printf '[WARN] Mock externally managed config detected; GUARDED_SKIP.\n' >&2
    exit 75
    ;;
  verify)
    printf 'PLUGIN_ID=10_mock_guard\nSTATUS=PASS\nSUMMARY=ok\n--- EVIDENCE ---\n' > "$2"
    exit 0
    ;;
esac
EOF
chmod 0755 "${TMP}/p_guard/10_mock_guard.sh"
printf 'PLUGIN_ID=10_mock_guard\nBATCH=10\nCRITICALITY=required\nSTATUS=DONE\nEXIT_CODE=0\nUPDATED_UTC=2026-01-01T00:00:00Z\nRUN_ID=prior\n' > "${TMP}/st_guard/10_mock_guard.env"
set +e
HARDEN_PLUGIN_DIR="${TMP}/p_guard" HARDEN_STATE_DIR="${TMP}/st_guard" HARDEN_LOG_BASE="${TMP}/log_guard" \
  HARDEN_LOCK_FILE="${TMP}/guard.lock" HARDEN_ALLOW_NONROOT=1 \
  "${ROOT_DIR}/harden.sh" apply --only 10_mock_guard --force >"${TMP}/guard_apply.out" 2>&1
rc_guard_apply=$?
HARDEN_PLUGIN_DIR="${TMP}/p_guard" HARDEN_STATE_DIR="${TMP}/st_guard" HARDEN_LOG_BASE="${TMP}/log_guard" \
  HARDEN_ALLOW_NONROOT=1 \
  "${ROOT_DIR}/harden.sh" status >"${TMP}/guard_status.out" 2>&1
rc_guard_status=$?
set -e
if [[ "$rc_guard_apply" -eq 0 && "$rc_guard_status" -eq 0 ]] \
   && grep -q 'GUARDED_SKIP' "${TMP}/guard_apply.out" \
   && grep -q '^STATUS=DONE$' "${TMP}/st_guard/10_mock_guard.env" \
   && grep -q '^GUARDED_SKIP=1$' "${TMP}/st_guard/10_mock_guard.env" \
   && grep -q '^SKIPPED_COUNT=1$' "${TMP}/log_guard/latest-apply/summary.env" \
   && grep -Eq '10_mock_guard[[:space:]]+required[[:space:]]+DONE' "${TMP}/guard_status.out"; then
  pass "v4.4.0 GUARDED_SKIP (rc=75) preserves STATUS=DONE and increments SKIPPED_COUNT cleanly"
else
  fail "v4.4.0 GUARDED_SKIP failed: apply_rc=${rc_guard_apply} status_rc=${rc_guard_status}"
fi

# 22. v4.4.0: 10_nftables guard (externally-managed marker + dport 443 -> rc=75), Docker-safe ExecStop drop-in,
#     IP options drop before established/related, and standalone SMTP 25 + high-risk egress port rejection
#     (isolate /etc/nftables.conf, /etc/systemd/system/nftables.service.d, /run/systemd/system, and systemctl
#      into ${TMP} so root+systemd hosts never receive real filesystem writes or daemon-reload)
mkdir -p "${TMP}/nft_test/plugins" "${TMP}/nft_test/bin" "${TMP}/nft_test/run_systemd"
ln -s "${ROOT_DIR}/lib" "${TMP}/nft_test/lib"
cat <<'EOF' > "${TMP}/nft_test/bin/systemctl"
#!/usr/bin/env bash
exit 0
EOF
chmod 0755 "${TMP}/nft_test/bin/systemctl"
sed -e "s|/etc/nftables.conf|${TMP}/nft_test/nftables.conf|g" \
    -e "s|/etc/systemd/system/nftables.service.d|${TMP}/nft_test/nftables.service.d|g" \
    -e "s|/run/systemd/system|${TMP}/nft_test/run_systemd|g" \
    "${ROOT_DIR}/plugins/10_nftables.sh" > "${TMP}/nft_test/plugins/10_nftables_copy.sh"
chmod 0755 "${TMP}/nft_test/plugins/10_nftables_copy.sh"
printf '# vps-hardening:externally-managed\ntable inet host_fw {}\n' > "${TMP}/nft_test/nftables.conf"
set +e
PATH="${TMP}/nft_test/bin:${PATH}" "${TMP}/nft_test/plugins/10_nftables_copy.sh" apply >"${TMP}/nft_test/marker.out" 2>&1
rc_nft_marker=$?
printf 'table inet host_fw { chain input { tcp dport 443 accept; } }\n' > "${TMP}/nft_test/nftables.conf"
PATH="${TMP}/nft_test/bin:${PATH}" "${TMP}/nft_test/plugins/10_nftables_copy.sh" apply >"${TMP}/nft_test/p443.out" 2>&1
rc_nft_443=$?
set -e
hdr_line="$(grep -n 'ip protocol tcp ip hdrlength > 5 counter drop' "${ROOT_DIR}/plugins/10_nftables.sh" | head -n1 | cut -d: -f1)"
est_line="$(grep -n 'ct state established,related accept' "${ROOT_DIR}/plugins/10_nftables.sh" | tail -n1 | cut -d: -f1)"
dropin_guard_ok=1
if [[ "${EUID}" -eq 0 ]]; then
  if [[ ! -f "${TMP}/nft_test/nftables.service.d/no-flush-all.conf" ]] \
     || ! grep -q '^ExecStop=-/usr/sbin/nft delete table inet host_fw$' "${TMP}/nft_test/nftables.service.d/no-flush-all.conf"; then
    dropin_guard_ok=0
  fi
fi
if [[ "$rc_nft_marker" -eq 75 && "$rc_nft_443" -eq 75 && "$dropin_guard_ok" -eq 1 ]] \
   && [[ -n "$hdr_line" && -n "$est_line" ]] && (( hdr_line < est_line )) \
   && grep -q 'no-flush-all.conf' "${ROOT_DIR}/plugins/10_nftables.sh" \
   && grep -q 'ExecStop=-/usr/sbin/nft delete table inet host_fw' "${ROOT_DIR}/plugins/10_nftables.sh" \
   && grep -q 'install_docker_safe_dropin' "${ROOT_DIR}/plugins/10_nftables.sh" \
   && grep -q 'missing:nftables-no-flush-dropin' "${ROOT_DIR}/plugins/10_nftables.sh" \
   && grep -q 'tcp dport { 465, 587, 135, 137-139, 445 } reject' "${ROOT_DIR}/plugins/10_nftables.sh" \
   && grep -q '^[[:space:]]*tcp dport 25 reject$' "${ROOT_DIR}/plugins/10_nftables.sh"; then
  pass "v4.4.0 10_nftables guard rc=75 (isolated), Docker-safe ExecStop drop-in, IP options drop, and egress rejects verified"
else
  fail "v4.4.0 10_nftables guard/hardening failed: marker_rc=${rc_nft_marker} p443_rc=${rc_nft_443} dropin_ok=${dropin_guard_ok} hdr=${hdr_line} est=${est_line}"
fi

# 23. v4.4.0: 20_unbound_dot RFC 8767 serve-expired directives & private/RFC1918 DoT upstream DEGRADED check
mkdir -p "${TMP}/ub_test/plugins"
ln -s "${ROOT_DIR}/lib" "${TMP}/ub_test/lib"
sed -e "s|/etc/unbound/unbound.conf.d/00-hardening.conf|${TMP}/ub_test/00-hardening.conf|g" \
    -e "s|/etc/resolv.conf|${TMP}/ub_test/resolv.conf|g" \
    "${ROOT_DIR}/plugins/20_unbound_dot.sh" > "${TMP}/ub_test/plugins/20_unbound_copy.sh"
chmod 0755 "${TMP}/ub_test/plugins/20_unbound_copy.sh"
cat <<'EOF' > "${TMP}/ub_test/00-hardening.conf"
server:
    do-not-query-localhost: no
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 192.168.200.1@18853#cloudflare-dns.com
EOF
printf 'nameserver 127.0.0.1\n' > "${TMP}/ub_test/resolv.conf"
set +e
"${TMP}/ub_test/plugins/20_unbound_copy.sh" verify "${TMP}/ub_test/detail_priv.txt" >/dev/null 2>&1
rc_ub_priv=$?
HARDEN_ALLOW_LAB_DOT=1 "${TMP}/ub_test/plugins/20_unbound_copy.sh" verify "${TMP}/ub_test/detail_allow.txt" >/dev/null 2>&1
rc_ub_allow=$?
set -e
if grep -q 'serve-expired: yes' "${ROOT_DIR}/plugins/20_unbound_dot.sh" \
   && grep -q 'serve-expired-ttl: 259200' "${ROOT_DIR}/plugins/20_unbound_dot.sh" \
   && grep -q 'serve-expired-client-timeout: 1800' "${ROOT_DIR}/plugins/20_unbound_dot.sh" \
   && grep -q 'lab-private-dot-upstream' "${TMP}/ub_test/detail_priv.txt" \
   && ! grep -q 'lab-private-dot-upstream' "${TMP}/ub_test/detail_allow.txt"; then
  pass "v4.4.0 20_unbound_dot RFC 8767 serve-expired, private DoT DEGRADED, and HARDEN_ALLOW_LAB_DOT=1 opt-in verified"
else
  fail "v4.4.0 20_unbound_dot check failed: rc_ub_priv=${rc_ub_priv} rc_ub_allow=${rc_ub_allow}"
fi

# 24. v4.4.0: 30_unattended_upgrades HARDEN_JOURNAL_RETENTION validation, MaxRetentionSec verify, and UTC neutrality
set +e
HARDEN_JOURNAL_RETENTION="bad-span" "${ROOT_DIR}/plugins/30_unattended_upgrades.sh" apply >"${TMP}/jr_inv.out" 2>&1
rc_jr_inv=$?
set -e
if [[ "$rc_jr_inv" -eq 1 ]] \
   && grep -q 'HARDEN_REBOOT_TIME:-04:30' "${ROOT_DIR}/plugins/30_unattended_upgrades.sh" \
   && grep -q 'HARDEN_JOURNAL_RETENTION:-7day' "${ROOT_DIR}/plugins/30_unattended_upgrades.sh" \
   && grep -q 'MaxRetentionSec=' "${ROOT_DIR}/plugins/30_unattended_upgrades.sh" \
   && grep -q 'missing:journald-max-retention' "${ROOT_DIR}/plugins/30_unattended_upgrades.sh" \
   && grep -q 'mandatory UTC reboot window' "${ROOT_DIR}/plugins/30_unattended_upgrades.sh"; then
  pass "v4.4.0 30_unattended_upgrades journald retention guard, UTC clarity, and neutral 04:30 default verified"
else
  fail "v4.4.0 30_unattended_upgrades check failed: rc_jr_inv=${rc_jr_inv}"
fi

# 25. Dynamic version consistency across runtime and optional top-level docs (tar.gz/zip/repo safe)
harden_ver="$(awk -F'"' '/^HARDEN_VERSION="v[0-9]+\.[0-9]+\.[0-9]+"$/{print $2; exit}' "${ROOT_DIR}/lib/common.sh")"
cmd_ver_ok=1
for _cf in "${ROOT_DIR}"/commands/*.sh; do
  if ! grep -Fq "(${harden_ver})" "$_cf"; then
    cmd_ver_ok=0
    break
  fi
done
if [[ -n "$harden_ver" && "$cmd_ver_ok" -eq 1 ]] \
   && grep -Fq "(${harden_ver})" "${ROOT_DIR}/harden.sh" \
   && { [[ ! -f "${ROOT_DIR}/README.md" ]] || grep -Fxq "# Debian 13 (Trixie) VPS Hardening System (${harden_ver})" "${ROOT_DIR}/README.md"; } \
   && { [[ ! -f "${ROOT_DIR}/CHANGELOG.md" ]] || grep -Eq "^## ${harden_ver//./\\.} " "${ROOT_DIR}/CHANGELOG.md"; }; then
  pass "version consistency (${harden_ver}) verified across runtime and present documentation"
else
  fail "version consistency check failed: harden_ver=${harden_ver:-empty} cmd_ver_ok=${cmd_ver_ok}"
fi

# 26. v4.4.1: Docker >= 29.10.2 baseline floor and Batch 00 automatic /var/run/reboot-required handoff check
if grep -q 'ge "29.10.2"' "${ROOT_DIR}/plugins/30_docker_engine.sh" \
   && grep -q 'docker-ver<29.10.2:' "${ROOT_DIR}/plugins/30_docker_engine.sh" \
   && ! grep -q '29.3.1' "${ROOT_DIR}/plugins/30_docker_engine.sh" \
   && grep -q '/var/run/reboot-required' "${ROOT_DIR}/commands/apply.sh" \
   && grep -q 'NEED REBOOT:' "${ROOT_DIR}/commands/apply.sh" \
   && grep -q 'NO REBOOT NEEDED:' "${ROOT_DIR}/commands/apply.sh"; then
  pass "v4.4.1 Docker >= 29.10.2 floor and Batch 00 automatic reboot-required handoff verified"
else
  fail "v4.4.1 Docker floor or Batch 00 reboot-required handoff check failed"
fi


# 27. v4.4.2: Webhook IPv4 pinning, redaction, 0700 state dir, bundle cursor drain, lock gating & ssh-auth-watch tests
mkdir -p "${TMP}/wh442/bin"
awk "/^  cat <<'EOF' > \/usr\/local\/sbin\/ssh-auth-watch\.sh/{flag=1;next} /^EOF/{if(flag){flag=0;exit}} flag" \
  "${ROOT_DIR}/plugins/40_alert_webhook.sh" > "${TMP}/wh442/ssh-auth-watch.sh"
chmod 0755 "${TMP}/wh442/ssh-auth-watch.sh"
bash -n "${TMP}/wh442/ssh-auth-watch.sh"
cat <<'EOF' > "${TMP}/wh442/mock-notify.sh"
#!/usr/bin/env bash
printf '%s | %s\n' "$1" "$2" >> "${MOCK_NOTIFY_LOG}"
EOF
chmod 0755 "${TMP}/wh442/mock-notify.sh"
# Deterministic journalctl stub modelling --cursor-file seeding (-n 0) vs full drain/read
cat <<'EOF' > "${TMP}/wh442/bin/journalctl"
#!/usr/bin/env bash
set -euo pipefail
cfile=""
nval=""
while (( $# > 0 )); do
  case "$1" in
    --cursor-file=*) cfile="${1#*=}"; shift ;;
    -n) nval="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done
[[ -n "$cfile" ]] || exit 0
if [[ ! -f "$cfile" ]]; then
  printf 'cursor=0\n' > "$cfile"
  exit 0
fi
if [[ "$nval" == "0" ]]; then
  printf 'cursor=partial\n' > "$cfile"
  exit 0
fi
printf 'cursor=tail\n' > "$cfile"
printf 'Failed publickey for opsadmin from 127.0.0.1 port 53333 ssh2\n'
EOF
chmod 0755 "${TMP}/wh442/bin/journalctl"
curl4_cnt="$(grep -c '/usr/bin/curl -4 -fsSg --max-time 15 --config - -X POST' "${ROOT_DIR}/plugins/40_alert_webhook.sh")"
# (a) Normal login & disconnect -> 0 alerts
cat <<'EOF' > "${TMP}/wh442/normal.log"
Accepted publickey for opsadmin from 127.0.0.1 port 51234 ssh2: ED25519 SHA256:abc
Disconnected from user opsadmin 127.0.0.1 port 51234
EOF
: > "${TMP}/wh442/notify_normal.log"
MOCK_NOTIFY_LOG="${TMP}/wh442/notify_normal.log" \
  VPS_NOTIFY_BIN="${TMP}/wh442/mock-notify.sh" \
  SSH_AUTH_WATCH_AUDIT_LOCK="${TMP}/wh442/no-lock" \
  SSH_AUTH_WATCH_INPUT_FILE="${TMP}/wh442/normal.log" \
  SSH_AUTH_WATCH_STATE_FILE="${TMP}/wh442/state_norm.env" \
  "${TMP}/wh442/ssh-auth-watch.sh"
# (b) Anomaly events -> 1 aggregated redacted alert (no opsadmin, no MySecretTypo123, no 127.0.0.1)
cat <<'EOF' > "${TMP}/wh442/anom.log"
Failed publickey for opsadmin from 127.0.0.1 port 52222 ssh2
Invalid user MySecretTypo123 from 127.0.0.1 port 52223
Did not receive identification string from 127.0.0.1 port 52224
EOF
: > "${TMP}/wh442/notify_anom.log"
MOCK_NOTIFY_LOG="${TMP}/wh442/notify_anom.log" \
  VPS_NOTIFY_BIN="${TMP}/wh442/mock-notify.sh" \
  SSH_AUTH_WATCH_AUDIT_LOCK="${TMP}/wh442/no-lock" \
  SSH_AUTH_WATCH_INPUT_FILE="${TMP}/wh442/anom.log" \
  SSH_AUTH_WATCH_STATE_FILE="${TMP}/wh442/state_anom.env" \
  HARDEN_SSH_ALERT_COOLDOWN=300 \
  "${TMP}/wh442/ssh-auth-watch.sh"
# (c) Immediate replay inside 300s cooldown -> suppressed, SUPPRESSED_TOTAL=3
MOCK_NOTIFY_LOG="${TMP}/wh442/notify_anom.log" \
  VPS_NOTIFY_BIN="${TMP}/wh442/mock-notify.sh" \
  SSH_AUTH_WATCH_AUDIT_LOCK="${TMP}/wh442/no-lock" \
  SSH_AUTH_WATCH_INPUT_FILE="${TMP}/wh442/anom.log" \
  SSH_AUTH_WATCH_STATE_FILE="${TMP}/wh442/state_anom.env" \
  HARDEN_SSH_ALERT_COOLDOWN=300 \
  "${TMP}/wh442/ssh-auth-watch.sh"
# (d) Active audit lock (live PID) suppresses alert; stale lock (dead PID) does not block alert
printf '%s\n' "$$" > "${TMP}/wh442/live.lock"
: > "${TMP}/wh442/notify_lock.log"
MOCK_NOTIFY_LOG="${TMP}/wh442/notify_lock.log" \
  VPS_NOTIFY_BIN="${TMP}/wh442/mock-notify.sh" \
  SSH_AUTH_WATCH_AUDIT_LOCK="${TMP}/wh442/live.lock" \
  SSH_AUTH_WATCH_INPUT_FILE="${TMP}/wh442/anom.log" \
  SSH_AUTH_WATCH_STATE_FILE="${TMP}/wh442/state_lock.env" \
  "${TMP}/wh442/ssh-auth-watch.sh"
live_lock_lines="$(wc -l < "${TMP}/wh442/notify_lock.log" | tr -d ' ')"
printf '999999\n' > "${TMP}/wh442/stale.lock"
MOCK_NOTIFY_LOG="${TMP}/wh442/notify_lock.log" \
  VPS_NOTIFY_BIN="${TMP}/wh442/mock-notify.sh" \
  SSH_AUTH_WATCH_AUDIT_LOCK="${TMP}/wh442/stale.lock" \
  SSH_AUTH_WATCH_INPUT_FILE="${TMP}/wh442/anom.log" \
  SSH_AUTH_WATCH_STATE_FILE="${TMP}/wh442/state_lock.env" \
  "${TMP}/wh442/ssh-auth-watch.sh"
stale_lock_lines="$(wc -l < "${TMP}/wh442/notify_lock.log" | tr -d ' ')"
# (e) Production journalctl cursor path: creates cursor dir 0700, seeds on run 1 (0 alerts), alerts on run 2
: > "${TMP}/wh442/notify_jctl.log"
PATH="${TMP}/wh442/bin:${PATH}" MOCK_NOTIFY_LOG="${TMP}/wh442/notify_jctl.log" \
  VPS_NOTIFY_BIN="${TMP}/wh442/mock-notify.sh" \
  SSH_AUTH_WATCH_AUDIT_LOCK="${TMP}/wh442/no-lock" \
  SSH_AUTH_WATCH_CURSOR_FILE="${TMP}/wh442/cdir/watch.cursor" \
  SSH_AUTH_WATCH_STATE_FILE="${TMP}/wh442/state_jctl.env" \
  "${TMP}/wh442/ssh-auth-watch.sh"
jctl_run1_lines="$(wc -l < "${TMP}/wh442/notify_jctl.log" | tr -d ' ')"
cdir_mode="$(stat -c '%a' "${TMP}/wh442/cdir" 2>/dev/null || echo missing)"
PATH="${TMP}/wh442/bin:${PATH}" MOCK_NOTIFY_LOG="${TMP}/wh442/notify_jctl.log" \
  VPS_NOTIFY_BIN="${TMP}/wh442/mock-notify.sh" \
  SSH_AUTH_WATCH_AUDIT_LOCK="${TMP}/wh442/no-lock" \
  SSH_AUTH_WATCH_CURSOR_FILE="${TMP}/wh442/cdir/watch.cursor" \
  SSH_AUTH_WATCH_STATE_FILE="${TMP}/wh442/state_jctl.env" \
  "${TMP}/wh442/ssh-auth-watch.sh"
jctl_run2_lines="$(wc -l < "${TMP}/wh442/notify_jctl.log" | tr -d ' ')"
norm_lines="$(wc -l < "${TMP}/wh442/notify_normal.log" | tr -d ' ')"
anom_lines="$(wc -l < "${TMP}/wh442/notify_anom.log" | tr -d ' ')"
if [[ "$curl4_cnt" -eq 4 ]] \
   && ! grep -q '\${PAM_USER}' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && grep -q 'acct=admin' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && grep -q 'install -d -m 0700 /var/lib/vps-hardening' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && ! grep -q 'install -d -m 0755 /var/lib/vps-hardening' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && grep -q 'install -d -m 0700 "$CURSOR_DIR"' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && ! grep -q 'mkdir -p "$CURSOR_DIR"' "${ROOT_DIR}/plugins/40_alert_webhook.sh" \
   && grep -q 'vps-harden-ssh-audit.lock' "${ROOT_DIR}/commands/bundle.sh" \
   && grep -q 'journalctl -u ssh.service --cursor-file=/var/lib/vps-hardening/ssh-auth-watch.cursor -o cat --no-pager' "${ROOT_DIR}/commands/bundle.sh" \
   && ! grep -q 'journalctl -u ssh.service -n 0 --cursor-file=/var/lib/vps-hardening/ssh-auth-watch.cursor' "${ROOT_DIR}/commands/bundle.sh" \
   && [[ "$norm_lines" -eq 0 && "$anom_lines" -eq 1 ]] \
   && [[ "$live_lock_lines" -eq 0 && "$stale_lock_lines" -eq 1 ]] \
   && [[ "$cdir_mode" == "700" && "$jctl_run1_lines" -eq 0 && "$jctl_run2_lines" -eq 1 ]] \
   && grep -q 'events=3 auth_fail=1 invalid_user=1 preauth_probe=1' "${TMP}/wh442/notify_anom.log" \
   && ! grep -Eq '(opsadmin|MySecretTypo123|127\.0\.0\.1)' "${TMP}/wh442/notify_anom.log" \
   && grep -q '^SUPPRESSED_TOTAL=3$' "${TMP}/wh442/state_anom.env"; then
  pass "v4.4.2 webhook IPv4 pinning, redaction, 0700 dir, cursor drain, lock gating, and cooldown verified"
else
  fail "v4.4.2 webhook/ssh-auth-watch failed: curl4=${curl4_cnt} norm=${norm_lines} anom=${anom_lines} lock=${live_lock_lines}/${stale_lock_lines} jctl=${cdir_mode}/${jctl_run1_lines}/${jctl_run2_lines}"
fi

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
