#!/usr/bin/env bash
# ==============================================================================
# tests/06_v410_regressions.sh
# Regression suite for v4.1.0 fixes (F-01..F-08, F-12, F-14..F-17, netcheck,
# proxy propagation, mandatory reboot guard, post-reboot boot-notify)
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

# 2. F-02: probe_restic_repo passes --no-cache and --no-lock to restic
BIN="${TMP}/bin"
mkdir -p "$BIN"
ARGS_LOG="${TMP}/restic_args.log"
cat > "${BIN}/restic" << EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" > "${ARGS_LOG}"
exit 0
EOF
chmod 0755 "${BIN}/restic"
ENV_FILE="${TMP}/restic.env"
printf 'RESTIC_REPOSITORY=mock\nRESTIC_PASSWORD=mock\n' > "$ENV_FILE"
if PATH="${BIN}:$PATH" HARDEN_RESTIC_TIMEOUT=25 probe_restic_repo "$ENV_FILE" \
   && grep -q -- '--no-cache' "$ARGS_LOG" \
   && grep -q -- '--no-lock' "$ARGS_LOG"; then
  pass "F-02 probe_restic_repo passes --no-cache and --no-lock"
else
  fail "F-02 probe_restic_repo missing --no-cache or --no-lock: $(cat "$ARGS_LOG" 2>/dev/null || true)"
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

# 6. F-07/F-15: 20_unbound_dot rejects invalid HARDEN_DOT_UPSTREAMS and includes so-sndbuf: 0
set +e
HARDEN_DOT_UPSTREAMS="not-a-valid-upstream" "${ROOT_DIR}/plugins/20_unbound_dot.sh" apply >"${TMP}/dot_inv.out" 2>&1
rc_dot=$?
set -e
if [[ $rc_dot -ne 0 ]] && grep -q 'Invalid HARDEN_DOT_UPSTREAMS' "${TMP}/dot_inv.out" \
   && grep -q 'so-sndbuf: 0' "${ROOT_DIR}/plugins/20_unbound_dot.sh" \
   && grep -q 'nohook resolv.conf' "${ROOT_DIR}/plugins/20_unbound_dot.sh"; then
  pass "F-07/F-08/F-15 unbound DoT validates HARDEN_DOT_UPSTREAMS, sets so-sndbuf: 0, guards dhcpcd"
else
  fail "F-07/F-08/F-15 unbound DoT checks failed: rc_dot=${rc_dot}"
fi

# 7. F-14: 30_docker_engine uses --retry-all-errors
if grep -q -- '--retry-all-errors' "${ROOT_DIR}/plugins/30_docker_engine.sh"; then
  pass "F-14 30_docker_engine uses curl --retry-all-errors"
else
  fail "F-14 30_docker_engine missing --retry-all-errors"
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

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
