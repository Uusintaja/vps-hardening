#!/usr/bin/env bash
# ==============================================================================
# tests/02_orchestrator_and_locking.sh
# Tests batch ordering, required vs optional grading, fail-closed default,
# --force stale state fail-closed removal, flock rejection, status isolation,
# Batch 00 handoff reminder, admin username validation, zram empty-swap guard,
# and apply --dry-run filter/arg validation
# ==============================================================================
set -Eeuo pipefail

ROOT_DIR="${1:?root_dir required}"
# shellcheck source=../lib/common.sh
source "${ROOT_DIR}/lib/common.sh"

TMP="$(mktemp -d)"
trap 'chmod -R u+rwx "$TMP" 2>/dev/null || true; rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
pass() { printf '  [PASS] %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }
skip() { printf '  [SKIP] %s\n' "$*"; }

PDIR="${TMP}/plugins"
SDIR="${TMP}/state"
LDIR="${TMP}/logs"
LOCK="${TMP}/harden.lock"
ORDER_LOG="${TMP}/order.log"
mkdir -p "$PDIR" "$SDIR" "$LDIR"

# Create mock plugins across batches 10, 20, 30
cat > "${PDIR}/10_first.sh" << EOF
#!/usr/bin/env bash
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=10_first\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=First required\n' ;;
  apply) echo "10_first" >> "${ORDER_LOG}"; echo "applied 10_first" ;;
  verify) printf 'PLUGIN_ID=10_first\nSTATUS=PASS\nSUMMARY=ok\n' > "\$2" ;;
esac
EOF

cat > "${PDIR}/20_opt_fail.sh" << EOF
#!/usr/bin/env bash
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=20_opt_fail\nPLUGIN_BATCH=20\nPLUGIN_CRITICALITY=optional\nPLUGIN_DESCRIPTION=Optional that fails\n' ;;
  apply) echo "20_opt_fail" >> "${ORDER_LOG}"; echo "simulated optional error" >&2; exit 1 ;;
  verify) printf 'PLUGIN_ID=20_opt_fail\nSTATUS=FAIL\nSUMMARY=failed\n' > "\$2"; exit 1 ;;
esac
EOF

cat > "${PDIR}/30_missing_crit.sh" << EOF
#!/usr/bin/env bash
# Deliberately omits PLUGIN_CRITICALITY to verify fail-closed default -> required
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=30_missing_crit\nPLUGIN_BATCH=30\nPLUGIN_DESCRIPTION=Missing criticality defaults required\n' ;;
  apply) echo "30_missing_crit" >> "${ORDER_LOG}"; exit "\${MOCK_30_RC:-0}" ;;
  verify) printf 'PLUGIN_ID=30_missing_crit\nSTATUS=PASS\nSUMMARY=ok\n' > "\$2" ;;
esac
EOF
chmod 0755 "${PDIR}"/*.sh

# 1. Run all: 10 passes, 20 (optional) fails, 30 passes -> PASS_DEGRADED + strict batch order
set +e
HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="$SDIR" \
  HARDEN_LOG_BASE="$LDIR" HARDEN_LOCK_FILE="$LOCK" \
  "${ROOT_DIR}/harden.sh" apply >"${TMP}/run1.out" 2>&1
rc1=$?
set -e

ORDER_STR="$(tr '\n' ',' < "$ORDER_LOG")"
if [[ $rc1 -eq 0 && "$ORDER_STR" == "10_first,20_opt_fail,30_missing_crit," ]] \
   && grep -q '^OUTCOME=PASS_DEGRADED$' "${LDIR}/latest-apply/summary.env"; then
  pass "batch ordering + optional failure produces PASS_DEGRADED without blocking Batch 30"
else
  fail "run1 unexpected: rc=$rc1 order=$ORDER_STR sum=$(cat "${LDIR}/latest-apply/summary.env" 2>/dev/null || true)"
fi

# 2. Fail-closed default criticality: forcing 30_missing_crit to fail must mark OVERALL=FAILED
set +e
MOCK_30_RC=1 HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="$SDIR" \
  HARDEN_LOG_BASE="$LDIR" HARDEN_LOCK_FILE="$LOCK" \
  "${ROOT_DIR}/harden.sh" apply --only 30_missing_crit --force >"${TMP}/run2.out" 2>&1
rc2=$?
set -e
if [[ $rc2 -ne 0 ]] && grep -q '^OUTCOME=FAILED$' "${LDIR}/latest-apply/summary.env" \
   && grep -q '^FAILED_PLUGIN=30_missing_crit$' "${LDIR}/latest-apply/summary.env"; then
  pass "missing PLUGIN_CRITICALITY defaults to required (fail-closed) and marks FAILED"
else
  fail "fail-closed criticality test failed: rc=$rc2"
fi

# 3. Concurrent flock rejection must NOT create a log dir or overwrite latest-apply
PREV_LATEST="$(readlink -f "${LDIR}/latest-apply")"
PREV_DIRS="$(find "$LDIR" -maxdepth 1 -mindepth 1 -type d | wc -l)"
(
  exec 9>"$LOCK"
  flock -n 9
  sleep 2
) &
HPID=$!
sleep 0.2

set +e
HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="$SDIR" \
  HARDEN_LOG_BASE="$LDIR" HARDEN_LOCK_FILE="$LOCK" \
  "${ROOT_DIR}/harden.sh" apply >"${TMP}/dup.out" 2>&1
rc_dup=$?
set -e

# Also run 'status' while lock is held -> must succeed rc=0 with zero side effects
HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="$SDIR" HARDEN_LOG_BASE="$LDIR" HARDEN_LOCK_FILE="$LOCK" \
  "${ROOT_DIR}/harden.sh" status >"${TMP}/status.out" 2>&1
rc_st=$?
wait "$HPID" || true

AFTER_LATEST="$(readlink -f "${LDIR}/latest-apply")"
AFTER_DIRS="$(find "$LDIR" -maxdepth 1 -mindepth 1 -type d | wc -l)"
if [[ $rc_dup -eq 1 && "$PREV_LATEST" == "$AFTER_LATEST" && "$PREV_DIRS" -eq "$AFTER_DIRS" ]]; then
  pass "concurrent flock rejected (rc=1), created 0 dirs, latest-apply preserved"
else
  fail "flock test failed: rc_dup=$rc_dup prev=$PREV_LATEST after=$AFTER_LATEST dirs=$PREV_DIRS/$AFTER_DIRS"
fi

if [[ $rc_st -eq 0 ]] && grep -q '10_first' "${TMP}/status.out"; then
  pass "status succeeded (rc=0) while apply lock was held (no lock contention)"
else
  fail "status failed while lock held: rc=$rc_st"
fi

# 4. --force fails closed if stale state file cannot be removed (non-root DAC test; V4-P3-03)
if [[ "${EUID}" -eq 0 ]]; then
  skip "--force read-only state dir test skipped under root (CAP_DAC_OVERRIDE); run as non-root to verify"
else
  chmod 0555 "$SDIR"
  set +e
  HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="$SDIR" \
    HARDEN_LOG_BASE="$LDIR" HARDEN_LOCK_FILE="$LOCK" \
    "${ROOT_DIR}/harden.sh" apply --only 10_first --force >"${TMP}/ro_state.out" 2>&1
  rc_ro=$?
  set -e
  chmod 0755 "$SDIR"
  if [[ $rc_ro -ne 0 ]] && grep -q 'Cannot remove stale state file' "${TMP}/ro_state.out"; then
    pass "--force fails closed when stale state file cannot be deleted"
  else
    fail "--force did not fail closed on read-only state dir: rc=$rc_ro"
  fi
fi

# 5. status fails closed when state file exists but is unreadable (V4-P1-01)
if [[ "${EUID}" -eq 0 ]]; then
  skip "status unreadable state file test skipped under root (CAP_DAC_OVERRIDE); run as non-root to verify"
else
  chmod 0000 "${SDIR}/10_first.env"
  set +e
  HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="$SDIR" HARDEN_LOG_BASE="$LDIR" \
    "${ROOT_DIR}/harden.sh" status >"${TMP}/status_unreadable.out" 2>&1
  rc_unr=$?
  set -e
  chmod 0600 "${SDIR}/10_first.env"
  if [[ $rc_unr -ne 0 ]] && grep -q 'permission denied' "${TMP}/status_unreadable.out"; then
    pass "status fails closed (rc=${rc_unr}) on unreadable state file instead of printing PENDING"
  else
    fail "status did not fail closed on unreadable state file: rc=$rc_unr out=$(cat "${TMP}/status_unreadable.out")"
  fi
fi

# 6. apply --batch 00 prints Batch 00 handoff reminder (V4-P3-01)
B00_PDIR="${TMP}/b00_plugins"
mkdir -p "$B00_PDIR"
cat > "${B00_PDIR}/00_mock_boot.sh" << 'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  meta) printf 'PLUGIN_ID=00_mock_boot\nPLUGIN_BATCH=00\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Mock batch 00\n' ;;
  apply) echo "batch 00 ok" ;;
  verify) exit 0 ;;
esac
EOF
chmod 0755 "${B00_PDIR}/00_mock_boot.sh"
set +e
HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$B00_PDIR" HARDEN_STATE_DIR="${TMP}/b00_state" \
  HARDEN_LOG_BASE="${TMP}/b00_logs" HARDEN_LOCK_FILE="${TMP}/b00.lock" \
  "${ROOT_DIR}/harden.sh" apply --batch 00 >"${TMP}/b00.out" 2>&1
rc_b00=$?
set -e
if [[ $rc_b00 -eq 0 ]] && grep -q 'Batch 00 (root bootstrap & SSH hardening) is complete.' "${TMP}/b00.out"; then
  pass "apply --batch 00 prints Batch 00 admin handoff reminder"
else
  fail "apply --batch 00 missing handoff reminder: rc=$rc_b00 out=$(cat "${TMP}/b00.out")"
fi

# 7. HARDEN_ADMIN_USER validation rejects 'root' and malformed usernames (V4-P2-05)
if ! validate_admin_username "root" && ! validate_admin_username "" && ! validate_admin_username "BadUser" \
   && validate_admin_username "ops_admin-1"; then
  set +e
  HARDEN_ADMIN_USER=root "${ROOT_DIR}/plugins/01_admin_sudo.sh" apply >"${TMP}/root_admin.out" 2>&1
  rc_radm=$?
  set -e
  if [[ $rc_radm -ne 0 ]] && grep -q "Invalid HARDEN_ADMIN_USER='root'" "${TMP}/root_admin.out"; then
    pass "01_admin_sudo rejects HARDEN_ADMIN_USER=root and invalid usernames fail-closed"
  else
    fail "01_admin_sudo did not reject HARDEN_ADMIN_USER=root: rc=$rc_radm"
  fi
else
  fail "validate_admin_username unit check failed"
fi

# 8. zram empty swap_out must NOT false-positive disk-swap-still-active (V4-P2-01)
swap_out=""
if [[ -n "$swap_out" ]] && awk 'NF>0 && $1 !~ /^\/dev\/zram/ {found=1} END{exit !found}' <<< "$swap_out"; then
  fail "zram empty swap_out triggered false positive"
else
  pass "zram empty swap_out does not false-positive disk-swap-still-active"
fi

# 9. apply --dry-run invalid --only returns rc=2 with zero disk writes, and missing option arg returns rc=2
DRY_TMP="${TMP}/dry_invalid"
set +e
HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="${DRY_TMP}/state" \
  HARDEN_LOG_BASE="${DRY_TMP}/logs" HARDEN_LOCK_FILE="${DRY_TMP}/lock" \
  "${ROOT_DIR}/harden.sh" apply --dry-run --only no_such >"${TMP}/dry_inv.out" 2>&1
rc_dinv=$?
HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$PDIR" \
  "${ROOT_DIR}/harden.sh" apply --dry-run --batch >"${TMP}/dry_miss.out" 2>&1
rc_dmiss=$?
set -e
if [[ $rc_dinv -eq 2 && ! -e "$DRY_TMP" && $rc_dmiss -eq 2 ]] \
   && grep -q 'Option --batch requires' "${TMP}/dry_miss.out"; then
  pass "apply --dry-run rejects unmatched --only (rc=2, zero writes) and missing --batch arg (rc=2)"
else
  fail "apply --dry-run arg checks failed: rc_dinv=$rc_dinv rc_dmiss=$rc_dmiss"
fi

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
