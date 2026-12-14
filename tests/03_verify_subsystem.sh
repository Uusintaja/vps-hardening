#!/usr/bin/env bash
# ==============================================================================
# tests/03_verify_subsystem.sh
# Tests write_detail_header helper, independent verify subsystem (default vs
# --strict NOT_APPLIED and --strict required DEGRADED), dual human/agent 3-tier
# evidence bundle, system_posture, and real 13-plugin assertions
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

# 1. Direct unit test for write_detail_header (closes V4-P0-01 blind spot)
HDR_FILE="${TMP}/hdr_test.txt"
set +e
write_detail_header "$HDR_FILE" "unit_test" "PASS" "helper ok" >"${TMP}/hdr.out" 2>"${TMP}/hdr.err"
rc_hdr=$?
set -e
if [[ $rc_hdr -eq 0 && ! -s "${TMP}/hdr.err" ]] \
   && grep -qx -- '--- EVIDENCE ---' "$HDR_FILE" \
   && grep -qx 'SUMMARY=helper ok' "$HDR_FILE"; then
  pass "write_detail_header returns rc=0 with zero stderr and exact '--- EVIDENCE ---' separator"
else
  fail "write_detail_header failed: rc=$rc_hdr err=$(cat "${TMP}/hdr.err") file=$(cat "$HDR_FILE" 2>/dev/null || true)"
fi

PDIR="${TMP}/plugins"
LDIR="${TMP}/logs"
mkdir -p "$PDIR" "$LDIR"

cat > "${PDIR}/10_req_ok.sh" << EOF
#!/usr/bin/env bash
set -Eeuo pipefail
source "${ROOT_DIR}/lib/common.sh"
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=10_req_ok\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Req pass\n' ;;
  verify) write_detail_header "\$2" "10_req_ok" "PASS" "live ok"; exit 0 ;;
esac
EOF

cat > "${PDIR}/20_req_na.sh" << EOF
#!/usr/bin/env bash
set -Eeuo pipefail
source "${ROOT_DIR}/lib/common.sh"
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=20_req_na\nPLUGIN_BATCH=20\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Req not applied\n' ;;
  verify) write_detail_header "\$2" "20_req_na" "NOT_APPLIED" "config missing"; exit 3 ;;
esac
EOF

cat > "${PDIR}/40_opt_deg.sh" << EOF
#!/usr/bin/env bash
set -Eeuo pipefail
source "${ROOT_DIR}/lib/common.sh"
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=40_opt_deg\nPLUGIN_BATCH=40\nPLUGIN_CRITICALITY=optional\nPLUGIN_DESCRIPTION=Opt degraded\n' ;;
  verify) write_detail_header "\$2" "40_opt_deg" "DEGRADED" "rclone pending"; exit 2 ;;
esac
EOF
chmod 0755 "${PDIR}"/*.sh

# 2. Default verify (non-strict): required NOT_APPLIED -> INCOMPLETE (rc=0)
set +e
HARDEN_PLUGIN_DIR="$PDIR" HARDEN_LOG_BASE="$LDIR" \
  "${ROOT_DIR}/harden.sh" verify >"${TMP}/v_def.out" 2>&1
rc_def=$?
set -e

VDIR="${LDIR}/latest-verify"
if [[ $rc_def -eq 0 ]] \
   && grep -q 'OVERALL: INCOMPLETE' "${TMP}/v_def.out" \
   && grep -q '^OVERALL=INCOMPLETE$' "${VDIR}/summary.env" \
   && grep -q $'20_req_na\trequired\tNOT_APPLIED\t' "${VDIR}/checks.tsv" \
   && grep -q $'system_posture\toptional\t' "${VDIR}/checks.tsv" \
   && grep -qx -- '--- EVIDENCE ---' "${VDIR}/details/10_req_ok.txt" \
   && grep -qx -- '--- LISTENING_SOCKETS ---' "${VDIR}/details/system_posture.txt"; then
  pass "default verify marks NOT_APPLIED cleanly, produces INCOMPLETE (rc=0), valid detail headers"
else
  fail "default verify failed: rc=$rc_def out=$(cat "${TMP}/v_def.out")"
fi

# 3. Strict verify (--strict): required NOT_APPLIED promoted to FAIL -> OVERALL=FAIL (rc=1)
set +e
HARDEN_PLUGIN_DIR="$PDIR" HARDEN_LOG_BASE="$LDIR" \
  "${ROOT_DIR}/harden.sh" verify --strict >"${TMP}/v_strict.out" 2>&1
rc_strict=$?
set -e

VDIR_S="${LDIR}/latest-verify"
if [[ $rc_strict -eq 1 ]] \
   && grep -q 'OVERALL: FAIL' "${TMP}/v_strict.out" \
   && grep -q '^OVERALL=FAIL$' "${VDIR_S}/summary.env" \
   && grep -q $'20_req_na\trequired\tFAIL\t' "${VDIR_S}/checks.tsv"; then
  pass "verify --strict promotes required NOT_APPLIED to FAIL (rc=1)"
else
  fail "verify --strict failed: rc=$rc_strict out=$(cat "${TMP}/v_strict.out")"
fi

# 4. Strict verify with required DEGRADED -> FAIL_DEGRADED (rc=2) (V4-P1-02)
PDIR_DEG="${TMP}/plugins_deg"
mkdir -p "$PDIR_DEG"
cp "${PDIR}/10_req_ok.sh" "${PDIR}/40_opt_deg.sh" "$PDIR_DEG/"
cat > "${PDIR_DEG}/20_req_deg.sh" << EOF
#!/usr/bin/env bash
set -Eeuo pipefail
source "${ROOT_DIR}/lib/common.sh"
case "\${1:-}" in
  meta) printf 'PLUGIN_ID=20_req_deg\nPLUGIN_BATCH=20\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Req degraded\n' ;;
  verify) write_detail_header "\$2" "20_req_deg" "DEGRADED" "service degraded"; exit 2 ;;
esac
EOF
chmod 0755 "${PDIR_DEG}/20_req_deg.sh"

set +e
HARDEN_PLUGIN_DIR="$PDIR_DEG" HARDEN_LOG_BASE="${TMP}/logs_deg" \
  "${ROOT_DIR}/harden.sh" verify --strict >"${TMP}/v_deg_strict.out" 2>&1
rc_deg_strict=$?
set -e
if [[ $rc_deg_strict -eq 2 ]] \
   && grep -q '^OVERALL=FAIL_DEGRADED$' "${TMP}/logs_deg/latest-verify/summary.env" \
   && grep -q '^REQUIRED_DEGRADED=1$' "${TMP}/logs_deg/latest-verify/summary.env"; then
  pass "verify --strict blocks required DEGRADED with FAIL_DEGRADED (rc=2)"
else
  fail "verify --strict required DEGRADED failed: rc=$rc_deg_strict out=$(cat "${TMP}/v_deg_strict.out")"
fi

# 5. Real 13-plugin read-only verify assertions (closes V4-P1-04 blind spot)
set +e
SKIP_NET_PREFLIGHT=1 HARDEN_LOG_BASE="${TMP}/real_logs" \
  "${ROOT_DIR}/harden.sh" verify >"${TMP}/v_real.out" 2>"${TMP}/v_real.err"
rc_real=$?
set -e

REAL_VDIR="${TMP}/real_logs/latest-verify"
bad_details=0
for p in "${ROOT_DIR}/plugins"/*.sh; do
  pid="$(basename "$p" .sh)"
  df="${REAL_VDIR}/details/${pid}.txt"
  if [[ ! -f "$df" ]] || ! grep -qx -- '--- EVIDENCE ---' "$df" || ! grep -q '^SUMMARY=' "$df"; then
    bad_details=$((bad_details + 1))
  fi
done

if [[ -f "${REAL_VDIR}/summary.env" && -f "${REAL_VDIR}/checks.tsv" ]] \
   && ! grep -qi 'invalid option' "${TMP}/v_real.out" "${TMP}/v_real.err" \
   && grep -qx -- '--- LISTENING_SOCKETS ---' "${REAL_VDIR}/details/system_posture.txt" \
   && [[ $bad_details -eq 0 ]]; then
  pass "real 13-plugin verify wrote valid evidence headers for all 13 plugins + system_posture (rc=${rc_real})"
else
  fail "real 13-plugin verify defect: rc=${rc_real} bad_details=${bad_details} err=$(cat "${TMP}/v_real.err")"
fi

# 6. On an unhardened host (no 00-hardening.conf), real verify --strict MUST return non-zero (rc=1)
if [[ ! -f /etc/ssh/sshd_config.d/00-hardening.conf ]]; then
  set +e
  SKIP_NET_PREFLIGHT=1 HARDEN_LOG_BASE="${TMP}/real_logs_strict" \
    "${ROOT_DIR}/harden.sh" verify --strict >"${TMP}/v_real_strict.out" 2>"${TMP}/v_real_strict.err"
  rc_rs=$?
  set -e
  if [[ $rc_rs -eq 1 ]] && grep -q '^OVERALL=FAIL$' "${TMP}/real_logs_strict/latest-verify/summary.env"; then
    pass "real 13-plugin verify --strict rejects unhardened host fail-closed (OVERALL=FAIL, rc=1)"
  else
    fail "real verify --strict failed to reject unhardened host: rc=$rc_rs sum=$(cat "${TMP}/real_logs_strict/latest-verify/summary.env" 2>/dev/null || true)"
  fi
fi

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
