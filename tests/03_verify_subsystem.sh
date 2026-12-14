#!/usr/bin/env bash
# ==============================================================================
# tests/03_verify_subsystem.sh
# Tests independent verify subsystem: default NOT_APPLIED vs --strict FAIL,
# dual human/agent 3-tier evidence bundle, and system_posture check
# ==============================================================================
set -Eeuo pipefail

ROOT_DIR="${1:?root_dir required}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
pass() { printf '  [PASS] %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }

PDIR="${TMP}/plugins"
LDIR="${TMP}/logs"
mkdir -p "$PDIR" "$LDIR"

cat > "${PDIR}/10_req_ok.sh" << 'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  meta) printf 'PLUGIN_ID=10_req_ok\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Req pass\n' ;;
  verify) printf 'PLUGIN_ID=10_req_ok\nSTATUS=PASS\nSUMMARY=live ok\n' > "$2"; exit 0 ;;
esac
EOF

cat > "${PDIR}/20_req_na.sh" << 'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  meta) printf 'PLUGIN_ID=20_req_na\nPLUGIN_BATCH=20\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Req not applied\n' ;;
  verify) printf 'PLUGIN_ID=20_req_na\nSTATUS=NOT_APPLIED\nSUMMARY=config missing\n' > "$2"; exit 3 ;;
esac
EOF

cat > "${PDIR}/40_opt_deg.sh" << 'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  meta) printf 'PLUGIN_ID=40_opt_deg\nPLUGIN_BATCH=40\nPLUGIN_CRITICALITY=optional\nPLUGIN_DESCRIPTION=Opt degraded\n' ;;
  verify) printf 'PLUGIN_ID=40_opt_deg\nSTATUS=DEGRADED\nSUMMARY=rclone pending\n' > "$2"; exit 2 ;;
esac
EOF
chmod 0755 "${PDIR}"/*.sh

# 1. Default verify (non-strict): required NOT_APPLIED -> INCOMPLETE (rc=0)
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
   && [[ -f "${VDIR}/details/10_req_ok.txt" && -f "${VDIR}/details/system_posture.txt" ]]; then
  pass "default verify marks NOT_APPLIED cleanly, produces INCOMPLETE (rc=0) and 3-tier agent bundle"
else
  fail "default verify failed: rc=$rc_def out=$(cat "${TMP}/v_def.out")"
fi

# 2. Strict verify (--strict): required NOT_APPLIED promoted to FAIL -> OVERALL=FAIL (rc=1)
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

# 3. Real plugins verify smoke test (read-only, non-strict on current host)
set +e
HARDEN_LOG_BASE="${TMP}/real_logs" "${ROOT_DIR}/harden.sh" verify >"${TMP}/v_real.out" 2>&1
rc_real=$?
set -e
if [[ -f "${TMP}/real_logs/latest-verify/summary.env" && -f "${TMP}/real_logs/latest-verify/checks.tsv" ]]; then
  pass "real 13-plugin read-only verify executed cleanly and wrote evidence bundle (rc=${rc_real})"
else
  fail "real verify did not write evidence bundle (rc=${rc_real})"
fi

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
