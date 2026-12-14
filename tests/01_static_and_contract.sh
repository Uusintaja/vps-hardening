#!/usr/bin/env bash
# ==============================================================================
# tests/01_static_and_contract.sh
# Verifies pure ASCII, pure LF, 0755 permissions, bash -n, and plugin 'meta'
# ==============================================================================
set -Eeuo pipefail

ROOT_DIR="${1:?root_dir required}"
PASS=0
FAIL=0

pass() { printf '  [PASS] %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }

# 1. Check every .sh file for bash -n, pure LF, pure ASCII (<= 0x7F), and 0755
while IFS= read -r shfile; do
  rel="${shfile#${ROOT_DIR}/}"
  if bash -n "$shfile"; then
    pass "bash -n ${rel}"
  else
    fail "bash -n ${rel}"
  fi
  if LC_ALL=C grep -q $'\r' "$shfile"; then
    fail "CR found in ${rel}"
  else
    pass "pure LF ${rel}"
  fi
  if LC_ALL=C grep -q '[^[:print:][:space:]]' "$shfile"; then
    fail "non-ASCII byte found in ${rel}"
  else
    pass "pure ASCII ${rel}"
  fi
  perm="$(stat -c '%a' "$shfile")"
  if [[ "$perm" == "755" ]]; then
    pass "perm 0755 ${rel}"
  else
    fail "perm ${perm} != 755 ${rel}"
  fi
done < <(find "$ROOT_DIR" -type f -name '*.sh' | LC_ALL=C sort)

# 2. Verify plugin metadata contract & harden.sh list
PLUGIN_COUNT=0
while IFS= read -r p; do
  PLUGIN_COUNT=$((PLUGIN_COUNT + 1))
  rel="${p#${ROOT_DIR}/}"
  meta="$("$p" meta)"
  if grep -q '^PLUGIN_ID=' <<< "$meta" \
     && grep -Eq '^PLUGIN_BATCH=[0-9]{2}$' <<< "$meta" \
     && grep -Eq '^PLUGIN_CRITICALITY=(required|optional)$' <<< "$meta" \
     && grep -q '^PLUGIN_DESCRIPTION=' <<< "$meta"; then
    pass "meta contract ${rel}"
  else
    fail "meta contract invalid: ${rel}"
  fi
done < <(find "${ROOT_DIR}/plugins" -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)

if (( PLUGIN_COUNT == 13 )); then
  pass "expected 13 plugins discovered"
else
  fail "expected 13 plugins, found ${PLUGIN_COUNT}"
fi

if "${ROOT_DIR}/harden.sh" list >/dev/null; then
  pass "harden.sh list succeeds"
else
  fail "harden.sh list failed"
fi

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
