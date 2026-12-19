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

if (( PLUGIN_COUNT == 12 )); then
  pass "expected 12 plugins discovered"
else
  fail "expected 12 plugins, found ${PLUGIN_COUNT}"
fi

if "${ROOT_DIR}/harden.sh" list >/dev/null; then
  pass "harden.sh list succeeds"
else
  fail "harden.sh list failed"
fi

# 3. Verify thin orchestrator boundary and unordered commands/ modules
harden_lines="$(wc -l < "${ROOT_DIR}/harden.sh" | tr -d '[:space:]')"
if (( harden_lines <= 200 )); then
  pass "harden.sh stays thin (${harden_lines} lines <= 200)"
else
  fail "harden.sh exceeded thin orchestrator budget (${harden_lines} lines > 200)"
fi

CMD_OK=1
for cname in apply verify bundle netcheck status list; do
  cfile="${ROOT_DIR}/commands/${cname}.sh"
  if [[ ! -f "$cfile" ]] || ! grep -q "^cmd_${cname}()" "$cfile"; then
    CMD_OK=0
    fail "missing command module or cmd_${cname}(): commands/${cname}.sh"
  fi
done
if find "${ROOT_DIR}/commands" -maxdepth 1 -type f -name '[0-9][0-9]_*.sh' | grep -q .; then
  CMD_OK=0
  fail "commands/ must not use numeric batch prefixes"
fi
if (( CMD_OK == 1 )); then
  pass "all 6 unordered command modules verified in commands/"
fi

# 4. Verify cross-command sourcing & decoupled backup hygiene (v4.3.1 P1-1)
if grep -q 'source "${COMMAND_DIR}/verify.sh"' "${ROOT_DIR}/commands/bundle.sh"; then
  pass "commands/bundle.sh explicitly sources commands/verify.sh before cmd_verify"
else
  fail "commands/bundle.sh missing source of commands/verify.sh"
fi

if [[ ! -e "${ROOT_DIR}/plugins/40_restic_backup.sh" && ! -e "${ROOT_DIR}/04_nas_backup_ops.sh" ]] \
   && ! grep -RqiE '(restic|rclone)' "${ROOT_DIR}/plugins" "${ROOT_DIR}/lib" "${ROOT_DIR}/commands" "${ROOT_DIR}/harden.sh"; then
  pass "backup decoupling hygiene verified (zero restic/rclone references across runtime scripts)"
else
  fail "stale restic/rclone references still present in runtime scripts"
fi

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
