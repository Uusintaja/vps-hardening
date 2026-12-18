#!/usr/bin/env bash
# ==============================================================================
# tests/05_restic_preflight_a10.sh
# Regression matrix for fixed A10 + R-01 probe_restic_repo() classification:
#   rc=0 -> 0 (initialized)
#   rc=10 + repository does not exist -> 10 (uninitialized)
#   rc=12 + wrong password or no key found -> 12 (wrong password, distinct from net fail)
#   rc=124 timeout (even with "Is there a repository" text!) -> 1 (FAIL)
#   rc=1 connection refused / 401 / context canceled -> 1 (FAIL)
# ==============================================================================
set -Eeuo pipefail

ROOT_DIR="${1:?root_dir required}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
pass() { printf '  [PASS] %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }

# shellcheck source=../lib/common.sh
source "${ROOT_DIR}/lib/common.sh"

BIN="${TMP}/bin"
mkdir -p "$BIN"
ENV_FILE="${TMP}/restic.env"
printf 'RESTIC_REPOSITORY=rest:http://127.0.0.1:1/\nRESTIC_PASSWORD=mock\n' > "$ENV_FILE"

run_case() {
  local name="$1" expect_rc="$2" timeout_sec="${3:-5}"
  local rc=0
  set +e
  PATH="${BIN}:$PATH" probe_restic_repo "$ENV_FILE" "$timeout_sec"
  rc=$?
  set -e
  if [[ "$rc" -eq "$expect_rc" ]]; then
    pass "A10 ${name}: rc=${rc} (expected ${expect_rc})"
  else
    fail "A10 ${name}: rc=${rc} (expected ${expect_rc})"
  fi
}

# Case 1: Initialized repo (rc=0)
cat > "${BIN}/restic" << 'EOF'
#!/usr/bin/env bash
echo '{"id":"ok"}'
exit 0
EOF
chmod 0755 "${BIN}/restic"
run_case "initialized" 0

# Case 2: Uninitialized repo (rc=10 + explicit repository does not exist)
cat > "${BIN}/restic" << 'EOF'
#!/usr/bin/env bash
echo "Fatal: repository does not exist: unable to open config file: stat /repo/config: no such file or directory" >&2
echo "Is there a repository at the following location?" >&2
exit 10
EOF
run_case "uninitialized-rc10" 10

# Case 3: Network connection refused (rc=1, even WITH "unable to open config file" & "Is there a repository")
cat > "${BIN}/restic" << 'EOF'
#!/usr/bin/env bash
echo "Fatal: unable to open config file: dial tcp 127.0.0.1:1: connect: connection refused" >&2
echo "Is there a repository at the following location?" >&2
exit 1
EOF
run_case "netfail-conn-refused" 1

# Case 4: Auth failure 401 (even if rc=10!)
cat > "${BIN}/restic" << 'EOF'
#!/usr/bin/env bash
echo "Fatal: repository does not exist: 401 Unauthorized" >&2
exit 10
EOF
run_case "authfail-401" 1

# Case 5: Real timeout (rc=124, even if restic prints "unable to open config file: context canceled" on SIGTERM)
cat > "${BIN}/restic" << 'EOF'
#!/usr/bin/env bash
trap 'echo "Fatal: unable to open config file: context canceled" >&2; echo "Is there a repository at the following location?" >&2; exit 124' TERM
sleep 10
EOF
run_case "timeout-rc124" 1 1

# Case 6: Wrong password / key mismatch (rc=12; R-01)
cat > "${BIN}/restic" << 'EOF'
#!/usr/bin/env bash
echo "Fatal: wrong password or no key found" >&2
exit 12
EOF
run_case "wrong-password-rc12" 12
if grep -qi 'wrong password' <<< "${RESTIC_PROBE_LAST_ERR:-}"; then
  pass "R-01 RESTIC_PROBE_LAST_ERR captured sanitized wrong-password stderr"
else
  fail "R-01 RESTIC_PROBE_LAST_ERR missing wrong-password text: ${RESTIC_PROBE_LAST_ERR:-empty}"
fi


# Case 7: rclone missing section -> rc=13 (P2-2)
run_case "config-error-rc13" 13 'echo "rclone: Failed to create file system for gdrive_bak: didn'\''t find section in config file" >&2; exit 1' 

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
