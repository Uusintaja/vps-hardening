#!/usr/bin/env bash
# ==============================================================================
# tests/04_sanitization_and_pty.sh
# Tests sanitize_stream (ANSI, URL creds, webhook URLs, Bearer, KV secrets),
# safe_timeout under script(1) PTY (zero EIO), and SIGTERM rc=143 + lock release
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

# 1. Sanitization coverage (including v3.3.2 A9 P2 non-URL secrets)
RAW_IN=$'\033[0;31mERROR\033[0m proxy=https://alice:TopSecret99@10.0.0.1:8080\n'
RAW_IN+=$'hook=https://hooks.slack.com/services/webhook/MY_HOOK_SECRET\n'
RAW_IN+=$'Authorization: Bearer eyJhbGciOi.BEARER_SECRET.sig\n'
RAW_IN+=$'RESTIC_PASSWORD=SuperSecretPass123\n'
RAW_IN+=$'token=plain_token_secret_456\n'
RAW_IN+=$'API_KEY="quoted_api_secret_789"\n'
RAW_IN+="SINGLE_API_KEY='sk_live_SingleQuotedSecret12345'"$'\n'
RAW_IN+="SINGLE_PASSWORD=$'MySingleQuotedPass99!'"$'\n'
RAW_IN+="ESCAPED_PASSWORD=$'My\\'EscapedQuoteSecret99'"$'\n'
RAW_IN+=$'\033[?25lPRIVATE_CSI_CLEAN\033[?25h\n'
RAW_IN+=$'ntfy_endpoint=https://ntfy.sh/ops-private-alert-topic-8842\n'
RAW_IN+=$'bark_endpoint=https://api.day.app/AbCdEfGhIjKlMnOpQrStUv/\n'
RAW_IN+=$'NORMAL_DIAG_LINE=keep_me_visible\n'

CLEAN_OUT="$(printf '%s' "$RAW_IN" | sanitize_stream)"

if grep -q 'NORMAL_DIAG_LINE=keep_me_visible' <<< "$CLEAN_OUT" \
   && ! grep -q 'TopSecret99' <<< "$CLEAN_OUT" \
   && ! grep -q 'MY_HOOK_SECRET' <<< "$CLEAN_OUT" \
   && ! grep -q 'BEARER_SECRET' <<< "$CLEAN_OUT" \
   && ! grep -q 'SuperSecretPass123' <<< "$CLEAN_OUT" \
   && ! grep -q 'plain_token_secret_456' <<< "$CLEAN_OUT" \
   && ! grep -q 'quoted_api_secret_789' <<< "$CLEAN_OUT" \
   && ! grep -q 'sk_live_SingleQuotedSecret12345' <<< "$CLEAN_OUT" \
   && ! grep -q 'MySingleQuotedPass99!' <<< "$CLEAN_OUT" \
   && ! grep -q 'EscapedQuoteSecret99' <<< "$CLEAN_OUT" \
   && grep -qx 'PRIVATE_CSI_CLEAN' <<< "$CLEAN_OUT" \
   && ! grep -q 'ops-private-alert-topic-8842' <<< "$CLEAN_OUT" \
   && ! grep -q 'AbCdEfGhIjKlMnOpQrStUv' <<< "$CLEAN_OUT" \
   && ! grep -q $'\033' <<< "$CLEAN_OUT"; then
  pass "sanitize_stream strips ANSI and redacts URL creds, webhooks, Bearer, and KV secrets"
else
  fail "sanitize_stream leaked secret or broke output: ${CLEAN_OUT}"
fi

# 1b. P2-1: sanitize_stream normalizes UTF-8 arrow (U+2192) -> '->', strips CR, and yields pure ASCII
RAW_UTF8="$(printf 'Created symlink /etc/a \xe2\x86\x92 /lib/b\r\n\033[0;36mssh-audit v3.3.0\033[0m\r\n')"
CLEAN_UTF8="$(printf '%s' "$RAW_UTF8" | sanitize_stream)"
if grep -q 'Created symlink /etc/a -> /lib/b' <<< "$CLEAN_UTF8" \
   && grep -qx 'ssh-audit v3.3.0' <<< "$CLEAN_UTF8" \
   && ! LC_ALL=C grep -q $'\r' <<< "$CLEAN_UTF8" \
   && ! LC_ALL=C grep -q '[^[:print:][:space:]]' <<< "$CLEAN_UTF8"; then
  pass "P2-1 sanitize_stream normalizes UTF-8 arrow, strips CR/ANSI, outputs pure ASCII"
else
  fail "P2-1 sanitize_stream failed pure-ASCII normalization: ${CLEAN_UTF8}"
fi

# 2. A1 PTY regression: safe_timeout followed by interactive tty_confirm under script(1)
if command -v script >/dev/null 2>&1; then
  cat > "${TMP}/pty_test.sh" << EOF
#!/usr/bin/env bash
set -euo pipefail
source "${ROOT_DIR}/lib/common.sh"
safe_timeout 1 sleep 5 || true
if tty_confirm "PTY confirm after timeout"; then
  echo "PTY_YES_OK"
fi
EOF
  chmod 0755 "${TMP}/pty_test.sh"
  set +e
  (sleep 1.4; printf 'y\n') | script -qec "${TMP}/pty_test.sh" /dev/null >"${TMP}/pty.out" 2>&1
  rc_pty=$?
  set -e
  if [[ $rc_pty -eq 0 ]] && grep -q 'PTY_YES_OK' "${TMP}/pty.out" && ! grep -qi 'Input/output error' "${TMP}/pty.out"; then
    pass "safe_timeout + tty_confirm under script(1) PTY succeeded with zero EIO"
  else
    fail "PTY test failed: rc=$rc_pty out=$(cat "${TMP}/pty.out")"
  fi
else
  pass "script(1) not installed; skipped PTY sub-check"
fi
# 2b. F-09: setsid without controlling terminal falls back cleanly to stdin (zero /dev/tty ENXIO)
if command -v setsid >/dev/null 2>&1; then
  set +e
  printf 'y\n' | setsid -w bash -c '
    unset HARDEN_FORCE_STDIN
    source "'"${ROOT_DIR}/lib/common.sh"'"
    if tty_confirm "Confirm via stdin without CTTY"; then
      echo "NOCTTY_YES_OK"
    fi
  ' >"${TMP}/noctty.out" 2>&1
  rc_noctty=$?
  set -e
  if [[ $rc_noctty -eq 0 ]] && grep -q 'NOCTTY_YES_OK' "${TMP}/noctty.out" && ! grep -qi 'No such device or address' "${TMP}/noctty.out"; then
    pass "F-09 setsid without controlling terminal falls back cleanly to stdin (zero /dev/tty ENXIO)"
  else
    fail "F-09 setsid stdin fallback failed: rc=${rc_noctty} out=$(cat "${TMP}/noctty.out")"
  fi
else
  pass "setsid not installed; skipped F-09 sub-check"
fi


# 3. SIGTERM -> rc=143, OUTCOME=SIGNALED, SIGNAL=TERM, and lock released immediately
PDIR="${TMP}/plugins"
SDIR="${TMP}/state"
LDIR="${TMP}/logs"
LOCK="${TMP}/sig.lock"
mkdir -p "$PDIR" "$SDIR" "$LDIR"

cat > "${PDIR}/10_slow.sh" << 'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  meta) printf 'PLUGIN_ID=10_slow\nPLUGIN_BATCH=10\nPLUGIN_CRITICALITY=required\nPLUGIN_DESCRIPTION=Slow plugin\n' ;;
  apply) sleep 10 ;;
  verify) printf 'PLUGIN_ID=10_slow\nSTATUS=PASS\nSUMMARY=ok\n' > "$2" ;;
esac
EOF
chmod 0755 "${PDIR}/10_slow.sh"

set +e
HARDEN_ALLOW_NONROOT=1 HARDEN_PLUGIN_DIR="$PDIR" HARDEN_STATE_DIR="$SDIR" \
  HARDEN_LOG_BASE="$LDIR" HARDEN_LOCK_FILE="$LOCK" \
  "${ROOT_DIR}/harden.sh" apply >"${TMP}/sig.out" 2>&1 &
HPID=$!
sleep 0.4
kill -TERM "$HPID" 2>/dev/null || true
wait "$HPID"
rc_sig=$?
set -e

# Verify lock is immediately free after exit
LOCK_FREE=0
if (exec 9>"$LOCK"; flock -n 9); then
  LOCK_FREE=1
fi

SUM="${LDIR}/latest-apply/summary.env"
if [[ $rc_sig -eq 143 && $LOCK_FREE -eq 1 ]] \
   && grep -q '^OUTCOME=SIGNALED$' "$SUM" \
   && grep -q '^SIGNAL=TERM$' "$SUM"; then
  pass "SIGTERM -> rc=143, OUTCOME=SIGNALED, SIGNAL=TERM, lock immediately released"
else
  fail "SIGTERM test failed: rc=$rc_sig lock_free=$LOCK_FREE sum=$(cat "$SUM" 2>/dev/null || true)"
fi

printf '  Result: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
