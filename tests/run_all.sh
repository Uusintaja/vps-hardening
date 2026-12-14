#!/usr/bin/env bash
# ==============================================================================
# tests/run_all.sh - Non-destructive Debian test suite for v4.x architecture
# ==============================================================================
set -Eeuo pipefail

TESTS_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${TESTS_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${ROOT_DIR}/lib/common.sh"

TOTAL_PASS=0
TOTAL_FAIL=0
FAILED_MODULES=()

printf '======================================================\n'
printf 'VPS Hardening %s - Automated Verification Suite\n' "$HARDEN_VERSION"
printf 'Root: %s\n' "$ROOT_DIR"
printf '======================================================\n'

for t in \
  "${TESTS_DIR}/01_static_and_contract.sh" \
  "${TESTS_DIR}/02_orchestrator_and_locking.sh" \
  "${TESTS_DIR}/03_verify_subsystem.sh" \
  "${TESTS_DIR}/04_sanitization_and_pty.sh" \
  "${TESTS_DIR}/05_restic_preflight_a10.sh" \
  "${TESTS_DIR}/06_v410_regressions.sh"; do
  name="$(basename "$t")"
  printf '\n>>> Running %s\n' "$name"
  if bash "$t" "$ROOT_DIR"; then
    printf '[MODULE PASS] %s\n' "$name"
    TOTAL_PASS=$((TOTAL_PASS + 1))
  else
    printf '[MODULE FAIL] %s\n' "$name"
    TOTAL_FAIL=$((TOTAL_FAIL + 1))
    FAILED_MODULES+=("$name")
  fi
done

printf '\n======================================================\n'
printf 'SUITE SUMMARY: MODULES_PASS=%d MODULES_FAIL=%d\n' "$TOTAL_PASS" "$TOTAL_FAIL"
if (( TOTAL_FAIL > 0 )); then
  printf 'FAILED MODULES: %s\n' "${FAILED_MODULES[*]}"
  exit 1
fi
printf 'OVERALL: PASS\n'
printf '======================================================\n'
