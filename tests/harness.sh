#!/usr/bin/env bash
# Minimal offline test harness: runs scripts/scan.sh with tests/bin/curl (a fake
# that replays canned responses) first on PATH, so no request leaves the machine.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck disable=SC2034 # used by the test files that source this one
FIX="$ROOT/tests/fixtures"
TMP=$(mktemp -d)
# HARNESS_KEEP=1 keeps the case directories (logs, summaries, request bodies) for inspection.
if [ -n "${HARNESS_KEEP:-}" ]; then echo "Keeping $TMP"; else trap 'rm -rf "$TMP"' EXIT; fi
PASSES=0
FAILURES=0
CASE=""
CASE_DIR=""
CASE_EXIT=0

ok() { PASSES=$((PASSES + 1)); }
bad() {
  FAILURES=$((FAILURES + 1))
  printf 'FAIL [%s] %s\n' "$CASE" "$1"
  if [ -f "$CASE_DIR/log" ]; then sed 's/^/    | /' "$CASE_DIR/log"; fi
}

# new_case NAME: fresh directory with an empty fake-curl state.
new_case() {
  CASE=$1
  CASE_DIR="$TMP/$1"
  mkdir -p "$CASE_DIR/curl"
  : >"$CASE_DIR/output"
  : >"$CASE_DIR/summary"
}

# reply [N] FILE [CODE]: canned response for call N (or every call).
reply() {
  if [ $# -eq 3 ]; then
    cp "$2" "$CASE_DIR/curl/response-$1.json"
    printf '%s' "$3" >"$CASE_DIR/curl/code-$1"
  else
    cp "$1" "$CASE_DIR/curl/response.json"
    printf '%s' "${2:-200}" >"$CASE_DIR/curl/code"
  fi
}

# run_action VAR=value...: runs the action script inside the case directory.
run_action() {
  (
    cd "$CASE_DIR" &&
      env PATH="$ROOT/tests/bin:$PATH" \
        FAKE_CURL_DIR="$CASE_DIR/curl" \
        GITHUB_OUTPUT="$CASE_DIR/output" \
        GITHUB_STEP_SUMMARY="$CASE_DIR/summary" \
        RUNNER_TEMP="$CASE_DIR" \
        RAPIDAPI_KEY="test-key-not-real-0123456789" \
        "$@" bash "$ROOT/scripts/scan.sh"
  ) >"$CASE_DIR/log" 2>&1
  CASE_EXIT=$?
}

expect_exit() { if [ "$CASE_EXIT" -eq "$1" ]; then ok; else bad "exit code $CASE_EXIT, expected $1"; fi; }
expect_output() { if grep -qxF "$1=$2" "$CASE_DIR/output"; then ok; else bad "output $1=$2 missing; got: $(tr '\n' ' ' <"$CASE_DIR/output")"; fi; }
expect_summary() { if grep -qF -- "$1" "$CASE_DIR/summary"; then ok; else bad "summary lacks: $1"; fi; }
expect_no_summary() { if grep -qF -- "$1" "$CASE_DIR/summary"; then bad "summary unexpectedly has: $1"; else ok; fi; }
expect_log() { if grep -qF -- "$1" "$CASE_DIR/log"; then ok; else bad "log lacks: $1"; fi; }
expect_no_log() { if grep -qF -- "$1" "$CASE_DIR/log"; then bad "log unexpectedly has: $1"; else ok; fi; }
expect_calls() { local n; n=$(cat "$CASE_DIR/curl/count" 2>/dev/null || echo 0); if [ "$n" -eq "$1" ]; then ok; else bad "curl called $n times, expected $1"; fi; }
# expect_json FILE JQ_EXPR: the jq expression must be true for FILE.
expect_json() { if jq -e "$2" "$1" >/dev/null 2>&1; then ok; else bad "jq check failed on $(basename "$1"): $2"; fi; }
# The API key must only travel in the private header file, never in argv or logs.
expect_key_private() {
  if grep -rqF "test-key-not-real-0123456789" "$CASE_DIR/log" "$CASE_DIR/summary" "$CASE_DIR/output" "$CASE_DIR"/curl/argv-* 2>/dev/null; then
    bad "API key leaked into argv, log, summary or outputs"
  else ok; fi
  if grep -qxF "X-RapidAPI-Key: test-key-not-real-0123456789" "$CASE_DIR/curl/headers-1" 2>/dev/null; then ok; else bad "key header not sent"; fi
}

finish() {
  printf '%d checks passed, %d failed\n' "$PASSES" "$FAILURES"
  [ "$FAILURES" -eq 0 ]
}
