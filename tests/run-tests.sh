#!/usr/bin/env bash
# Offline tests for the MCP config scan action. Usage: bash tests/run-tests.sh
# shellcheck source=tests/harness.sh disable=SC2016 # backticks below are literal Markdown
source "$(dirname "$0")/harness.sh"

# --- client config, gate fails (high finding), SARIF requested: two calls
new_case client-failed
mkdir -p "$CASE_DIR/.cursor"
cp "$FIX/mcp.json" "$CASE_DIR/.cursor/mcp.json"
reply 1 "$FIX/responses/client-failed.json" 200
reply 2 "$FIX/responses/client-sarif.json" 200
run_action INPUT_CONFIG=./.cursor/mcp.json INPUT_FAIL_ON=high INPUT_SARIF_FILE=reports/mcp.sarif INPUT_FAIL=true
expect_exit 1
expect_calls 2
expect_output passed false
expect_output score 62
expect_output lethal-trifecta true
expect_output manifest-hash ""
expect_output sarif-file reports/mcp.sarif
expect_json "$CASE_DIR/curl/body-1" '.config.mcpServers.fetch.command == "uvx" and .failOn == "high" and (has("format") | not) and (has("baselineHash") | not)'
expect_json "$CASE_DIR/curl/body-2" '.format == "sarif" and .config.mcpServers.filesystem.command == "npx"'
expect_json "$CASE_DIR/reports/mcp.sarif" '[.runs[].results[].locations[].physicalLocation.artifactLocation.uri] == [".cursor/mcp.json", ".cursor/mcp.json"]'
if grep -qxF "https://mcp-server-security-scanner.p.rapidapi.com/scan" "$CASE_DIR/curl/argv-1"; then ok; else bad "wrong URL"; fi
expect_key_private
expect_log '::error file=.cursor/mcp.json,title=HB-MCP-BROAD-FS-ROOT (high) in filesystem::Filesystem server rooted at a home directory | path: `/home/runner` | Fix: Root it at the project directory.'
expect_no_log 'title=HB-MCP-UNPINNED-PACKAGE'
expect_summary '**Failed** :x: 1 finding(s) at or above `high` in `.cursor/mcp.json`.'
expect_summary '| 62/100 | client | 0 | 1 | 3 | 0 | 0 |'
expect_summary '| high | `HB-MCP-BROAD-FS-ROOT` | Filesystem server rooted at a home directory | filesystem |'
expect_summary '| medium | `HB-MCP-LETHAL-TRIFECTA` | Untrusted input, private data and an exfiltration path in one agent (lethal trifecta) | - |'
expect_summary 'The agent can read SSH keys | browser profiles.'
expect_summary '  - Evidence: `untrusted input: fetch | private data: filesystem | a way to send data out: fetch`'
expect_summary "  - Evidence: \`path: '/home/runner'\`"
expect_summary '| `filesystem` | :x: failed | 45 | 2 |'
expect_summary ':warning: **Lethal trifecta.**'
expect_summary '| Untrusted input | `fetch` |'
expect_summary '| Private data | `filesystem` |'
expect_summary '| `fetch` | untrustedInput, exfiltration |'
expect_no_summary 'Tool manifest hash'
# High finding must be listed before the medium ones.
if [ "$(grep -n 'HB-MCP-BROAD-FS-ROOT` |' "$CASE_DIR/summary" | head -1 | cut -d: -f1)" -lt "$(grep -n 'HB-MCP-UNPINNED-PACKAGE` |' "$CASE_DIR/summary" | head -1 | cut -d: -f1)" ]; then ok; else bad "findings not sorted by severity"; fi

# --- same response, fail-on critical: the high finding no longer fails the gate
new_case fail-on-critical
cp "$FIX/mcp.json" "$CASE_DIR/mcp.json"
reply "$FIX/responses/client-failed.json"
run_action INPUT_CONFIG=mcp.json INPUT_FAIL_ON=Critical
expect_exit 0
expect_calls 1
expect_output passed true
expect_output sarif-file ""
expect_no_log '::error'
expect_summary '**Passed** :white_check_mark: 0 finding(s) at or above `critical`'

# --- fail-on medium, fail=false: warnings, exit 0
new_case report-only
cp "$FIX/mcp.json" "$CASE_DIR/mcp.json"
reply "$FIX/responses/client-failed.json"
run_action INPUT_CONFIG=mcp.json INPUT_FAIL_ON=medium INPUT_FAIL=false
expect_exit 0
expect_output passed false
expect_log '::warning file=mcp.json,title=HB-MCP-UNPINNED-PACKAGE (medium) in fetch::'
expect_log '::warning file=mcp.json,title=HB-MCP-LETHAL-TRIFECTA (medium)::'
expect_no_log '::error'

# --- YAML server config is sent as a string, with a baseline hash
new_case yaml-server
cp "$FIX/server.yaml" "$CASE_DIR/server.yaml"
reply "$FIX/responses/server-clean.json"
run_action INPUT_CONFIG=server.yaml INPUT_BASELINE_HASH=SHA256:BC0CADA8A255B3F4B46CFAF828A1C9FBFD5373DF2CF80DD631DB333DB5325E60
expect_exit 0
expect_output passed true
expect_output score 0
expect_output lethal-trifecta false
expect_output manifest-hash sha256:bc0cada8a255b3f4b46cfaf828a1c9fbfd5373df2cf80dd631db333db5325e60
expect_json "$CASE_DIR/curl/body-1" '(.config | type) == "string" and (.config | contains("serverUrl: https://mcp.example.com")) and .failOn == "high"'
expect_json "$CASE_DIR/curl/body-1" '.baselineHash == "sha256:bc0cada8a255b3f4b46cfaf828a1c9fbfd5373df2cf80dd631db333db5325e60"'
expect_summary 'No findings.'
expect_summary 'No lethal trifecta'
expect_summary '| Untrusted input | none |'
expect_summary 'Tool manifest hash: `sha256:bc0cada8'

# --- JSON with comments (VS Code style) falls back to a string
new_case jsonc
printf '{\n  // comment\n  "servers": {}\n}\n' >"$CASE_DIR/mcp.json"
reply "$FIX/responses/server-clean.json"
run_action INPUT_CONFIG=mcp.json
expect_exit 0
expect_json "$CASE_DIR/curl/body-1" '(.config | type) == "string"'

# --- a null manifestHash becomes an empty output
new_case null-hash
cp "$FIX/server.yaml" "$CASE_DIR/server.yaml"
reply "$FIX/responses/server-high-only.json"
run_action INPUT_CONFIG=server.yaml
expect_exit 1
expect_output manifest-hash ""
expect_output passed false

# --- errors
new_case http-429
cp "$FIX/mcp.json" "$CASE_DIR/mcp.json"
reply "$FIX/responses/error-429.json" 429
run_action INPUT_CONFIG=mcp.json INPUT_FAIL=false
expect_exit 1
expect_log 'RapidAPI rate limit or monthly quota reached (HTTP 429): You have exceeded the MONTHLY quota'

new_case sarif-call-fails
cp "$FIX/mcp.json" "$CASE_DIR/mcp.json"
reply 1 "$FIX/responses/client-failed.json" 200
reply 2 "$FIX/responses/error-429.json" 429
run_action INPUT_CONFIG=mcp.json INPUT_SARIF_FILE=mcp.sarif
expect_exit 1
expect_calls 2
expect_log 'HTTP 429'

new_case bad-baseline
cp "$FIX/mcp.json" "$CASE_DIR/mcp.json"
run_action INPUT_CONFIG=mcp.json INPUT_BASELINE_HASH=abc
expect_exit 1
expect_calls 0
expect_log "Input 'baseline-hash' must be"

new_case bad-fail-on
cp "$FIX/mcp.json" "$CASE_DIR/mcp.json"
run_action INPUT_CONFIG=mcp.json INPUT_FAIL_ON=severe
expect_exit 1
expect_calls 0

new_case missing-config
run_action INPUT_CONFIG=.vscode/mcp.json
expect_exit 1
expect_log 'Config file not found: .vscode/mcp.json'

finish
