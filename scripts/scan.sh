#!/usr/bin/env bash
# HailBytes MCP Config Security Scan: entry point of the composite action.
#
# Inputs arrive as environment variables set in action.yml (INPUT_*, RAPIDAPI_KEY).
# Nothing from the workflow is interpolated into this script, and the API key is
# only ever written to a private temporary header file that curl reads.
set -euo pipefail

API_HOST="mcp-server-security-scanner.p.rapidapi.com"
API_URL="https://${API_HOST}/scan"
LISTING_URL="https://rapidapi.com/hailbytes1-hailbytes-default/api/mcp-server-security-scanner"

: "${GITHUB_OUTPUT:=/dev/null}"
: "${GITHUB_STEP_SUMMARY:=/dev/null}"

# ---------------------------------------------------------------- helpers ---

# Escape a workflow-command message (see "Workflow commands" in the GitHub docs).
escape_data() {
  local s=$1
  s=${s//'%'/'%25'}
  s=${s//$'\r'/'%0D'}
  s=${s//$'\n'/'%0A'}
  printf '%s' "$s"
}

# Escape a workflow-command property value (file=, title=).
escape_prop() {
  local s
  s=$(escape_data "$1")
  s=${s//':'/'%3A'}
  s=${s//','/'%2C'}
  printf '%s' "$s"
}

fail_now() {
  printf '::error title=HailBytes MCP scan::%s\n' "$(escape_data "$1")"
  exit 1
}

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

trim() {
  local s=$1
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# parse_bool VAR "value" input-name: sets VAR to true or false.
parse_bool() {
  local v
  v=$(lower "$(trim "$2")")
  case "$v" in
    true | yes | on | 1) printf -v "$1" '%s' true ;;
    false | no | off | 0) printf -v "$1" '%s' false ;;
    *) fail_now "Input '$3' must be true or false (got '$2')." ;;
  esac
}

set_output() { printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"; }

# api_request METHOD URL OUT_FILE [BODY_FILE]: sets HTTP_CODE.
api_request() {
  local method=$1 url=$2 out=$3 body=${4:-}
  local hdr="$WORK_DIR/request-headers"
  # The key goes into a 0600 file so it never appears in a process list or log.
  (
    umask 077
    printf 'X-RapidAPI-Key: %s\nX-RapidAPI-Host: %s\n' "$RAPIDAPI_KEY" "$API_HOST" >"$hdr"
  )
  local args=(
    --silent --show-error
    --request "$method"
    --header "@$hdr"
    --user-agent "hailbytes-mcp-config-scan-action/1"
    --connect-timeout 20 --max-time 120
    --retry 2 --retry-delay 5
    --output "$out"
    --write-out '%{http_code}'
  )
  if [ -n "$body" ]; then
    args+=(--header 'Content-Type: application/json' --data-binary "@$body")
  fi
  HTTP_CODE=$(curl "${args[@]}" "$url") || HTTP_CODE=000
  rm -f "$hdr"
}

# check_response OUT_FILE: exits with a clear message unless HTTP_CODE is 200.
check_response() {
  [ "$HTTP_CODE" = 200 ] && return 0
  local msg=""
  if [ -s "$1" ]; then
    msg=$(jq -r '[(.error.message // .message // empty), (if .error.requestId then "request id \(.error.requestId)" else empty end)] | map(tostring) | join("; ")' "$1" 2>/dev/null || true)
  fi
  case "$HTTP_CODE" in
    000) fail_now "Could not reach ${API_HOST} (network error or timeout)." ;;
    401 | 403) fail_now "RapidAPI rejected the request (HTTP ${HTTP_CODE}${msg:+: $msg}). Check the rapidapi-key secret and that your RapidAPI account is subscribed to the MCP Server Security Scanner API (the free Basic plan works): ${LISTING_URL}" ;;
    413) fail_now "The config is too large for the API (HTTP 413; the limit is 512 KB)${msg:+: $msg}" ;;
    429) fail_now "RapidAPI rate limit or monthly quota reached (HTTP 429)${msg:+: $msg}. See your plan at ${LISTING_URL}" ;;
    *) fail_now "The MCP scanner API returned HTTP ${HTTP_CODE}${msg:+: $msg}" ;;
  esac
}

# ----------------------------------------------------------------- inputs ---

RAPIDAPI_KEY=$(trim "${RAPIDAPI_KEY:-}")
[ -n "$RAPIDAPI_KEY" ] || fail_now "Input 'rapidapi-key' is empty. Store your key as a secret (for example RAPIDAPI_KEY) and pass it with 'rapidapi-key: \${{ secrets.RAPIDAPI_KEY }}'. Get a free key at ${LISTING_URL}"
case "$RAPIDAPI_KEY" in *[[:space:]]*) fail_now "Input 'rapidapi-key' contains whitespace; check the secret value." ;; esac

CONFIG=$(trim "${INPUT_CONFIG:-}")
[ -n "$CONFIG" ] || fail_now "Input 'config' is required (path to an MCP config, for example .cursor/mcp.json)."
[ -f "$CONFIG" ] || fail_now "Config file not found: $CONFIG"
[ -s "$CONFIG" ] || fail_now "Config file is empty: $CONFIG"

FAIL_ON=$(lower "$(trim "${INPUT_FAIL_ON:-high}")")
case "$FAIL_ON" in
  info | low | medium | high | critical) ;;
  *) fail_now "Input 'fail-on' must be info, low, medium, high or critical (got '$FAIL_ON')." ;;
esac

BASELINE_HASH=$(lower "$(trim "${INPUT_BASELINE_HASH:-}")")
if [ -n "$BASELINE_HASH" ] && ! [[ "$BASELINE_HASH" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  fail_now "Input 'baseline-hash' must be a manifestHash from an earlier scan (sha256: followed by 64 hex digits)."
fi

SARIF_FILE=$(trim "${INPUT_SARIF_FILE:-}")
parse_bool FAIL "${INPUT_FAIL:-true}" fail

# Repository-relative path, used for annotations and SARIF locations.
CONFIG_REL=${CONFIG#./}
if [ -n "${GITHUB_WORKSPACE:-}" ]; then
  CONFIG_REL=${CONFIG_REL#"$GITHUB_WORKSPACE"/}
fi

command -v jq >/dev/null || fail_now "jq is required but was not found on this runner."
command -v curl >/dev/null || fail_now "curl is required but was not found on this runner."

WORK_DIR=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/hailbytes-mcp.XXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT

# ------------------------------------------------------------ request body ---

# JSON objects are embedded as-is. YAML, or JSON the strict parser rejects, is
# sent as a string, which the API parses as YAML (a superset of JSON).
CONFIG_KIND=text
case "$(lower "$CONFIG")" in
  *.yaml | *.yml) ;;
  *) if jq -e 'type == "object"' "$CONFIG" >/dev/null 2>&1; then CONFIG_KIND=json; fi ;;
esac
if [ "$CONFIG_KIND" = json ]; then CONFIG_FLAG=--slurpfile; else CONFIG_FLAG=--rawfile; fi

BODY="$WORK_DIR/body.json"
jq -n \
  "$CONFIG_FLAG" config "$CONFIG" \
  --arg kind "$CONFIG_KIND" \
  --arg failOn "$FAIL_ON" \
  --arg baseline "$BASELINE_HASH" \
  '{config: (if $kind == "json" then $config[0] else $config end), failOn: $failOn}
   + (if $baseline != "" then {baselineHash: $baseline} else {} end)' >"$BODY"

# ------------------------------------------------------------------- call ---

RESP="$WORK_DIR/response.json"
echo "Scanning ${CONFIG} with the HailBytes MCP Server Security Scanner..."
api_request POST "$API_URL" "$RESP" "$BODY"
check_response "$RESP"
jq -e 'type == "object" and (.findings | type) == "array"' "$RESP" >/dev/null 2>&1 ||
  fail_now "Unexpected response from the MCP scanner API (no findings array)."

# format "sarif" makes the API return the SARIF document itself as the whole
# response, so a second request is needed. Its locations name "mcp.json"; point
# them at the scanned file instead.
WROTE_SARIF=""
if [ -n "$SARIF_FILE" ]; then
  SARIF_BODY="$WORK_DIR/body-sarif.json"
  SARIF_RESP="$WORK_DIR/response-sarif.json"
  jq '. + {format: "sarif"}' "$BODY" >"$SARIF_BODY"
  api_request POST "$API_URL" "$SARIF_RESP" "$SARIF_BODY"
  check_response "$SARIF_RESP"
  if jq -e '.version == "2.1.0" and (.runs | type) == "array"' "$SARIF_RESP" >/dev/null 2>&1; then
    mkdir -p "$(dirname "$SARIF_FILE")"
    jq --arg uri "$CONFIG_REL" '(.runs[]?.results[]?.locations[]?.physicalLocation.artifactLocation.uri) |= $uri' "$SARIF_RESP" >"$SARIF_FILE"
    WROTE_SARIF=$SARIF_FILE
    echo "Wrote SARIF report to ${SARIF_FILE}"
  else
    printf '::warning title=HailBytes MCP scan::%s\n' "$(escape_data "The SARIF request did not return a SARIF 2.1.0 document; ${SARIF_FILE} was not written.")"
  fi
fi

# ----------------------------------------------------------------- report ---

# The gate: no finding at or above fail-on. (The API's own "passed" is also
# false for any high finding or a score of 50+, whatever failOn says, so the
# action applies the threshold itself to honour fail-on: critical.)
JQ_DEFS='
  def rank: {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[. // "info"] // 0;
  def text: tostring | gsub("[\r\n]+"; " ") | gsub("<"; "&lt;");
  def cell: text | gsub("\\|"; "\\|");
'
PASSED=$(jq -r --arg t "$FAIL_ON" "$JQ_DEFS"'[.findings[] | select((.severity | rank) >= ($t | rank))] | length == 0' "$RESP")
SCORE=$(jq -r '.score // 0' "$RESP")
TRIFECTA=$(jq -r '.toxicFlow.lethalTrifecta == true' "$RESP")
MANIFEST=$(jq -r '.manifestHash // ""' "$RESP")

set_output passed "$PASSED"
set_output score "$SCORE"
set_output lethal-trifecta "$TRIFECTA"
set_output manifest-hash "$MANIFEST"
set_output sarif-file "$WROTE_SARIF"

# Annotations on the config file for findings at or above the threshold.
LEVEL=error
[ "$FAIL" = true ] || LEVEL=warning
FILE_PROP=$(escape_prop "$CONFIG_REL")
while IFS=$'\t' read -r title message; do
  [ -n "$title" ] || continue
  printf '::%s file=%s,title=%s::%s\n' "$LEVEL" "$FILE_PROP" "$(escape_prop "$title")" "$(escape_data "$message")"
done < <(jq -r --arg t "$FAIL_ON" "$JQ_DEFS"'
  .findings[] | select((.severity | rank) >= ($t | rank))
  | [ "\(.ruleId // "finding") (\(.severity // "unknown"))" + (if .server then " in \(.server)" else "" end),
      ([.title, .evidence, (if .remediation then "Fix: \(.remediation)" else null end)] | map(select(. != null and . != "")) | join(" | ")) ]
  | map(tostring | gsub("[\t\r\n]+"; " ")) | @tsv' "$RESP")

{
  jq -r --arg t "$FAIL_ON" --argjson passed "$PASSED" --arg cfg "$CONFIG_REL" --arg listing "$LISTING_URL" "$JQ_DEFS"'
    def names: if (. // []) | length == 0 then "none" else map("`\(cell)`") | join(", ") end;
    (.findings | map(. + {r: (.severity | rank)}) | sort_by(-.r, .ruleId)) as $f
    | ([$f[] | select(.r >= ($t | rank))] | length) as $over
    | (.summary // {}) as $s
    | (.toxicFlow // {}) as $tf
    | "## MCP config security scan\n\n"
    + (if $passed then "**Passed** :white_check_mark:" else "**Failed** :x:" end)
    + " \($over) finding(s) at or above `\($t)` in `\($cfg | cell)`.\n\n"
    + "| Risk score | Config type | Critical | High | Medium | Low | Info |\n|---|---|---|---|---|---|---|\n"
    + "| \(.score // 0)/100 | \(.configType // "unknown") | \($s.critical // 0) | \($s.high // 0) | \($s.medium // 0) | \($s.low // 0) | \($s.info // 0) |\n\n"
    + (if ($f | length) == 0 then "No findings.\n\n" else
        "### Findings\n\n| Severity | Rule | Title | Server |\n|---|---|---|---|\n"
        + ($f | map("| \(.severity // "unknown" | cell) | `\(.ruleId // "" | cell)` | \(.title // "" | cell) | \(if .server then (.server | cell) else "-" end) |") | join("\n"))
        + "\n\n"
        + "<details><summary>Evidence and remediation</summary>\n\n"
        + ($f | map("- **\(.ruleId // "" | text)** (\(.severity // "unknown"))\(if .server then " in `\(.server | text)`" else "" end): \(.description // .title // "" | text)"
            + (if .evidence then "\n  - Evidence: `\(.evidence | text | gsub("`"; ([39] | implode)))`" else "" end)
            + (if .remediation then "\n  - Fix: \(.remediation | text)" else "" end)
            + (if .docsUrl then " ([docs](\(.docsUrl)))" else "" end)) | join("\n"))
        + "\n\n</details>\n\n"
      end)
    + (if (.servers // []) | length > 0 then
        "### Servers\n\n| Server | Result | Score | Findings |\n|---|---|---|---|\n"
        + (.servers | map("| `\(.name // "" | cell)` | \(if .passed then ":white_check_mark: passed" else ":x: failed" end) | \(.score // "-") | \(.findingCount // 0) |") | join("\n"))
        + "\n\n"
      else "" end)
    + "### Toxic flow (lethal trifecta)\n\n"
    + (if $tf.lethalTrifecta == true then
        ":warning: **Lethal trifecta.** One agent using this config can read untrusted content, reach private data and send data out, so a prompt injection in a web page, email or issue can exfiltrate data.\n\n"
      else "No lethal trifecta: untrusted input, private data and an exfiltration path are not all reachable by one agent.\n\n" end)
    + "| Capability | Servers or tools |\n|---|---|\n"
    + "| Untrusted input | \($tf.untrustedInput | names) |\n"
    + "| Private data | \($tf.privateData | names) |\n"
    + "| Exfiltration | \($tf.exfiltration | names) |\n\n"
    + (if ($tf.perServer // {}) | length > 0 then
        "<details><summary>Per server</summary>\n\n| Server | Capabilities |\n|---|---|\n"
        + ($tf.perServer | to_entries | map("| `\(.key | cell)` | \(.value | join(", ") | cell) |") | join("\n"))
        + "\n\n</details>\n\n"
      else "" end)
    + (if .manifestHash then "Tool manifest hash: `\(.manifestHash)`. Pass it as `baseline-hash` to be alerted when the tools change.\n\n" else "" end)
    + "Gate: fail on `\($t)` | Scanned with the [HailBytes MCP Server Security Scanner](\($listing))\n"
  ' "$RESP"
  echo
} >>"$GITHUB_STEP_SUMMARY"

echo "Result: risk score ${SCORE}/100, lethal trifecta: ${TRIFECTA}. Gate (fail on ${FAIL_ON}) passed: ${PASSED}."

if [ "$PASSED" != true ]; then
  if [ "$FAIL" = true ]; then
    printf '::error title=HailBytes MCP scan::%s\n' "$(escape_data "The MCP config has findings at or above ${FAIL_ON}. See the job summary for details.")"
    exit 1
  fi
  printf '::warning title=HailBytes MCP scan::%s\n' "$(escape_data "The MCP config has findings at or above ${FAIL_ON} (not failing the step because fail is false).")"
fi
