# HailBytes MCP Config Security Scan

Scan the Model Context Protocol (MCP) configs in your repository on every push and pull request: leaked tokens, prompt injection in tool descriptions, unpinned packages, filesystem servers rooted at `/`, and the **lethal trifecta** that lets a prompt injection steal your data.

This action calls the [HailBytes MCP Server Security Scanner](https://rapidapi.com/hailbytes1-hailbytes-default/api/mcp-server-security-scanner) on RapidAPI. It understands:

- **client configs** with an `mcpServers` map (also `servers` and `context_servers`): `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`. Every server in the file is scanned.
- **MCP server configs**: transport, auth, TLS, CORS, rate limits and tools.
- **`tools/list` responses** saved from a running server, to catch tool poisoning and rug pulls.

JSON and YAML are both accepted.

## Why

MCP servers give AI agents shells, file systems, databases and SaaS APIs. One config change can leak a token, run an unpinned package from npm on every developer's laptop, or wire a web-fetching tool to a filesystem tool so that any web page the agent reads can tell it to exfiltrate your `.env`. These problems are easy to miss in review and easy to catch with a scan.

The scanner runs 24 rules, including:

| Rule | What it catches |
|---|---|
| `HB-MCP-ENV-SECRET` | Plaintext tokens in a server's `env` (masked in the report). |
| `HB-MCP-UNPINNED-PACKAGE` | `npx` / `uvx` packages that run whatever version is latest. |
| `HB-MCP-BROAD-FS-ROOT` | Filesystem servers rooted at a whole disk or home directory. |
| `TOOL_DESC_INJECTION`, `HB-MCP-HIDDEN-TEXT` | Instruction-like text or hidden Unicode / HTML in tool descriptions. |
| `HB-MCP-SHELL-WRAPPER`, `HB-MCP-DOCKER-PRIVILEGED`, `HB-MCP-DANGEROUS-FLAG` | Shell wrappers, privileged containers, sandbox-disabling flags. |
| `NO_AUTH`, `MISSING_TLS`, `WILDCARD_CORS` | Remote servers without auth, over plain HTTP, or open to any origin. |
| `HB-MCP-MANIFEST-CHANGED` | Tool definitions that changed since you approved them (rug pull). |
| `HB-MCP-LETHAL-TRIFECTA` | One agent can read untrusted input, reach private data and send data out. |

## Quick start

1. Get a free RapidAPI key (see [below](#get-a-free-rapidapi-key)) and save it as a repository secret named `RAPIDAPI_KEY`.
2. Add `.github/workflows/mcp-scan.yml`:

```yaml
name: MCP config scan

on:
  push:
    paths: [".cursor/mcp.json", ".vscode/mcp.json", "mcp.json"]
  pull_request:
    paths: [".cursor/mcp.json", ".vscode/mcp.json", "mcp.json"]

permissions:
  contents: read

jobs:
  mcp:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: HailBytes/mcp-config-scan-action@v1
        with:
          rapidapi-key: ${{ secrets.RAPIDAPI_KEY }}
          config: .cursor/mcp.json
          fail-on: high
```

### Scan several configs

Use a matrix, one config per job:

```yaml
    strategy:
      fail-fast: false
      matrix:
        config: [.cursor/mcp.json, .vscode/mcp.json]
    steps:
      - uses: actions/checkout@v4
      - uses: HailBytes/mcp-config-scan-action@v1
        with:
          rapidapi-key: ${{ secrets.RAPIDAPI_KEY }}
          config: ${{ matrix.config }}
```

### Send findings to the Security tab

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - id: mcp
    uses: HailBytes/mcp-config-scan-action@v1
    with:
      rapidapi-key: ${{ secrets.RAPIDAPI_KEY }}
      config: .cursor/mcp.json
      sarif-file: mcp.sarif
  - uses: github/codeql-action/upload-sarif@v3
    if: always() && steps.mcp.outputs.sarif-file != ''
    with:
      sarif_file: mcp.sarif
      category: hailbytes-mcp
```

### Catch rug pulls

A server can change its tool descriptions after you approve it. Save its `tools/list` response in the repository, scan it once, and store the `manifest-hash` output (for example as a repository variable). Pass it back as `baseline-hash`: any change to the tools raises `HB-MCP-MANIFEST-CHANGED` (high).

```yaml
      - uses: HailBytes/mcp-config-scan-action@v1
        with:
          rapidapi-key: ${{ secrets.RAPIDAPI_KEY }}
          config: mcp/tools-list.json
          baseline-hash: ${{ vars.MCP_TOOLS_BASELINE }}
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `rapidapi-key` | yes | | Your RapidAPI key. **Store it as a secret** and pass `${{ secrets.RAPIDAPI_KEY }}`; never commit it. |
| `config` | yes | | Path to the config: a client config (`mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`), an MCP server config, or a `tools/list` response. JSON or YAML (`.yaml`/`.yml`, or JSON with comments, is sent as text and parsed by the API). Up to 512 KB. |
| `fail-on` | no | `high` | Fail when any finding is at or above this severity: `info`, `low`, `medium`, `high` or `critical`. Use `medium` to block a change that completes the lethal trifecta across servers. |
| `baseline-hash` | no | | `manifestHash` from an approved scan (`sha256:...`). A different tool list raises `HB-MCP-MANIFEST-CHANGED`. Server configs and `tools/list` responses only. |
| `sarif-file` | no | | If set, write a SARIF 2.1.0 report to this path for `github/codeql-action/upload-sarif`. Alerts point at the scanned file. This makes a second API request. |
| `fail` | no | `true` | Fail the step when the gate fails. Set to `false` to report only (annotations become warnings). |

## Outputs

| Output | Description |
|---|---|
| `passed` | `true` when no finding is at or above `fail-on`. |
| `score` | Risk score from 0 (clean) to 100 (worst). |
| `lethal-trifecta` | `true` when one agent can read untrusted input, reach private data and send data out. |
| `manifest-hash` | SHA-256 of the tool list (server configs and `tools/list` responses; empty for client configs). |
| `sarif-file` | Path of the SARIF report written (empty when `sarif-file` is not set). |

## What you see

- **Job summary**: pass/fail, risk score and counts by severity; every finding with its severity, rule, title and server; evidence and remediation; a per-server verdict; and the **toxic flow** section showing which servers bring untrusted input, private data and an exfiltration path.
- **Annotations** on the config file for each finding at or above `fail-on`.

## About the lethal trifecta

Most MCP attacks are prompt injection: a web page, email or GitHub issue contains instructions and the agent follows them. If the same agent can **read untrusted content**, **reach private data** and **send data out**, an injected instruction can steal that data. Each server can look harmless on its own; the risk is the combination. `fetch` plus `filesystem` is enough.

When the three are spread across servers the finding is `medium`; when one server brings all three (GitHub, Slack, email or a shell server) it is `high`. To break the chain, use per-project MCP configs, scope tokens and folders, put an egress allowlist in front of fetch tools, and require approval for tools that send, post or comment. Tools are classified from their names, descriptions, permissions and well-known packages, so treat the toxic-flow section as a review prompt, not proof.

## Behaviour notes

- The gate is applied by the action: it fails when any finding is at or above `fail-on`, so `fail-on: critical` really ignores high findings. (The API's own `passed` field is stricter: it is also false for any high finding or a risk score of 50 or more.)
- Local stdio servers (`command`, no `url`) skip the network rules (auth, TLS, CORS, rate limits), which do not apply to child processes.
- API errors (bad key, not subscribed, quota reached, file too large, network failure) always fail the step, even with `fail: false`, because the gate could not run.
- Each run makes **one** API request, or **two** when `sarif-file` is set.
- The action needs `bash`, `curl` and `jq`, which are preinstalled on GitHub-hosted runners. On self-hosted runners, install `jq`.

## Get a free RapidAPI key

1. Open the [MCP Server Security Scanner on RapidAPI](https://rapidapi.com/hailbytes1-hailbytes-default/api/mcp-server-security-scanner) and sign in (GitHub or Google login works).
2. Click **Subscribe to Test** and choose the free **Basic** plan: 500 requests per month, no credit card.
3. Copy the `X-RapidAPI-Key` value shown in the code samples.
4. In your repository, go to **Settings → Secrets and variables → Actions → New repository secret**, name it `RAPIDAPI_KEY` and paste the key.

## Security and privacy

- The key is passed to the action as an input and read from an environment variable; it is never interpolated into a script, printed, or put on a command line (curl reads it from a private temporary file that is deleted after the request).
- The config file is sent over HTTPS to the HailBytes API through RapidAPI. Request bodies are processed in memory and are not stored or logged by HailBytes. RapidAPI may log requests under its own terms.
- MCP configs often hold tokens in `env`. The scanner masks secrets in its report (`ghp_********`), but the file itself is still sent to the API. Move real secrets out of committed configs: that is what `HB-MCP-ENV-SECRET` is for.

## Related actions

- [HailBytes SBOM Vulnerability Scan](https://github.com/HailBytes/sbom-scan-action): find known-exploited vulnerabilities in your SBOM (OSV.dev, CISA KEV, EPSS).
- [HailBytes Security Headers Check](https://github.com/HailBytes/security-headers-action): grade your site's HTTP security headers on every deploy.

## License

[MIT](LICENSE) © HailBytes
