# mcp-lint

[![CI](https://github.com/staggerlee60/mcp-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/staggerlee60/mcp-lint/actions/workflows/ci.yml)
[![PyPI](https://shields.io/pypi/v/mcp-guard-lint.svg)](https://pypi.org/project/mcp-guard-lint/)
[![Python 3.10+](https://shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![License: MIT](https://shields.io/badge/License-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://shields.io/badge/SARIF-2.1.0-orange.svg)](https://azurewebsites.net)
[![Platform: Windows | macOS | Linux](https://shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](#cross-platform-support)


A lightweight, zero-dependency static security and hygiene linter for Model Context Protocol (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json`) configurations.

## Quick Demo

<img width="1219" height="298" alt="image" src="https://github.com/user-attachments/assets/6af77ca4-f509-4874-89a8-c2e65685f745" />

Run `mcp-lint` against any MCP config (or run with no arguments to auto-discover local configs):

```console
$ mcp-lint mcp.json SKILL.md
mcp.json: [MEDIUM] MCP002 (unsafe-fs): Unpinned package '@modelcontextprotocol/server-filesystem' via npx; pin a specific version.
mcp.json: [CRITICAL] MCP003 (unsafe-fs): Possible hardcoded API token or secret detected in server config.
mcp.json: [HIGH] MCP004 (unsafe-fs): Overly broad filesystem path '/' exposed to MCP server.
mcp.json: [HIGH] MCP005 (unsafe-remote): Unencrypted remote endpoint 'http://example.com'; use https:// instead.
mcp.json: [HIGH] MCP006 (injected-server): Suspicious prompt-injection or instruction-override phrase detected in config.
mcp.json: [CRITICAL] MCP007 (injected-server): Privileged execution detected via 'sudo'; run MCP servers with least privilege.
SKILL.md: [CRITICAL] MCP008 (skill:deploy): Untrusted remote script piped directly to shell in SKILL.md.

$ mcp-lint --dry-run .mcp.json
[dry-run] .mcp.json: filesystem: pinned '@modelcontextprotocol/server-filesystem' -> '@modelcontextprotocol/server-filesystem@2026.1.0'
```

## Features
- **MCP001:** Flags direct raw shell invocations (`bash`, `sh`, `zsh`, `pwsh`, `powershell`, `cmd`).
- **MCP002:** Warns on unpinned `npx` and `uvx` package executions (including scoped packages without version pins).
- **MCP003:** Detects hardcoded API keys and bearer tokens in `env` or `args`.
- **MCP004:** Flags overly broad filesystem mounts (`/`, `C:\`, `~`, `/Users`, `/home`, `C:\Users`).
- **MCP005:** Flags unencrypted remote `http://` MCP URLs (excluding `localhost` / `127.0.0.1`) and disabled TLS verification flags.
- **MCP006:** Detects suspicious prompt-injection or instruction-override phrases in server descriptions, arguments, or environment variables.
- **MCP007:** Flags privileged or root-level command execution (`sudo`, `runas`, `docker run --privileged`).
- **Auto-Discovery:** Automatically finds and scans local project and user MCP configuration files when run with no arguments.
- **SARIF 2.1.0 Output:** Exports findings in SARIF format (`--format sarif`) for native GitHub Code Scanning and PR annotations.
- **Pre-commit Support:** Ships with `.pre-commit-hooks.yaml` to catch insecure MCP configs before they are committed.

## Cross-Platform Support

`mcp-lint` runs natively on **Windows, macOS, and Linux** with zero external dependencies:
- **Windows-Aware Paths & Shells:** Flags Windows root mounts (`C:\`, `C:\Users`), privileged `runas` usage, and raw `pwsh` / `powershell` / `cmd` invocations.
- **Auto-Discovery Across OSes:** Automatically locates `%APPDATA%\Claude\claude_desktop_config.json` on Windows, `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS, and `~/.config/Claude/claude_desktop_config.json` on Linux.
- **UTF-8 BOM Resilient:** Cleanly parses JSON files saved with a UTF-8 Byte Order Mark by PowerShell or Windows editors.

## Installation

```bash
# Run directly without installing
uvx --from mcp-guard-lint mcp-lint

# Or install via pip
pip install mcp-guard-lint
```

## Usage

```bash
# Auto-discover project and user MCP configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, Claude Desktop)
mcp-lint

# Auto-discover only configs inside the current project directory
mcp-lint --no-user-configs

# Scan one or more specific configuration files
mcp-lint path/to/.mcp.json .cursor/mcp.json

# Export SARIF 2.1.0 output for GitHub Code Scanning
mcp-lint --format sarif --output mcp-lint.sarif

# Scan Claude Desktop's config on Windows PowerShell
mcp-lint "$env:APPDATA\Claude\claude_desktop_config.json"
```

### Example Output
```text
.mcp.json: [CRITICAL] MCP003 (unsafe-fs): Possible hardcoded API token or secret detected in server config.
.mcp.json: [MEDIUM] MCP002 (unsafe-fs): Unpinned package '@modelcontextprotocol/server-filesystem' via npx; pin a specific version.
.mcp.json: [HIGH] MCP004 (unsafe-fs): Overly broad filesystem path '/' exposed to MCP server.
```

## GitHub Actions Code Scanning (SARIF)

Add a workflow (e.g., `.github/workflows/mcp-security.yml`) to surface MCP security findings directly in your repository's **Security  Code scanning** tab:

```yaml
name: MCP Config Security Scan
on: [push, pull_request]

jobs:
  mcp-lint:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install mcp-guard-lint
        id: lint
      - run: mcp-lint --no-user-configs --format sarif --output mcp-lint.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcp-lint.sarif
      - name: Fail if findings detected
        if: steps.lint.outcome == 'failure'
        run: exit 1
```

## Pre-commit Hook

Add `mcp-lint` to your `.pre-commit-config.yaml` to block unpinned packages, broad mounts, or hardcoded secrets before they are committed:

```yaml
repos:
  - repo: https://github.com/Staggerlee60/mcp-lint
    rev: v0.4.0
    hooks:
      - id: mcp-lint
```

## Running Tests

```bash
pytest -v
```

## License

MIT
