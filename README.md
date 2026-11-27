# mcp-lint

A lightweight, zero-dependency static security and hygiene linter for Model Context Protocol (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json`) configurations.

## Features
- **MCP001:** Flags direct raw shell invocations (`bash`, `sh`, `zsh`, `pwsh`, `powershell`, `cmd`).
- **MCP002:** Warns on unpinned `npx` and `uvx` package executions (including scoped packages without version pins).
- **MCP003:** Detects hardcoded API keys and bearer tokens in `env` or `args`.
- **MCP004:** Flags overly broad filesystem mounts (`/`, `C:\`, `~`, `/Users`, `/home`, `C:\Users`).
- **MCP005:** Flags unencrypted remote `http://` MCP URLs (excluding `localhost` / `127.0.0.1`) and disabled TLS verification flags.
- **Auto-Discovery:** Automatically finds and scans local project and user MCP configuration files when run with no arguments.
- **Pre-commit Support:** Ships with `.pre-commit-hooks.yaml` to catch insecure MCP configs before they are committed.

## Installation

```bash
git clone https://github.com
cd mcp-lint
pip install -e ".[dev]"
```

## Usage

```bash
# Auto-discover project and user MCP configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, Claude Desktop)
mcp-lint

# Auto-discover only configs inside the current project directory
mcp-lint --no-user-configs

# Scan one or more specific configuration files
mcp-lint path/to/.mcp.json .cursor/mcp.json
```

### Example Output
```text
.mcp.json: [CRITICAL] MCP003 (unsafe-fs): Possible hardcoded API token or secret detected in server config.
.mcp.json: [MEDIUM] MCP002 (unsafe-fs): Unpinned package '@modelcontextprotocol/server-filesystem' via npx; pin a specific version.
.mcp.json: [HIGH] MCP004 (unsafe-fs): Overly broad filesystem path '/' exposed to MCP server.
```

## Pre-commit Hook

Add `mcp-lint` to your `.pre-commit-config.yaml` to block unpinned packages, broad mounts, or hardcoded secrets before they are committed:

```yaml
repos:
  - repo: https://github.com/Staggerlee60/mcp-lint
    rev: v0.2.0
    hooks:
      - id: mcp-lint
```

## Running Tests

```bash
pytest -v
```

## License

MIT