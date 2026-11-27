# mcp-lint

A lightweight static security and hygiene linter for Model Context Protocol (`.mcp.json` / `claude_desktop_config.json`) configurations.

## Features
- **MCP001:** Flags direct raw shell invocations (`bash`, `pwsh`, `cmd`).
- **MCP002:** Warns on unpinned `npx` and `uvx` package executions.
- **MCP003:** Detects hardcoded API keys and bearer tokens in `env` or `args`.
- **MCP004:** Flags overly broad filesystem mounts (`/`, `C:\`, `~`).
- **MCP005:** Flags unencrypted remote `http://` MCP URLs and disabled TLS verification.

## Installation
```bash
git clone https://github.com
cd mcp-lint
pip install -e ".[dev]"
```

## Usage
```bash
mcp-lint path/to/.mcp.json
```

## Running Tests
```bash
pytest
```
