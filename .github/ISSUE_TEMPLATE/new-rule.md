﻿---
name: Propose a New Lint Rule
about: Suggest a new security or hygiene check for MCP configurations
title: "[Rule Proposal] MCP00X: "
labels: enhancement
---

## What security risk or misconfiguration does this catch?
Describe the insecure pattern in `.mcp.json` or agent config files.

## Example Unsafe Configuration
```json
{
  "mcpServers": {
    "example": {}
  }
}
```

## Example Safe Configuration
```json
{
  "mcpServers": {
    "example": {}
  }
}
```

## Suggested Severity
- [ ] CRITICAL
- [ ] HIGH
- [ ] MEDIUM
- [ ] LOW
