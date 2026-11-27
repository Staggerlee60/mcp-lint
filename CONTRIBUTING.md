﻿# Contributing to mcp-lint

Thanks for your interest in improving `mcp-lint`! Contributions—from new security rules to documentation fixes—are welcome.

## Local Development Setup

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/staggerlee60/mcp-lint
   cd mcp-lint
   ```
2. Create a virtual environment and install development dependencies:
   ```bash
   python -m venv .venv
   # Windows PowerShell: .venv\Scripts\Activate.ps1
   # macOS/Linux: source .venv/bin/activate
   pip install -e ".[dev]"
   ```
3. Run the test suite:
   ```bash
   pytest -v
   ```

## How to Add a New Lint Rule

1. **Define metadata & patterns in `src/mcp_lint/rules.py`:** Add your rule ID (e.g., `MCP008`), short PascalCase name, and description to `RULE_METADATA`.
2. **Implement detection in `src/mcp_lint/scanner.py`:** Append a `Finding` inside `scan_mcp_config()`.
3. **Add test coverage in `tests/`:** Update `tests/fixtures/unsafe_mcp.json` and `tests/test_scanner.py` to verify both positive detection and zero false positives on `tests/fixtures/safe_mcp.json`.
4. **Document in `README.md`:** Add a one-line summary under **Features**.

## Submitting a Pull Request
- Keep changes focused and ensure `pytest -v` passes locally.
- Use clear commit messages (e.g., `feat(rules): add MCP008 check for ...`).
