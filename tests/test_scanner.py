from pathlib import Path
from mcp_lint.scanner import scan_mcp_config


def test_detects_unsafe_config():
    fixture = Path(__file__).parent / "fixtures" / "unsafe_mcp.json"
    findings = scan_mcp_config(fixture)
    rule_ids = {f.rule_id for f in findings}
    assert {"MCP002", "MCP003", "MCP004", "MCP005"}.issubset(rule_ids)


def test_clean_pinned_config():
    fixture = Path(__file__).parent / "fixtures" / "safe_mcp.json"
    findings = scan_mcp_config(fixture)
    assert findings == []
