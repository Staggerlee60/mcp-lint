import json
from pathlib import Path
from mcp_lint.sarif import format_sarif
from mcp_lint.scanner import discover_mcp_configs, scan_mcp_config


def test_detects_unsafe_config():
    fixture = Path(__file__).parent / "fixtures" / "unsafe_mcp.json"
    findings = scan_mcp_config(fixture)
    rule_ids = {f.rule_id for f in findings}
    assert {"MCP002", "MCP003", "MCP004", "MCP005", "MCP006", "MCP007"}.issubset(rule_ids)


def test_clean_pinned_config():
    fixture = Path(__file__).parent / "fixtures" / "safe_mcp.json"
    findings = scan_mcp_config(fixture)
    assert findings == []


def test_auto_discovery_finds_project_configs(tmp_path: Path):
    root_cfg = tmp_path / ".mcp.json"
    cursor_cfg = tmp_path / ".cursor" / "mcp.json"
    cursor_cfg.parent.mkdir(parents=True)

    sample = json.dumps({"mcpServers": {}})
    root_cfg.write_text(sample, encoding="utf-8")
    cursor_cfg.write_text(sample, encoding="utf-8")

    discovered = discover_mcp_configs(base_dir=tmp_path, include_user_configs=False)
    assert discovered == [root_cfg, cursor_cfg]


def test_sarif_output_structure():
    fixture = Path(__file__).parent / "fixtures" / "unsafe_mcp.json"
    findings = scan_mcp_config(fixture)
    payload = json.loads(format_sarif([(fixture, findings)]))
    assert payload["version"] == "2.1.0"
    assert len(payload["runs"][0]["results"]) >= 6
