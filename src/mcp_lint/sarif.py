from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
from .rules import RULE_METADATA, Finding

SEVERITY_TO_SARIF = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def _get_version() -> str:
    try:
        return version("mcp-guard-lint")
    except PackageNotFoundError:
        return "0.3.1"


def format_sarif(
    findings_by_file: list[tuple[Path, list[Finding]]],
    tool_version: str | None = None,
) -> str:
    resolved_version = tool_version or _get_version()

    rules_list = [
        {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": desc},
        }
        for rule_id, (name, desc) in RULE_METADATA.items()
    ]

    results = []
    for file_path, findings in findings_by_file:
        uri = file_path.as_posix()
        for f in findings:
            results.append({
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF.get(f.severity, "warning"),
                "message": {"text": f"[{f.server}] {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            })

    sarif_log = {
        "$schema": "https://schemastore.org",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-lint",
                        "version": resolved_version,
                        "informationUri": "https://github.com/staggerlee60/mcp-lint",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_log, indent=2)
