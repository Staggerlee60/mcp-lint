import argparse
import sys
from pathlib import Path
from .sarif import format_sarif
from .scanner import discover_mcp_configs, scan_mcp_config

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Lint MCP server JSON configs for security and hygiene issues."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Path(s) to MCP config files. If omitted, auto-discovers standard local configs.",
    )
    parser.add_argument(
        "--no-user-configs",
        action="store_true",
        help="During auto-discovery, only scan the current project directory.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional output file path (useful with --format sarif).",
    )
    args = parser.parse_args()

    if args.paths:
        targets = args.paths
        for path in targets:
            if not path.exists():
                print(f"Error: File not found: {path}", file=sys.stderr)
                return 2
    else:
        targets = discover_mcp_configs(include_user_configs=not args.no_user_configs)

    findings_by_file = [(target, scan_mcp_config(target)) for target in targets]
    total_findings = sum(len(f) for _, f in findings_by_file)

    if args.format == "sarif":
        rendered = format_sarif(findings_by_file)
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
    else:
        if not targets:
            print("OK: No MCP configuration files discovered.")
            return 0
        for target, findings in findings_by_file:
            if not findings:
                print(f"OK: No issues found in {target}")
            else:
                for f in findings:
                    print(f"{target}: [{f.severity}] {f.rule_id} ({f.server}): {f.message}")

    return 1 if total_findings > 0 else 0

if __name__ == "__main__":
    raise SystemExit(main())
