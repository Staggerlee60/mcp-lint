import argparse
import sys
from pathlib import Path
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
    args = parser.parse_args()

    if args.paths:
        targets = args.paths
        for path in targets:
            if not path.exists():
                print(f"Error: File not found: {path}", file=sys.stderr)
                return 2
    else:
        targets = discover_mcp_configs(include_user_configs=not args.no_user_configs)
        if not targets:
            print("OK: No MCP configuration files discovered.")
            return 0

    total_findings = 0
    for target in targets:
        findings = scan_mcp_config(target)
        if not findings:
            print(f"OK: No issues found in {target}")
        else:
            total_findings += len(findings)
            for f in findings:
                print(f"{target}: [{f.severity}] {f.rule_id} ({f.server}): {f.message}")

    return 1 if total_findings > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
