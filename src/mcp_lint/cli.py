import argparse
import sys
from pathlib import Path
from .scanner import scan_mcp_config

def main() -> int:
    parser = argparse.ArgumentParser(description="Lint MCP server JSON configs for security issues.")
    parser.add_argument("path", type=Path, help="Path to .mcp.json or claude_desktop_config.json")
    args = parser.parse_args()

    if not args.path.exists():
        print(f"Error: File not found: {args.path}", file=sys.stderr)
        return 2

    findings = scan_mcp_config(args.path)
    if not findings:
        print(f"OK: No issues found in {args.path}")
        return 0

    for f in findings:
        print(f"[{f.severity}] {f.rule_id} ({f.server}): {f.message}")
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
