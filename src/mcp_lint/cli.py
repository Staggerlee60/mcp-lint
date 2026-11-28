import argparse
from pathlib import Path
import sys
from . import __version__
from .sarif import format_sarif
from .scanner import discover_mcp_configs, fix_mcp_config, scan_target


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Lint MCP server JSON configs and SKILL.md files for security and hygiene issues."
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Path(s) to MCP config files or SKILL.md files. If omitted, auto-discovers standard local configs.",
    )
    parser.add_argument(
        "--no-user-configs",
        action="store_true",
        help="During auto-discovery, only scan the current project directory.",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Automatically pin unpinned npx/uvx MCP server packages to their latest published versions.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview changes made by --fix without modifying files on disk.",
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
        targets: list[Path] = []
        for path in args.paths:
            if not path.exists():
                print(f"Error: File not found: {path}", file=sys.stderr)
                return 2
            if path.is_dir():
                targets.extend(discover_mcp_configs(base_dir=path, include_user_configs=False))
            else:
                targets.append(path)
    else:
        targets = discover_mcp_configs(include_user_configs=not args.no_user_configs)

    if args.fix or args.dry_run:
        for target in targets:
            applied = fix_mcp_config(target, dry_run=args.dry_run)
            prefix = "[dry-run] " if args.dry_run else ""
            for change in applied:
                print(f"{prefix}{target}: {change}")

    findings_by_file = [(target, scan_target(target)) for target in targets]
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
