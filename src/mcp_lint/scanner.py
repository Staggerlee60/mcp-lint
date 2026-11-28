from collections.abc import Callable
import json
import os
from pathlib import Path
import platform
import urllib.error
import urllib.parse
import urllib.request
from .rules import (
    BROAD_PATHS,
    LOCAL_HTTP_PREFIXES,
    PRIVILEGED_COMMANDS,
    PROMPT_INJECTION_PATTERNS,
    RISKY_SHELL_COMMANDS,
    SECRET_PATTERNS,
    SKILL_DANGEROUS_PATTERNS,
    TLS_BYPASS_TOKENS,
    Finding,
)


def discover_mcp_configs(base_dir: Path | None = None, include_user_configs: bool = True) -> list[Path]:
    cwd = base_dir or Path.cwd()
    candidates = [
        cwd / ".mcp.json",
        cwd / ".cursor" / "mcp.json",
        cwd / ".vscode" / "mcp.json",
    ]

    skills_dir = cwd / ".claude" / "skills"
    if skills_dir.is_dir():
        candidates.extend(sorted(skills_dir.glob("*/SKILL.md")))
    if (cwd / "SKILL.md").is_file():
        candidates.append(cwd / "SKILL.md")

    if include_user_configs:
        home = Path.home()
        candidates.extend([
            home / ".mcp.json",
            home / ".cursor" / "mcp.json",
        ])
        user_skills = home / ".claude" / "skills"
        if user_skills.is_dir():
            candidates.extend(sorted(user_skills.glob("*/SKILL.md")))
        system = platform.system()
        if system == "Windows" and os.environ.get("APPDATA"):
            candidates.append(Path(os.environ["APPDATA"]) / "Claude" / "claude_desktop_config.json")
        elif system == "Darwin":
            candidates.append(home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json")
        else:
            candidates.append(home / ".config" / "Claude" / "claude_desktop_config.json")

    found: list[Path] = []
    seen: set[Path] = set()
    for path in candidates:
        if path.is_file():
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(path)
    return found


def scan_skill_markdown(skill_path: Path) -> list[Finding]:
    content = skill_path.read_text(encoding="utf-8-sig")
    skill_name = skill_path.parent.name if skill_path.name.upper() == "SKILL.MD" else skill_path.name
    findings: list[Finding] = []

    for pat in PROMPT_INJECTION_PATTERNS:
        if pat.search(content):
            findings.append(Finding(
                "MCP008",
                "HIGH",
                f"skill:{skill_name}",
                "Suspicious prompt-injection or instruction-override phrase detected in SKILL.md.",
            ))
            break

    for pat, severity, msg in SKILL_DANGEROUS_PATTERNS:
        if pat.search(content):
            findings.append(Finding("MCP008", severity, f"skill:{skill_name}", msg))

    for pat in SECRET_PATTERNS:
        if pat.search(content):
            findings.append(Finding(
                "MCP008",
                "CRITICAL",
                f"skill:{skill_name}",
                "Possible hardcoded API token or secret detected in SKILL.md.",
            ))
            break

    return findings


def scan_target(path: Path) -> list[Finding]:
    if path.suffix.lower() in {".md", ".markdown"}:
        return scan_skill_markdown(path)
    return scan_mcp_config(path)


def scan_mcp_config(config_path: Path) -> list[Finding]:
    data = json.loads(config_path.read_text(encoding="utf-8-sig"))
    servers = data.get("mcpServers") or data.get("servers") or {}
    findings: list[Finding] = []

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", "")).strip()
        cmd_base = Path(cmd).name.lower()
        args = [str(a) for a in cfg.get("args", [])]
        env = cfg.get("env", {})
        url = str(cfg.get("url", "")).strip()

        # MCP001: Raw shell execution
        if cmd_base in RISKY_SHELL_COMMANDS:
            findings.append(Finding(
                "MCP001", "HIGH", name,
                f"Direct shell invocation '{cmd}' increases command-injection risk."
            ))

        # MCP002: Unpinned npx / uvx package execution
        if cmd_base in {"npx", "uvx"}:
            pkg_args = [a for a in args if not a.startswith("-")]
            if pkg_args:
                pkg = pkg_args[0]
                has_version = ("@" in pkg[1:]) or ("==" in pkg)
                if not has_version:
                    findings.append(Finding(
                        "MCP002", "MEDIUM", name,
                        f"Unpinned package '{pkg}' via {cmd}; pin a specific version."
                    ))

        # MCP003: Hardcoded credentials in env or args
        combined_values = list(env.values()) + args
        for val in combined_values:
            if any(pat.search(str(val)) for pat in SECRET_PATTERNS):
                findings.append(Finding(
                    "MCP003", "CRITICAL", name,
                    "Possible hardcoded API token or secret detected in server config."
                ))
                break

        # MCP004: Overly broad filesystem mounts
        for arg in args:
            if arg.rstrip("/\\") in {p.rstrip("/\\") for p in BROAD_PATHS}:
                findings.append(Finding(
                    "MCP004", "HIGH", name,
                    f"Overly broad filesystem path '{arg}' exposed to MCP server."
                ))

        # MCP005: Unencrypted remote HTTP URL or disabled TLS verification
        urls_to_check = [url] if url else []
        urls_to_check.extend(a for a in args if a.lower().startswith(("http://", "https://")))
        for endpoint in urls_to_check:
            lower_ep = endpoint.lower()
            if lower_ep.startswith("http://") and not lower_ep.startswith(LOCAL_HTTP_PREFIXES):
                findings.append(Finding(
                    "MCP005", "HIGH", name,
                    f"Unencrypted remote endpoint '{endpoint}'; use https:// instead."
                ))
                break

        env_pairs = {f"{k}={v}" for k, v in env.items()}
        if any(tok in args or tok in env_pairs for tok in TLS_BYPASS_TOKENS):
            findings.append(Finding(
                "MCP005", "HIGH", name,
                "TLS certificate verification is disabled in server args or environment."
            ))

        # MCP006: Suspicious prompt-injection or override instructions in metadata/env/args
        text_fields = [str(cfg.get("description", ""))] + [str(v) for v in env.values()] + args
        for field in text_fields:
            if any(pat.search(field) for pat in PROMPT_INJECTION_PATTERNS):
                findings.append(Finding(
                    "MCP006", "HIGH", name,
                    "Suspicious prompt-injection or instruction-override phrase detected in config."
                ))
                break

        # MCP007: Privileged / root execution
        is_priv_cmd = cmd_base in PRIVILEGED_COMMANDS
        is_priv_docker = cmd_base in {"docker", "podman"} and (
            "--privileged" in args or any(a in {"root", "0", "0:0"} for a in args)
        )
        if is_priv_cmd or is_priv_docker:
            findings.append(Finding(
                "MCP007", "CRITICAL", name,
                f"Privileged execution detected via '{cmd}'; run MCP servers with least privilege."
            ))

    return findings


def resolve_latest_package_version(runner: str, package: str) -> str | None:
    runner_name = Path(runner).name.lower()
    try:
        if runner_name == "npx":
            encoded = urllib.parse.quote(package, safe="@/")
            url = f"https://npmjs.org{encoded}/latest"
            req = urllib.request.Request(url, headers={"User-Agent": "mcp-guard-lint/0.4.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            ver = payload.get("version")
            return str(ver) if isinstance(ver, str) and ver else None

        if runner_name == "uvx":
            encoded = urllib.parse.quote(package, safe="")
            url = f"https://pypi.org{encoded}/json"
            req = urllib.request.Request(url, headers={"User-Agent": "mcp-guard-lint/0.4.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            info = payload.get("info")
            ver = info.get("version") if isinstance(info, dict) else None
            return str(ver) if isinstance(ver, str) and ver else None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
        return None
    return None


def fix_mcp_config(
    config_path: Path,
    version_resolver: Callable[[str, str], str | None] = resolve_latest_package_version,
    dry_run: bool = False,
) -> list[str]:
    if config_path.suffix.lower() in {".md", ".markdown"}:
        return []

    raw_text = config_path.read_text(encoding="utf-8-sig")
    data = json.loads(raw_text)
    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return []

    changes: list[str] = []
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", "")).strip()
        cmd_base = Path(cmd).name.lower()
        if cmd_base not in {"npx", "uvx"}:
            continue

        raw_args = cfg.get("args")
        if not isinstance(raw_args, list):
            continue

        for idx, arg in enumerate(raw_args):
            arg_str = str(arg)
            if arg_str.startswith("-"):
                continue
            has_version = ("@" in arg_str[1:]) or ("==" in arg_str)
            if not has_version:
                resolved = version_resolver(cmd_base, arg_str)
                if resolved:
                    pinned = f"{arg_str}@{resolved}" if cmd_base == "npx" else f"{arg_str}=={resolved}"
                    raw_args[idx] = pinned
                    changes.append(f"{name}: pinned '{arg_str}' -> '{pinned}'")
            break

    if changes and not dry_run:
        trailing_nl = "\n" if raw_text.endswith("\n") else ""
        config_path.write_text(json.dumps(data, indent=2) + trailing_nl, encoding="utf-8")

    return changes
