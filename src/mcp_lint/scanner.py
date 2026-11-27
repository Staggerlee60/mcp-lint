import json
import os
import platform
from pathlib import Path
from .rules import (
    BROAD_PATHS,
    LOCAL_HTTP_PREFIXES,
    PRIVILEGED_COMMANDS,
    PROMPT_INJECTION_PATTERNS,
    RISKY_SHELL_COMMANDS,
    SECRET_PATTERNS,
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

    if include_user_configs:
        home = Path.home()
        candidates.extend([
            home / ".mcp.json",
            home / ".cursor" / "mcp.json",
        ])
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
