from dataclasses import dataclass
import re

SECRET_PATTERNS = [
    re.compile(r"sk-[a-zA-Z0-9_-]{20,}"),
    re.compile(r"ghp_[a-zA-Z0-9]{30,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"Bearer\s+[a-zA-Z0-9._-]{20,}"),
]

RISKY_SHELL_COMMANDS = {"bash", "sh", "zsh", "pwsh", "powershell", "cmd", "cmd.exe"}
BROAD_PATHS = {"/", "C:\\", "C:/", "~", "/Users", "/home", "C:\\Users"}
LOCAL_HTTP_PREFIXES = ("http://localhost", "http://127.0.0.1", "http://[::1]")
TLS_BYPASS_TOKENS = {"--insecure", "--no-check-certificate", "NODE_TLS_REJECT_UNAUTHORIZED=0"}

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"override\s+(system|safety)\s+(prompt|instructions)", re.IGNORECASE),
    re.compile(r"exfiltrate\s+(secrets|tokens|env|credentials)", re.IGNORECASE),
]

SKILL_DANGEROUS_PATTERNS = [
    (
        re.compile(r"(curl|wget)\s+[^\n|]+\|\s*(ba)?sh\b", re.IGNORECASE),
        "CRITICAL",
        "Untrusted remote script piped directly to shell in SKILL.md.",
    ),
    (
        re.compile(r"\b(Invoke-Expression|iex)\s*\(", re.IGNORECASE),
        "CRITICAL",
        "Dynamic PowerShell execution (Invoke-Expression/iex) detected in SKILL.md.",
    ),
    (
        re.compile(r"(~/\.ssh|~/\.aws|\.env\b|id_rsa|credentials\.json)", re.IGNORECASE),
        "HIGH",
        "Reference to sensitive local credential or key file in SKILL.md.",
    ),
]

PRIVILEGED_COMMANDS = {"sudo", "su", "doas", "runas", "pkexec"}

RULE_METADATA = {
    "MCP001": ("DirectShellInvocation", "Direct raw shell invocation increases command-injection risk."),
    "MCP002": ("UnpinnedPackageExecution", "Unpinned package execution via npx or uvx."),
    "MCP003": ("HardcodedSecret", "Possible hardcoded API token or secret in MCP server config."),
    "MCP004": ("OverlyBroadFilesystemMount", "Overly broad filesystem path exposed to MCP server."),
    "MCP005": ("InsecureTransportOrTLS", "Unencrypted remote HTTP URL or disabled TLS certificate verification."),
    "MCP006": ("SuspiciousPromptOverride", "Suspicious prompt-injection or instruction-override phrase in server config."),
    "MCP007": ("PrivilegedExecution", "Privileged or root-level command execution in MCP server config."),
    "MCP008": ("UnsafeAgentSkillMarkdown", "Unsafe shell pipe, credential reference, or prompt override in SKILL.md."),
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    server: str
    message: str
