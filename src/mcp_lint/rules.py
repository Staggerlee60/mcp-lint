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

@dataclass
class Finding:
    rule_id: str
    severity: str
    server: str
    message: str
