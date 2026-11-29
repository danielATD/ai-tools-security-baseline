"""Where each tool reads its configuration, per the official docs.

Claude Code: https://code.claude.com/docs/en/managed-settings.md
  macOS   /Library/Application Support/ClaudeCode/managed-settings.json
  Linux   /etc/claude-code/managed-settings.json (also WSL)
  Windows C:\\Program Files\\ClaudeCode\\managed-settings.json
  plus an optional managed-settings.d/ directory next to it.

Codex: https://learn.chatgpt.com/docs/enterprise/managed-configuration.md
  requirements.toml   /etc/codex/requirements.toml (Unix) or
                      %ProgramData%\\OpenAI\\Codex\\requirements.toml (Windows)
  managed_config.toml /etc/codex/managed_config.toml (Unix) or
                      ~/.codex/managed_config.toml (Windows)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def default_claude_managed_dir(platform: str = sys.platform) -> Path:
    if platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if platform.startswith("win"):
        return Path(r"C:\Program Files\ClaudeCode")
    return Path("/etc/claude-code")


def default_codex_system_dir(platform: str = sys.platform) -> Path:
    if platform.startswith("win"):
        program_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        return Path(program_data) / "OpenAI" / "Codex"
    return Path("/etc/codex")


def codex_managed_config_path(system_dir: Path, home: Path, platform: str = sys.platform) -> Path:
    if platform.startswith("win"):
        return home / ".codex" / "managed_config.toml"
    return system_dir / "managed_config.toml"
