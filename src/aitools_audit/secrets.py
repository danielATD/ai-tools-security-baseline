"""Find values that look like secrets without ever returning the value.

A finding is the dotted key path and the reason. Callers print the file and
the key path, never the value.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Key names that usually hold a secret.
SECRET_NAME = re.compile(
    r"(api[_-]?key|apikey|token|secret|passw(or)?d|credential|private[_-]?key|access[_-]?key|^authorization$)",
    re.IGNORECASE,
)

# Key names that hold the *name* of a variable or a path, not the secret itself.
NAME_ONLY_KEYS = {"bearer_token_env_var", "env_key", "env_vars", "env_http_headers", "apikeyhelper"}
NAME_ONLY_SUFFIXES = ("_file", "_path", "_dir", "_helper", "_env_var", "_env", "_name", "_url")

# Value shapes that are secrets whatever the key is called.
VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}")),
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("literal bearer token", re.compile(r"^\s*bearer\s+(?!\$)[A-Za-z0-9._~+/=-]{8,}\s*$", re.IGNORECASE)),
    ("URL with an embedded password", re.compile(r"://[^/\s:@]+:(?!\$)[^/\s@]+@")),
]

REFERENCE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class Finding:
    key_path: str
    reason: str


def _name_only(key: str) -> bool:
    lowered = key.lower()
    return lowered in NAME_ONLY_KEYS or lowered.endswith(NAME_ONLY_SUFFIXES)


def classify(key: str, value: str) -> str | None:
    """Return why this key/value pair looks like a plaintext secret, or None."""
    for label, pattern in VALUE_PATTERNS:
        if pattern.search(value):
            return f"value looks like a {label}"
    if _name_only(key):
        return None
    stripped = value.strip()
    if len(stripped) < 8 or REFERENCE.search(stripped):
        return None
    if SECRET_NAME.search(key):
        return "key name suggests a secret and the value is a literal, not a variable reference"
    return None


def scan(data: Any, prefix: str = "") -> list[Finding]:
    """Walk dicts and lists and return findings for string values."""
    findings: list[Finding] = []
    if isinstance(data, dict):
        for key, value in data.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, str):
                reason = classify(str(key), value)
                if reason:
                    findings.append(Finding(path, reason))
            elif _name_only(str(key)):
                continue
            else:
                findings.extend(scan(value, path))
    elif isinstance(data, list):
        for index, item in enumerate(data):
            path = f"{prefix}[{index}]"
            if isinstance(item, str):
                reason = classify(prefix.rsplit(".", 1)[-1], item)
                if reason and reason.startswith("value looks like"):
                    findings.append(Finding(path, reason))
            else:
                findings.extend(scan(item, path))
    return findings
