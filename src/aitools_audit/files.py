"""Read-only loading of JSON and TOML config files.

Errors are reported by path and parser position only. The parser messages from
json and tomllib name a line and column, not the file content, so a secret in
a broken file is not echoed.
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class Loaded:
    path: Path
    exists: bool
    data: dict[str, Any] | None
    error: str | None

    @property
    def ok(self) -> bool:
        return self.exists and self.error is None and self.data is not None


def _missing(path: Path) -> Loaded:
    return Loaded(path=path, exists=False, data=None, error=None)


def load_json(path: Path) -> Loaded:
    if not path.is_file():
        return _missing(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return Loaded(path, True, None, f"could not read ({exc.strerror or type(exc).__name__})")
    if not text.strip():
        # Claude Code treats an empty managed settings file as {}.
        return Loaded(path, True, {}, None)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return Loaded(path, True, None, f"invalid JSON at line {exc.lineno} column {exc.colno}")
    if not isinstance(data, dict):
        return Loaded(path, True, None, "top level is not a JSON object")
    return Loaded(path, True, data, None)


def load_toml(path: Path) -> Loaded:
    if not path.is_file():
        return _missing(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return Loaded(path, True, None, f"could not read ({exc.strerror or type(exc).__name__})")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        position = str(exc).rsplit("(", 1)[-1].rstrip(")") if "(" in str(exc) else "unknown position"
        return Loaded(path, True, None, f"invalid TOML ({position})")
    return Loaded(path, True, data, None)


def dig(data: dict[str, Any] | None, dotted: str, default: Any = None) -> Any:
    """Return data['a']['b'] for 'a.b', or default when any level is missing."""
    current: Any = data
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return default
        current = current[part]
    return current
