"""Shared helpers: copy a fixture workstation into tmp_path and audit it."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from pathlib import Path

import pytest

from aitools_audit import claude, codex

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


@dataclass
class Workstation:
    root: Path

    @property
    def home(self) -> Path:
        return self.root / "home"

    @property
    def repo(self) -> Path:
        return self.root / "repo"

    @property
    def claude_managed(self) -> Path:
        return self.root / "etc" / "claude-code"

    @property
    def codex_system(self) -> Path:
        return self.root / "etc" / "codex"

    def write(self, relative: str, content: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, relative: str, data: object) -> Path:
        return self.write(relative, json.dumps(data, indent=2))

    def trust_repo(self) -> None:
        """Mark the repo as trusted for both tools, the way each tool records it."""
        claude_json = self.home / ".claude.json"
        data = json.loads(claude_json.read_text()) if claude_json.exists() else {}
        data.setdefault("projects", {})[str(self.repo.resolve())] = {"hasTrustDialogAccepted": True}
        claude_json.write_text(json.dumps(data, indent=2))
        codex_config = self.home / ".codex" / "config.toml"
        codex_config.parent.mkdir(parents=True, exist_ok=True)
        with codex_config.open("a", encoding="utf-8") as fh:
            fh.write(f'\n[projects."{self.repo.resolve()}"]\ntrust_level = "trusted"\n')

    def claude(self) -> dict:
        cfg = claude.load(self.home, self.repo, self.claude_managed)
        return {r.control_id: r for r in claude.run(cfg)}

    def codex(self) -> dict:
        cfg = codex.load(self.home, self.repo, self.codex_system)
        return {r.control_id: r for r in codex.run(cfg)}

    def results(self) -> dict:
        return {**self.claude(), **self.codex()}


def make(tmp_path: Path, fixture: str | None, trust: bool = False) -> Workstation:
    root = tmp_path / (fixture or "empty")
    if fixture:
        shutil.copytree(FIXTURES / fixture, root)
    else:
        for sub in ("home", "repo", "etc/claude-code", "etc/codex"):
            (root / sub).mkdir(parents=True, exist_ok=True)
    ws = Workstation(root)
    ws.repo.mkdir(parents=True, exist_ok=True)
    if trust:
        ws.trust_repo()
    return ws


@pytest.fixture
def compliant(tmp_path: Path) -> Workstation:
    return make(tmp_path, "compliant", trust=True)


@pytest.fixture
def noncompliant(tmp_path: Path) -> Workstation:
    return make(tmp_path, "noncompliant", trust=True)


@pytest.fixture
def empty(tmp_path: Path) -> Workstation:
    return make(tmp_path, None)
