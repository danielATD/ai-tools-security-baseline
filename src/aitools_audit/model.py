"""Result types shared by the Claude Code and Codex checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        return cls[value.upper()]


@dataclass
class Result:
    control_id: str
    tool: str
    title: str
    severity: Severity
    passed: bool
    detail: str
    evidence: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        return "PASS" if self.passed else "FAIL"

    def to_dict(self) -> dict:
        return {
            "id": self.control_id,
            "tool": self.tool,
            "title": self.title,
            "severity": self.severity.label,
            "status": self.status,
            "detail": self.detail,
            "evidence": list(self.evidence),
        }


@dataclass
class Audit:
    results: list[Result]
    sources: list[str]
    errors: list[str]
    notes: list[str]

    def failing(self, threshold: Severity | None) -> list[Result]:
        if threshold is None:
            return []
        return [r for r in self.results if not r.passed and r.severity >= threshold]
