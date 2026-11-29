"""Output formats: table, json and oneline."""

from __future__ import annotations

import json
import textwrap

from aitools_audit import __version__
from aitools_audit.model import Audit, Severity


def render_table(audit: Audit, verbose: bool = False) -> str:
    lines = []
    header = f"{'ID':<6} {'STATUS':<6} {'SEVERITY':<8}  CONTROL"
    lines.append(header)
    lines.append("-" * 78)
    for r in audit.results:
        lines.append(f"{r.control_id:<6} {r.status:<6} {r.severity.label:<8}  {r.title}")
        if not r.passed or verbose:
            for chunk in textwrap.wrap(r.detail, width=70, break_on_hyphens=False):
                lines.append(f"{'':<24}{chunk}")
            for item in r.evidence if (verbose or not r.passed) else []:
                for i, chunk in enumerate(textwrap.wrap(item, width=68, break_on_hyphens=False)):
                    lines.append(f"{'':<24}{'- ' if i == 0 else '  '}{chunk}")
    passed = sum(r.passed for r in audit.results)
    lines.append("-" * 78)
    lines.append(f"{passed} of {len(audit.results)} controls pass")
    if audit.errors:
        lines.append("")
        lines.append("Files that could not be read (treated as not loaded):")
        lines.extend(f"  {e}" for e in audit.errors)
    if audit.notes:
        lines.append("")
        lines.extend(f"Note: {n}" for n in audit.notes)
    return "\n".join(lines)


def render_json(audit: Audit, threshold: Severity | None) -> str:
    payload = {
        "tool": "aitools-audit",
        "version": __version__,
        "fail_on": threshold.label if threshold else "none",
        "summary": {
            "controls": len(audit.results),
            "passed": sum(r.passed for r in audit.results),
            "failed": sum(not r.passed for r in audit.results),
            "failing_at_threshold": [r.control_id for r in audit.failing(threshold)],
        },
        "results": [r.to_dict() for r in audit.results],
        "sources": audit.sources,
        "errors": audit.errors,
        "notes": audit.notes,
    }
    return json.dumps(payload, indent=2)


def render_oneline(audit: Audit, threshold: Severity | None) -> str:
    """One line, meant for an MDM custom attribute or compliance script."""
    failing = audit.failing(threshold)
    all_failed = [r.control_id for r in audit.results if not r.passed]
    level = threshold.label if threshold else "none"
    if failing:
        ids = ",".join(r.control_id for r in failing)
        return f"FAIL {len(failing)} control(s) at or above {level}: {ids} (failed total {len(all_failed)}/{len(audit.results)})"
    return f"PASS no failures at or above {level} (failed total {len(all_failed)}/{len(audit.results)})"
