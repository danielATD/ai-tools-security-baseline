"""Every control passes on the compliant workstation and fails on the non-compliant one."""

from __future__ import annotations

from aitools_audit import claude, codex

ALL_IDS = [f"CC-{i:02d}" for i in range(1, len(claude.CHECKS) + 1)] + [f"CX-{i:02d}" for i in range(1, len(codex.CHECKS) + 1)]


def test_control_ids_are_unique_and_complete(compliant):
    results = compliant.results()
    assert sorted(results) == sorted(ALL_IDS)


def test_compliant_workstation_passes_every_control(compliant):
    failed = {cid: r.detail for cid, r in compliant.results().items() if not r.passed}
    assert failed == {}


def test_noncompliant_workstation_fails_every_control(noncompliant):
    passed = {cid: r.detail for cid, r in noncompliant.results().items() if r.passed}
    assert passed == {}


def test_managed_settings_override_user_settings(compliant):
    # The user file asks for 60 days of transcripts; the managed file says 14.
    result = compliant.claude()["CC-16"]
    assert result.passed
    assert "managed cleanupPeriodDays = 14" in result.detail


def test_user_allow_rules_are_reported_but_ignored_under_the_lock(compliant):
    assert compliant.claude()["CC-05"].passed


def test_user_mcp_server_is_listed_as_blocked_by_the_empty_allowlist(compliant):
    result = compliant.claude()["CC-08"]
    assert result.passed
    assert any("team-docs" in item for item in result.evidence)
    cx = compliant.codex()["CX-09"]
    assert any("team-docs" in item for item in cx.evidence)
