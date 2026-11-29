"""Tests for hooks/block_secret_access.py, run as a subprocess the way Claude Code runs it."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import ROOT

HOOK = ROOT / "hooks" / "block_secret_access.py"
INPUTS = sorted((ROOT / "tests" / "hook_inputs").glob("*.json"))


def run_hook(payload: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(HOOK)], input=payload, capture_output=True, text=True, timeout=10, check=False)


def load_module():
    spec = importlib.util.spec_from_file_location("block_secret_access", HOOK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("path", INPUTS, ids=[p.stem for p in INPUTS])
def test_recorded_input(path: Path):
    proc = run_hook(path.read_text())
    assert proc.returncode == 0, proc.stderr
    if path.stem.startswith("deny_"):
        out = json.loads(proc.stdout)["hookSpecificOutput"]
        assert out["hookEventName"] == "PreToolUse"
        assert out["permissionDecision"] == "deny"
        assert "ask IT for an exception" in out["permissionDecisionReason"]
    else:
        assert proc.stdout == "", "allowed calls must print nothing so the normal permission flow decides"


def test_there_are_recorded_inputs_for_both_outcomes():
    stems = [p.stem for p in INPUTS]
    assert sum(s.startswith("deny_") for s in stems) >= 10
    assert sum(s.startswith("allow_") for s in stems) >= 5


@pytest.mark.parametrize("payload", ["", "not json", "[]", '{"tool_input": {}}', '{"tool_name": "Bash", "tool_input": "cat .env"}'])
def test_unreadable_input_fails_closed(payload: str):
    proc = run_hook(payload)
    assert proc.returncode == 2
    assert "blocking" in proc.stderr


def test_unknown_tool_is_left_to_the_permission_flow():
    proc = run_hook(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "WebSearch", "tool_input": {"query": ".env"}}))
    assert proc.returncode == 0 and proc.stdout == ""


def test_reason_never_contains_file_contents(tmp_path):
    secret_file = tmp_path / ".env"
    secret_file.write_text("FAKE_VALUE=do-not-print-this-for-tests\n")
    proc = run_hook(json.dumps({"tool_name": "Read", "tool_input": {"file_path": str(secret_file)}}))
    assert "do-not-print-this" not in proc.stdout + proc.stderr


# The hook is a seatbelt. These tests pin down bypasses it does NOT catch, so the
# limits in hooks/README.md stay honest. If one starts failing, update the README.
KNOWN_BYPASSES = [
    "cat .e*v",
    "f=.en; cat ${f}v",
    "python3 read_config.py",
    "cat $(printf '\\x2eenv')",
    "base64 -d <<< LmVudg== | xargs cat",
    "cp -r ~/.s* /tmp/x",
]


@pytest.mark.parametrize("command", KNOWN_BYPASSES)
def test_known_bypass_is_not_caught(command: str):
    module = load_module()
    assert module.check_command(command) is None


def test_quote_splitting_is_resolved_like_the_shell():
    module = load_module()
    assert module.check_command("cat .en''v") is not None
    assert module.check_command('cat ".env"') is not None
