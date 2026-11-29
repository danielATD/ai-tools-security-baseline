"""Command line behaviour: formats, exit codes, no secret output, no writes, no network."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys

import pytest

from aitools_audit import cli
from conftest import FIXTURES, ROOT

FAKE_VALUES = [
    "fake-key-for-tests-not-real-0000",
    "fake-token-for-tests-not-real-1111",
    "fake-key-for-tests-not-real-2222",
]


def args_for(ws) -> list[str]:
    return [
        "--home", str(ws.home),
        "--repo", str(ws.repo),
        "--claude-managed-dir", str(ws.claude_managed),
        "--codex-system-dir", str(ws.codex_system),
    ]  # fmt: skip


def test_compliant_exits_zero(compliant, capsys):
    assert cli.main(args_for(compliant)) == 0
    assert "31 of 31 controls pass" in capsys.readouterr().out


def test_noncompliant_exits_one(noncompliant, capsys):
    assert cli.main(args_for(noncompliant)) == 1


def test_fail_on_threshold_changes_the_exit_code(tmp_path, compliant):
    # Break only a low-severity control (transcript retention).
    path = compliant.claude_managed / "managed-settings.json"
    data = json.loads(path.read_text())
    data["cleanupPeriodDays"] = 30
    path.write_text(json.dumps(data))
    assert cli.main([*args_for(compliant), "--fail-on", "high"]) == 0
    assert cli.main([*args_for(compliant), "--fail-on", "low"]) == 1
    assert cli.main([*args_for(compliant), "--fail-on", "none"]) == 0


def test_json_format(noncompliant, capsys):
    cli.main([*args_for(noncompliant), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["controls"] == 31
    assert payload["summary"]["passed"] == 0
    assert {r["status"] for r in payload["results"]} == {"FAIL"}
    assert "CX-04" in payload["summary"]["failing_at_threshold"]


def test_oneline_format_is_one_line(noncompliant, compliant, capsys):
    cli.main([*args_for(noncompliant), "--format", "oneline"])
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and out.startswith("FAIL ")
    cli.main([*args_for(compliant), "--format", "oneline"])
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and out.startswith("PASS ")


def test_tool_filter(compliant, capsys):
    cli.main([*args_for(compliant), "--tool", "codex", "--format", "json"])
    ids = [r["id"] for r in json.loads(capsys.readouterr().out)["results"]]
    assert ids and all(i.startswith("CX-") for i in ids)


@pytest.mark.parametrize("fmt", ["table", "json", "oneline"])
def test_no_secret_value_is_ever_printed(noncompliant, capsys, fmt):
    cli.main([*args_for(noncompliant), "--format", fmt, "--verbose"])
    out = capsys.readouterr().out
    for value in FAKE_VALUES:
        assert value not in out


def test_the_audit_writes_nothing(noncompliant):
    def snapshot():
        out = {}
        for dirpath, _, files in os.walk(noncompliant.root):
            for name in files:
                p = os.path.join(dirpath, name)
                st = os.stat(p)
                out[p] = (st.st_size, st.st_mtime_ns)
        return out

    before = snapshot()
    cli.main(args_for(noncompliant))
    assert snapshot() == before


def test_the_audit_opens_no_sockets(noncompliant, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("the auditor tried to open a network socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    cli.main(args_for(noncompliant))


def test_bad_arguments_exit_two():
    assert cli.main(["--format", "xml"]) == 2


def test_module_entry_point_and_console_script_run():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    fixture = FIXTURES / "noncompliant"
    base = [
        "--home",
        str(fixture / "home"),
        "--repo",
        str(fixture / "repo"),
        "--claude-managed-dir",
        str(fixture / "none"),
        "--codex-system-dir",
        str(fixture / "none"),
    ]
    proc = subprocess.run([sys.executable, "-m", "aitools_audit", *base, "--format", "oneline"], capture_output=True, text=True, env=env, check=False)
    assert proc.returncode == 1 and proc.stdout.startswith("FAIL")
    proc = subprocess.run([sys.executable, "-m", "aitools_audit", "--version"], capture_output=True, text=True, env=env, check=False)
    assert proc.returncode == 0 and "aitools-audit" in proc.stdout
