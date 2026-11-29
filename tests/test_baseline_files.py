"""The shipped baseline files are valid and the fixtures use exact copies of them."""

from __future__ import annotations

import json
import tomllib

import jsonschema
import pytest

from conftest import FIXTURES, ROOT

BASELINE = ROOT / "baseline"
SCHEMA = ROOT / "tests" / "data" / "claude-code-settings.schema.json"


def test_managed_settings_validate_against_the_published_schema():
    schema = json.loads(SCHEMA.read_text())
    data = json.loads((BASELINE / "claude-code" / "managed-settings.json").read_text())
    errors = sorted(jsonschema.Draft7Validator(schema).iter_errors(data), key=str)
    assert errors == []


def test_the_schema_check_is_not_a_no_op():
    schema = json.loads(SCHEMA.read_text())
    bad = {"cleanupPeriodDays": 0, "permissions": {"defaultMode": "everything"}}
    assert len(list(jsonschema.Draft7Validator(schema).iter_errors(bad))) == 2


def test_codex_files_parse_and_hold_the_expected_keys():
    req = tomllib.loads((BASELINE / "codex" / "requirements.toml").read_text())
    assert "danger-full-access" not in req["allowed_sandbox_modes"]
    assert "never" not in req["allowed_approval_policies"]
    assert req["mcp_servers"] == {}
    cfg = tomllib.loads((BASELINE / "codex" / "config.toml").read_text())
    assert cfg["sandbox_workspace_write"]["network_access"] is False
    assert cfg["shell_environment_policy"]["ignore_default_excludes"] is False


@pytest.mark.parametrize(
    "fixture,source",
    [
        ("compliant/etc/claude-code/managed-settings.json", "baseline/claude-code/managed-settings.json"),
        ("compliant/etc/claude-code/hooks/block_secret_access.py", "hooks/block_secret_access.py"),
        ("compliant/etc/codex/requirements.toml", "baseline/codex/requirements.toml"),
        ("compliant/etc/codex/managed_config.toml", "baseline/codex/config.toml"),
    ],
)
def test_compliant_fixture_uses_the_real_baseline(fixture, source):
    assert (FIXTURES / fixture).read_bytes() == (ROOT / source).read_bytes()


def test_hook_path_in_managed_settings_matches_the_documented_linux_dir():
    data = json.loads((BASELINE / "claude-code" / "managed-settings.json").read_text())
    handler = data["hooks"]["PreToolUse"][0]["hooks"][0]
    assert handler["args"] == ["/etc/claude-code/hooks/block_secret_access.py"]
    assert handler["onFailure"] == "block"


def test_codex_config_validates_against_the_published_schema():
    schema = json.loads((ROOT / "tests" / "data" / "codex-config.schema.json").read_text())
    data = tomllib.loads((BASELINE / "codex" / "config.toml").read_text())
    assert list(jsonschema.Draft7Validator(schema).iter_errors(data)) == []
    bad = {"sandbox_mode": "everything", "not_a_codex_key": 1}
    assert len(list(jsonschema.Draft7Validator(schema).iter_errors(bad))) == 2
