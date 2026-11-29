"""Secret detection. Token-shaped test values are built at runtime so no
string in this repository looks like a real credential to a scanner."""

from __future__ import annotations

import pytest

from aitools_audit import secrets


def fake(prefix: str, body: str = "x", n: int = 36) -> str:
    return prefix + body * n


@pytest.mark.parametrize(
    "value,label",
    [
        (fake("sk-" + "ant-", "a", 30), "Anthropic"),
        (fake("sk-" + "proj-", "b", 30), "OpenAI-style"),
        (fake("gh" + "p_", "c", 36), "GitHub"),
        ("AK" + "IA" + "Z" * 16, "AWS"),
        (fake("xo" + "xb-", "d", 20), "Slack"),
        ("-----BEGIN " + "OPENSSH PRIVATE" + " KEY-----", "private key"),
        ("Bearer " + "e" * 24, "bearer"),
        ("postgres://user:" + "f" * 12 + "@db.example.test/app", "password"),
    ],
)
def test_value_shapes_are_found_whatever_the_key(value, label):
    reason = secrets.classify("SOME_SETTING", value)
    assert reason and label.lower() in reason.lower()


@pytest.mark.parametrize("key", ["ANTHROPIC_API_KEY", "DB_PASSWORD", "service_token", "Authorization", "CLIENT_SECRET"])
def test_secret_names_with_literal_values_are_found(key):
    assert secrets.classify(key, "fake-value-for-tests") is not None


@pytest.mark.parametrize(
    "key,value",
    [
        ("ANTHROPIC_API_KEY", "${ANTHROPIC_API_KEY}"),
        ("ANTHROPIC_API_KEY", "$ANTHROPIC_API_KEY"),
        ("Authorization", "Bearer ${TEAM_TOKEN}"),
        ("TOKEN_FILE", "/run/secrets/token-for-tests"),
        ("bearer_token_env_var", "TEAM_DOCS_TOKEN"),
        ("API_KEY", "short"),
        ("DISABLE_AUTOUPDATER", "1"),
        ("PIP_INDEX_URL", "https://pypi.example.test/simple"),
    ],
)
def test_references_paths_and_harmless_values_are_not_flagged(key, value):
    assert secrets.classify(key, value) is None


def test_scan_returns_paths_and_never_values():
    value = "fake-value-for-tests-7777"
    findings = secrets.scan({"mcpServers": {"db": {"env": {"DB_PASSWORD": value}, "args": ["--token", value]}}})
    assert [f.key_path for f in findings] == ["mcpServers.db.env.DB_PASSWORD"]
    for f in findings:
        assert value not in f.key_path and value not in f.reason
        assert not hasattr(f, "value")


def test_list_items_only_flag_value_shapes():
    token = fake("gh" + "p_", "g", 36)
    findings = secrets.scan({"args": ["--verbose", token]})
    assert [f.key_path for f in findings] == ["args[1]"]
