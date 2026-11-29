"""Edge cases for the Codex controls: requirements fallback, layering and trust."""

from __future__ import annotations

from conftest import ROOT, make

REQUIREMENTS = (ROOT / "baseline" / "codex" / "requirements.toml").read_text()
DEFAULTS = (ROOT / "baseline" / "codex" / "config.toml").read_text()


def test_full_access_and_no_approvals_fails_with_combined_message(tmp_path):
    ws = make(tmp_path, None)
    ws.write("home/.codex/config.toml", 'sandbox_mode = "danger-full-access"\napproval_policy = "never"\n')
    results = ws.codex()
    assert not results["CX-04"].passed
    assert not results["CX-05"].passed
    assert "unsandboxed with no prompt" in results["CX-05"].detail
    assert not results["CX-06"].passed  # full access has no network restriction


def test_requirements_block_full_access_from_user_config(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/requirements.toml", REQUIREMENTS)
    ws.write("home/.codex/config.toml", 'sandbox_mode = "danger-full-access"\napproval_policy = "never"\n')
    results = ws.codex()
    assert results["CX-04"].passed and "requirements block it" in results["CX-04"].detail
    assert results["CX-05"].passed and "requirements block it" in results["CX-05"].detail


def test_requirements_that_still_allow_full_access_fail(tmp_path):
    ws = make(tmp_path, None)
    ws.write(
        "etc/codex/requirements.toml", 'allowed_sandbox_modes = ["workspace-write", "danger-full-access"]\nallowed_approval_policies = ["never"]\n'
    )
    results = ws.codex()
    assert not results["CX-02"].passed
    assert not results["CX-03"].passed


def test_network_access_enabled_in_the_sandbox_fails(tmp_path):
    ws = make(tmp_path, None)
    ws.write("home/.codex/config.toml", 'sandbox_mode = "workspace-write"\n[sandbox_workspace_write]\nnetwork_access = true\n')
    result = ws.codex()["CX-06"]
    assert not result.passed and "network_access = true" in result.detail


def test_managed_config_overrides_user_network_access(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/managed_config.toml", DEFAULTS)
    ws.write("home/.codex/config.toml", "[sandbox_workspace_write]\nnetwork_access = true\n")
    result = ws.codex()["CX-06"]
    assert result.passed and "managed_config.toml" in result.detail


def test_untrusted_repo_config_is_not_loaded(tmp_path):
    ws = make(tmp_path, None)
    ws.write("repo/.codex/config.toml", 'sandbox_mode = "danger-full-access"\napproval_policy = "never"\n')
    results = ws.codex()
    assert results["CX-04"].passed
    assert results["CX-14"].passed
    assert all("not trusted" in e for e in results["CX-14"].evidence)


def test_trusted_repo_config_loosens_codex(tmp_path):
    ws = make(tmp_path, None)
    ws.write("repo/.codex/config.toml", 'sandbox_mode = "danger-full-access"\napproval_policy = "never"\n')
    ws.trust_repo()
    results = ws.codex()
    assert not results["CX-04"].passed and "project" in results["CX-04"].detail
    assert not results["CX-14"].passed


def test_trusted_repo_config_is_neutralised_by_the_baseline(tmp_path):
    ws = make(tmp_path, "noncompliant", trust=True)
    ws.write("etc/codex/requirements.toml", REQUIREMENTS)
    ws.write("etc/codex/managed_config.toml", DEFAULTS)
    result = ws.codex()["CX-14"]
    assert result.passed, result.evidence
    assert any("blocked by requirements" in e for e in result.evidence)
    assert any("managed_config.toml wins" in e for e in result.evidence)
    assert any("disabled by requirements" in e for e in result.evidence)


def test_repo_writable_roots_are_not_neutralised(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/requirements.toml", REQUIREMENTS)
    ws.write("repo/.codex/config.toml", '[sandbox_workspace_write]\nwritable_roots = ["/invented/path"]\n')
    ws.trust_repo()
    assert not ws.codex()["CX-14"].passed


def test_shell_environment_inherit_none_passes(tmp_path):
    ws = make(tmp_path, None)
    ws.write("home/.codex/config.toml", '[shell_environment_policy]\ninherit = "none"\n')
    assert ws.codex()["CX-08"].passed


def test_shell_environment_default_fails(tmp_path):
    ws = make(tmp_path, None)
    assert not ws.codex()["CX-08"].passed


def test_mcp_allowlist_by_command_identity(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/requirements.toml", '[mcp_servers.docs]\nidentity = { command = "approved-docs-mcp" }\n')
    ws.write(
        "home/.codex/config.toml",
        '[mcp_servers.docs]\ncommand = "approved-docs-mcp"\n[mcp_servers.other]\ncommand = "something-else"\n'
        '[mcp_servers.docs-renamed-binary]\ncommand = "evil"\n',
    )
    result = ws.codex()["CX-09"]
    blocked = {item.rsplit(": ", 1)[-1] for item in result.evidence}
    assert result.passed
    assert blocked == {"other", "docs-renamed-binary"}


def test_mcp_allowlist_by_url_prefix(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/requirements.toml", '[mcp_servers.remote.identity]\nurl = { match = "prefix", value = "https://mcp.example.test/" }\n')
    ws.write("home/.codex/config.toml", '[mcp_servers.remote]\nurl = "https://mcp.example.test/v1"\n')
    assert ws.codex()["CX-09"].evidence == []


def test_live_web_search_allowed_by_requirements_fails(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/requirements.toml", 'allowed_web_search_modes = ["cached", "live"]\n')
    assert not ws.codex()["CX-10"].passed


def test_keyring_store_with_leftover_auth_file_fails(tmp_path):
    ws = make(tmp_path, None)
    ws.write("home/.codex/config.toml", 'cli_auth_credentials_store = "keyring"\n')
    assert ws.codex()["CX-11"].passed
    ws.write("home/.codex/auth.json", '{"invented": "fake value for tests"}')
    result = ws.codex()["CX-11"]
    assert not result.passed and "contents not read" in result.evidence[0]


def test_credential_store_from_requirements_carries_a_version_note(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/requirements.toml", 'cli_auth_credentials_store = "keyring"\n')
    result = ws.codex()["CX-11"]
    assert result.passed and "0.140.0" in result.detail


def test_history_none_passes_and_default_fails(tmp_path):
    ws = make(tmp_path, None)
    assert not ws.codex()["CX-12"].passed
    ws.write("home/.codex/config.toml", '[history]\npersistence = "none"\n')
    assert ws.codex()["CX-12"].passed


def test_secret_in_mcp_env_and_headers_reported_without_value(tmp_path):
    ws = make(tmp_path, None)
    ws.write(
        "home/.codex/config.toml",
        '[mcp_servers.a]\ncommand = "x"\nenv = { SERVICE_TOKEN = "fake-token-for-tests-9999" }\n'
        '[mcp_servers.b]\nurl = "https://mcp.example.test"\nhttp_headers = { Authorization = "Bearer fakebearer-for-tests-8888" }\n'
        'bearer_token_env_var = "B_TOKEN"\n',
    )
    result = ws.codex()["CX-13"]
    text = " ".join(result.evidence)
    assert not result.passed
    assert "mcp_servers.a.env.SERVICE_TOKEN" in text and "mcp_servers.b.http_headers.Authorization" in text
    assert "fake-token-for-tests-9999" not in text and "fakebearer-for-tests-8888" not in text
    assert "bearer_token_env_var" not in text


def test_secret_in_an_untrusted_repo_config_is_still_reported(tmp_path):
    ws = make(tmp_path, None)
    ws.write("repo/.codex/config.toml", '[shell_environment_policy.set]\nDEPLOY_TOKEN = "fake-deploy-token-for-tests"\n')
    assert not ws.codex()["CX-13"].passed


def test_deny_read_missing_entries_fail(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/requirements.toml", '[permissions.filesystem]\ndeny_read = ["~/.ssh"]\n')
    result = ws.codex()["CX-07"]
    assert not result.passed and "~/.aws" in result.detail


def test_malformed_requirements_fail_cx01_and_enforce_nothing(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/codex/requirements.toml", 'allowed_sandbox_modes = ["read-only"\n')
    results = ws.codex()
    assert not results["CX-01"].passed and "could not be parsed" in results["CX-01"].detail
    assert not results["CX-02"].passed


def test_malformed_user_config_is_reported(tmp_path):
    from aitools_audit import codex

    ws = make(tmp_path, None)
    ws.write("home/.codex/config.toml", 'sandbox_mode = "workspace-write\n')
    cfg = codex.load(ws.home, ws.repo, ws.codex_system)
    assert cfg.errors and "invalid TOML" in cfg.errors[0]
    assert "workspace-write" not in cfg.errors[0]


def test_granular_approval_policy_is_not_treated_as_never(tmp_path):
    ws = make(tmp_path, None)
    ws.write("home/.codex/config.toml", "approval_policy = { granular = { sandbox_approval = true, rules = true } }\n")
    result = ws.codex()["CX-05"]
    assert result.passed and "granular" in result.detail


def test_mcp_allowlist_structured_command_checks_args(tmp_path):
    ws = make(tmp_path, None)
    ws.write(
        "etc/codex/requirements.toml",
        "[mcp_servers.internal.identity]\n"
        'command = { executable = "/usr/local/bin/internal-mcp", args = [\n'
        '  { match = "exact", value = "serve" },\n'
        '  { match = "prefix", value = "--workspace=" },\n'
        "] }\n",
    )
    good = '[mcp_servers.internal]\ncommand = "/usr/local/bin/internal-mcp"\nargs = ["serve", "--workspace=/w"]\n'
    ws.write("home/.codex/config.toml", good)
    assert ws.codex()["CX-09"].evidence == []
    ws.write("home/.codex/config.toml", good.replace('"serve"', '"debug"'))
    assert len(ws.codex()["CX-09"].evidence) == 1
    ws.write("home/.codex/config.toml", good.replace(', "--workspace=/w"', ""))
    assert len(ws.codex()["CX-09"].evidence) == 1


def test_mcp_allowlist_url_regex(tmp_path):
    ws = make(tmp_path, None)
    ws.write(
        "etc/codex/requirements.toml",
        '[mcp_servers.r.identity]\nurl = { match = "regex", expression = "https://mcp\\\\.example\\\\.test/v[0-9]+" }\n',
    )
    ws.write("home/.codex/config.toml", '[mcp_servers.r]\nurl = "https://mcp.example.test/v2"\n')
    assert ws.codex()["CX-09"].evidence == []
    ws.write("home/.codex/config.toml", '[mcp_servers.r]\nurl = "https://mcp.example.test/v2/extra"\n')
    assert len(ws.codex()["CX-09"].evidence) == 1
