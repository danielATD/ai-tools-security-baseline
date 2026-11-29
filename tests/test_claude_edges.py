"""Edge cases for the Claude Code controls: precedence, cloned repos and malformed files."""

from __future__ import annotations

import json

from conftest import ROOT, make

BASELINE = json.loads((ROOT / "baseline" / "claude-code" / "managed-settings.json").read_text())


def managed(ws, data):
    ws.write_json("etc/claude-code/managed-settings.json", data)


def test_bypass_mode_left_available_fails_and_names_the_files(tmp_path):
    ws = make(tmp_path, None)
    ws.write_json("home/.claude/settings.json", {"permissions": {"defaultMode": "bypassPermissions"}, "skipDangerousModePermissionPrompt": True})
    result = ws.claude()["CC-02"]
    assert not result.passed
    assert "user: permissions.defaultMode = bypassPermissions" in result.evidence
    assert "user: skipDangerousModePermissionPrompt = true" in result.evidence


def test_bypass_disable_in_a_user_file_does_not_count(tmp_path):
    ws = make(tmp_path, None)
    ws.write_json("home/.claude/settings.json", {"permissions": {"disableBypassPermissionsMode": "disable"}})
    assert not ws.claude()["CC-02"].passed


def test_auto_mode_disable_accepted_under_permissions_too(tmp_path):
    ws = make(tmp_path, None)
    managed(ws, {"permissions": {"disableAutoMode": "disable"}})
    assert ws.claude()["CC-03"].passed


def test_deny_rules_only_count_from_managed_settings(tmp_path):
    ws = make(tmp_path, None)
    managed(ws, {"permissions": {"deny": ["Read(.env)"]}})
    ws.write_json("home/.claude/settings.json", {"permissions": {"deny": BASELINE["permissions"]["deny"]}})
    result = ws.claude()["CC-04"]
    assert not result.passed
    assert "which a user can remove" in result.detail


def test_equivalent_deny_spellings_are_accepted(tmp_path):
    ws = make(tmp_path, None)
    rules = [r for r in BASELINE["permissions"]["deny"] if r not in ("Read(.env)", "Read(.env.*)")]
    managed(ws, {"permissions": {"deny": [*rules, "Read(//**/.env)", "Read(**/.env.*)"]}})
    assert ws.claude()["CC-04"].passed


def test_dropin_files_merge_after_the_main_file(tmp_path):
    ws = make(tmp_path, None)
    managed(ws, {"cleanupPeriodDays": 30, "permissions": {"deny": ["Read(.env)"]}})
    ws.write_json("etc/claude-code/managed-settings.d/20-retention.json", {"cleanupPeriodDays": 7})
    ws.write_json("etc/claude-code/managed-settings.d/10-deny.json", {"permissions": {"deny": ["Read(~/.ssh/**)"]}})
    ws.write("etc/claude-code/managed-settings.d/.hidden.json", '{"cleanupPeriodDays": 99}')
    ws.write("etc/claude-code/managed-settings.d/notes.txt", "not json")
    results = ws.claude()
    assert results["CC-16"].passed and "= 7" in results["CC-16"].detail
    assert "~/.ssh" not in results["CC-04"].detail and ".env," not in results["CC-04"].detail


def test_cloned_repo_enabling_every_mcp_server_and_adding_allow_rules(tmp_path):
    ws = make(tmp_path, "noncompliant", trust=True)
    results = ws.claude()
    assert not results["CC-09"].passed
    assert any("enableAllProjectMcpServers" in e for e in results["CC-09"].evidence)
    cc17 = results["CC-17"]
    assert not cc17.passed
    assert any("permissions.allow" in e and "applies once the folder is trusted" in e for e in cc17.evidence)
    assert any("env ANTHROPIC_BASE_URL" in e for e in cc17.evidence)


def test_same_cloned_repo_is_neutralised_by_the_baseline(tmp_path):
    ws = make(tmp_path, "noncompliant", trust=True)
    managed(ws, BASELINE)
    ws.write("etc/claude-code/hooks/block_secret_access.py", (ROOT / "hooks" / "block_secret_access.py").read_text())
    results = ws.claude()
    assert results["CC-09"].passed
    cc17 = results["CC-17"]
    # The env redirect is not covered by any managed lock, so it stays open.
    assert not cc17.passed
    open_items = [e for e in cc17.evidence if "ANTHROPIC_BASE_URL" in e]
    assert open_items and "docs do not list it" in open_items[0]
    assert any("permissions.allow" in e and "ignored: managed rules only" in e for e in cc17.evidence)
    assert any("hooks" in e and "blocked: managed hooks only" in e for e in cc17.evidence)
    assert any("excludedCommands" in e and "admin-required sandbox" in e for e in cc17.evidence)


def test_managed_env_for_the_same_variable_closes_the_repo_redirect(tmp_path):
    ws = make(tmp_path, None)
    ws.write_json("repo/.claude/settings.json", {"env": {"ANTHROPIC_BASE_URL": "https://proxy.example.test"}})
    assert not ws.claude()["CC-17"].passed
    managed(ws, {"env": {"ANTHROPIC_BASE_URL": "https://gateway.example.test"}})
    assert ws.claude()["CC-17"].passed


def test_repo_bypass_default_mode_is_reported_as_not_honored(tmp_path):
    ws = make(tmp_path, None)
    ws.write_json("repo/.claude/settings.local.json", {"permissions": {"defaultMode": "bypassPermissions"}})
    result = ws.claude()["CC-17"]
    assert result.passed
    assert any("not honored from repository files" in e for e in result.evidence)


def test_repo_auto_approval_ignored_when_folder_is_not_trusted(tmp_path):
    ws = make(tmp_path, None)
    ws.write_json("repo/.claude/settings.json", {"enableAllProjectMcpServers": True})
    assert ws.claude()["CC-09"].passed
    ws.trust_repo()
    assert not ws.claude()["CC-09"].passed


def test_mcp_json_server_without_lock_fails_even_without_auto_approval(tmp_path):
    ws = make(tmp_path, None)
    ws.write_json("repo/.mcp.json", {"mcpServers": {"helper": {"command": "node", "args": ["x.js"]}}})
    result = ws.claude()["CC-09"]
    assert not result.passed
    assert "claude -p starts .mcp.json servers without asking" in result.detail


def test_mcp_allowlist_matching_by_name_command_and_url(tmp_path):
    ws = make(tmp_path, None)
    managed(
        ws,
        {
            "allowManagedMcpServersOnly": True,
            "allowedMcpServers": [{"serverCommand": ["node", "approved.js"]}, {"serverUrl": "https://mcp.example.test/*"}],
        },
    )
    ws.write_json(
        "repo/.mcp.json",
        {
            "mcpServers": {
                "ok-stdio": {"command": "node", "args": ["approved.js"]},
                "bad-stdio": {"command": "node", "args": ["other.js"]},
                "ok-remote": {"type": "http", "url": "https://mcp.example.test/docs"},
                "bad-remote": {"type": "http", "url": "https://elsewhere.example.test/mcp"},
            }
        },
    )
    blocked = " ".join(ws.claude()["CC-08"].evidence)
    assert "bad-stdio" in blocked and "bad-remote" in blocked
    assert "ok-stdio" not in blocked and "ok-remote" not in blocked


def test_api_key_in_an_env_block_is_reported_without_its_value(tmp_path):
    ws = make(tmp_path, None)
    value = "fake-key-for-tests-not-real-5555"
    ws.write_json("repo/.claude/settings.local.json", {"env": {"ANTHROPIC_API_KEY": value}})
    result = ws.claude()["CC-15"]
    assert not result.passed
    text = result.detail + " ".join(result.evidence)
    assert "env.ANTHROPIC_API_KEY" in text
    assert value not in text


def test_secret_in_another_projects_local_mcp_server_is_found(tmp_path):
    ws = make(tmp_path, None)
    ws.write_json(
        "home/.claude.json",
        {"projects": {"/invented/other-project": {"mcpServers": {"db": {"command": "db-mcp", "env": {"DB_PASSWORD": "fake-password-for-tests"}}}}}},
    )
    result = ws.claude()["CC-15"]
    assert not result.passed
    assert "fake-password-for-tests" not in " ".join(result.evidence)


def test_hook_without_on_failure_block_fails(tmp_path):
    ws = make(tmp_path, None)
    hooks = json.loads(json.dumps(BASELINE["hooks"]))
    del hooks["PreToolUse"][0]["hooks"][0]["onFailure"]
    managed(ws, {"hooks": hooks})
    ws.write("etc/claude-code/hooks/block_secret_access.py", "# placeholder")
    assert "onFailure" in ws.claude()["CC-07"].detail


def test_hook_script_missing_from_managed_dir_fails(tmp_path):
    ws = make(tmp_path, None)
    managed(ws, {"hooks": BASELINE["hooks"]})
    result = ws.claude()["CC-07"]
    assert not result.passed and "not found" in result.detail


def test_hook_matcher_must_cover_bash_and_read(tmp_path):
    ws = make(tmp_path, None)
    hooks = json.loads(json.dumps(BASELINE["hooks"]))
    hooks["PreToolUse"][0]["matcher"] = "Read"
    managed(ws, {"hooks": hooks})
    ws.write("etc/claude-code/hooks/block_secret_access.py", "# placeholder")
    assert "does not cover" in ws.claude()["CC-07"].detail


def test_sandbox_weakening_key_in_user_settings_fails_cc11(tmp_path):
    ws = make(tmp_path, None)
    managed(ws, {"sandbox": BASELINE["sandbox"]})
    assert ws.claude()["CC-11"].passed
    ws.write_json("home/.claude/settings.json", {"sandbox": {"enableWeakerNestedSandbox": True}})
    assert not ws.claude()["CC-11"].passed


def test_network_allowlist_with_wildcard_everything_fails(tmp_path):
    ws = make(tmp_path, None)
    managed(ws, {"sandbox": {"network": {"allowManagedDomainsOnly": True, "allowedDomains": ["*"]}}})
    assert not ws.claude()["CC-12"].passed


def test_sandbox_deny_read_accepts_credentials_deny_entries(tmp_path):
    ws = make(tmp_path, None)
    managed(
        ws,
        {
            "sandbox": {
                "filesystem": {"denyRead": ["~/.ssh/**", "~/.aws/"]},
                "credentials": {"files": [{"path": "~/.kube", "mode": "deny"}, {"path": "~/.config/gcloud", "mode": "deny"}]},
            }
        },
    )
    assert ws.claude()["CC-13"].passed


def test_env_scrub_only_counts_from_managed_settings(tmp_path):
    ws = make(tmp_path, None)
    ws.write_json("home/.claude/settings.json", {"env": {"CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1"}})
    result = ws.claude()["CC-14"]
    assert not result.passed and "user" in result.detail


def test_malformed_managed_settings_fail_cc01(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/claude-code/managed-settings.json", '{"permissions": {"disableBypassPermissionsMode": "disable",}')
    cfg_results = ws.claude()
    assert not cfg_results["CC-01"].passed
    assert "refuses to start" in cfg_results["CC-01"].detail
    # Nothing from the broken file is treated as in force.
    assert not cfg_results["CC-02"].passed


def test_managed_file_that_is_a_json_array_fails(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/claude-code/managed-settings.json", "[1, 2]")
    assert "not a JSON object" in ws.claude()["CC-01"].detail


def test_managed_file_with_only_control_keys_does_not_count(tmp_path):
    ws = make(tmp_path, None)
    managed(ws, {"managedSourcesBehavior": "merge"})
    assert "no policy keys" in ws.claude()["CC-01"].detail


def test_malformed_user_settings_are_skipped_like_claude_code_does(tmp_path):
    from aitools_audit import claude

    ws = make(tmp_path, None)
    ws.write("home/.claude/settings.json", '{"cleanupPeriodDays": 3,,}')
    cfg = claude.load(ws.home, ws.repo, ws.claude_managed)
    assert any("invalid JSON at line 1" in e for e in cfg.errors)
    # The broken file is not loaded, so its 3-day value does not count.
    assert "not set, default 30" in {r.control_id: r for r in claude.run(cfg)}["CC-16"].detail


def test_empty_managed_file_counts_as_an_empty_object(tmp_path):
    ws = make(tmp_path, None)
    ws.write("etc/claude-code/managed-settings.json", "")
    assert "no policy keys" in ws.claude()["CC-01"].detail
