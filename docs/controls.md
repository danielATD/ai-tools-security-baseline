# Controls

Every setting below comes from the official docs or the published schema,
downloaded on 2026-11-29. I checked the versions installed on my machine:
Claude Code 2.1.332 and Codex CLI 0.140.0. Newer or older versions can behave
differently; several keys below have a "requires v2.1.x or later" note in the
docs.

Doc links: the Claude Code pages are the Markdown versions under
`https://code.claude.com/docs/en/`. The Codex pages on `developers.openai.com/codex`
now point to `learn.chatgpt.com/docs`; I worked from the Markdown versions
listed in `https://developers.openai.com/codex/llms.txt`.

"How verified" means:

- **doc**: I found it in the official docs and nothing more.
- **schema**: the baseline file validates against the published JSON schema in
  a test (`tests/test_baseline_files.py`).
- **live**: I ran the real binary against a test config and saw the behaviour.
  [verification.md](verification.md) has the runs (R1 to R8 for Claude Code,
  C1 to C12 for Codex).

**About the compliance column.** It says which SOC 2 Trust Services Criteria
(2017, with the 2022 points of focus) and which ISO/IEC 27001:2022 Annex A
controls this setting could serve as evidence for. I am not an auditor. An
auditor decides what counts as evidence, and a single setting never satisfies
a whole criterion on its own.

Severity is what the auditor uses for `--fail-on`. Default is `high`.

## Claude Code

Baseline file: [`baseline/claude-code/managed-settings.json`](../baseline/claude-code/managed-settings.json).
All checks read managed settings unless the row says otherwise.

| ID | Requires | Why | Setting(s) | Auditor check | Doc | How verified | Could serve as evidence for |
| :- | :- | :- | :- | :- | :- | :- | :- |
| CC-01 (high) | A file-based managed settings file exists and parses | Nothing else applies without it | `managed-settings.json` (+ `managed-settings.d/*.json`) in the OS system dir | File exists, every file is a JSON object, at least one policy key | [managed-settings](https://code.claude.com/docs/en/managed-settings.md) | live (R2, R3: file read from `/etc/claude-code`; a broken file stops startup) | SOC 2 CC8.1; ISO 8.9, 8.1 |
| CC-02 (critical) | Bypass mode cannot be entered | Bypass runs every tool call without a prompt | `permissions.disableBypassPermissionsMode: "disable"` | Managed value equals `disable`; lists files that set `defaultMode: bypassPermissions` or `skipDangerousModePermissionPrompt` | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#permissions-disablebypasspermissionsmode) | live (R1), schema. Docs say the flag is rejected; I saw it accepted with the session in `default` mode | SOC 2 CC6.1; ISO 8.9 |
| CC-03 (medium) | Auto mode is off, sessions start in Manual | Auto mode lets a classifier approve actions instead of a person | `disableAutoMode: "disable"` | Managed `disableAutoMode` or `permissions.disableAutoMode` equals `disable` | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#disableautomode), [permission-modes](https://code.claude.com/docs/en/permission-modes.md) | doc, schema | SOC 2 CC6.1; ISO 8.9 |
| CC-04 (high) | File tools cannot read credential files | Stops `.env`, keys and cloud credentials entering the conversation | `permissions.deny` with `Read(.env)`, `Read(.env.*)`, `Read(!.env.example)`, `Read(**/*.pem)`, `Read(**/*.key)`, `Read(~/.ssh/**)`, `Read(~/.aws/**)`, `Read(~/.kube/**)`, `Read(~/.config/gcloud/**)` and others | Every required rule (or a documented equivalent spelling) is in managed `permissions.deny` | [permissions](https://code.claude.com/docs/en/permissions.md#read-and-edit) | live for `.env` and the `.env.example` carve-out (R4); the `~/` rules are doc and schema only | SOC 2 CC6.1, C1.1; ISO 5.17, 8.12 |
| CC-05 (high) | Only managed permission rules apply | A repository or user cannot add allow rules that widen access | `allowManagedPermissionRulesOnly: true` | Managed value is `true`; lists allow rules found elsewhere | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#allowmanagedpermissionrulesonly) | live, partly (R4: a `--settings` allow rule did not open `.env`; R7 shows repo allow rules are ignored until trust anyway) | SOC 2 CC6.1, CC8.1; ISO 8.9 |
| CC-06 (medium) | Only managed hooks run | Repository hooks run in `claude -p` even without trust | `allowManagedHooksOnly: true` | Managed value is `true`; lists hooks in other files | [hooks](https://code.claude.com/docs/en/hooks.md#hook-locations) | live (R7 repo hook ran without the lock, R5 and R8 it did not run with it) | SOC 2 CC8.1, CC6.8; ISO 8.19 |
| CC-07 (medium) | The secret-access hook is deployed | A second check on file and shell access, with a clear message | `hooks.PreToolUse` command hook running `block_secret_access.py`, `onFailure: "block"` | Matcher covers Bash and Read, handler names the script, `onFailure` is `block`, script exists under the managed dir | [hooks](https://code.claude.com/docs/en/hooks.md#pretooluse) | live (R5), schema | SOC 2 CC6.1, C1.1; ISO 8.12 |
| CC-08 (high) | MCP servers only from a managed allowlist | Unvetted servers run with the user's rights and can inject instructions | `allowManagedMcpServersOnly: true`, `allowedMcpServers: []` | Both set in managed; lists configured servers the list blocks | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#allowmanagedmcpserversonly), [managed-mcp](https://code.claude.com/docs/en/managed-mcp.md) | live (R7 vs R8) | SOC 2 CC6.8, CC9.2; ISO 5.19, 8.19 |
| CC-09 (medium) | Repository MCP servers cannot start without an admin decision | `.mcp.json` servers start in `claude -p` without asking | CC-08 lock, and no `enableAllProjectMcpServers: true` | Passes with the lock; without it fails if the repo has `.mcp.json` servers or any honored file auto-approves them | [mcp](https://code.claude.com/docs/en/mcp.md#project-scope) | live (R7, R8) | SOC 2 CC6.8; ISO 8.19 |
| CC-10 (medium) | Plugin sources and sideload flags locked | Plugins bring hooks, MCP servers and code | `strictKnownMarketplaces: []`, `disableSideloadFlags: true` | Managed list present and flag `true` | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#strictknownmarketplaces), [plugins/org](https://code.claude.com/docs/en/plugins/org.md) | `disableSideloadFlags` live (R2); `strictKnownMarketplaces` doc and schema only | SOC 2 CC6.8; ISO 8.19 |
| CC-11 (high) | Bash runs in the sandbox, fails closed, no unsandboxed retry | OS-level limit on what commands can touch | `sandbox.enabled: true`, `sandbox.failIfUnavailable: true`, `sandbox.allowUnsandboxedCommands: false` | All three in managed; no weakening keys in any file | [sandboxing](https://code.claude.com/docs/en/sandboxing.md#enforce-sandboxing-with-managed-settings) | live (R6, R8 sandbox on); `failIfUnavailable` and the retry were not exercised | SOC 2 CC6.1, CC6.8; ISO 8.3 |
| CC-12 (high) | Sandbox network allowlist set only by managed settings | Blocks exfiltration from shell commands to arbitrary hosts | `sandbox.network.allowManagedDomainsOnly: true`, `allowedDomains` | Managed lock `true`, list is not `*` | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#sandbox-network-allowmanageddomainsonly) | live (R6) | SOC 2 CC6.6, CC6.7; ISO 8.20, 8.23 |
| CC-13 (high) | Sandboxed commands cannot read credential directories | The sandbox can read most of the disk by default, including `~/.ssh` | `sandbox.filesystem.denyRead` with `~/.ssh`, `~/.aws`, `~/.kube`, `~/.config/gcloud` and others | Merged `denyRead` (plus `credentials.files` deny entries) contains the four required paths | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#sandbox-filesystem-denyread) | live (R8, a Python `open()` on a denied path failed) | SOC 2 CC6.1, C1.1; ISO 5.17, 8.3 |
| CC-14 (medium) | Credentials are scrubbed from subprocess environments | A command or injected script cannot read `$AWS_SECRET_ACCESS_KEY` | `env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1"` | Effective value `1` and it comes from managed settings | [env-vars](https://code.claude.com/docs/en/env-vars.md#what-the-subprocess-environment-scrub-removes) | live (R6) | SOC 2 CC6.1; ISO 5.17 |
| CC-15 (critical) | No plaintext secrets in config files | Config files are copied, synced and shared | none, this is a finding check | Scans `env` blocks in every settings file and MCP server configs in `.mcp.json` and `~/.claude.json`; prints file and key only | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#env), [mcp](https://code.claude.com/docs/en/mcp.md) | auditor tests only | SOC 2 CC6.1; ISO 5.17 |
| CC-16 (low) | Transcripts kept 14 days or less | Transcripts hold whatever the agent read, in plain text | `cleanupPeriodDays: 14` | Effective value (managed first, default 30) is 14 or less | [settings-reference](https://code.claude.com/docs/en/settings-reference.md#cleanupperioddays), [claude-directory](https://code.claude.com/docs/en/claude-directory.md#plaintext-storage) | doc, schema | SOC 2 C1.2; ISO 8.10 |
| CC-17 (medium) | Repository settings do not loosen the policy | A cloned repo is untrusted input | none, this is a finding check | Lists allow rules, hooks, MCP approvals, sandbox loosening and sensitive `env` names in the repo's `.claude/` files, and whether a managed lock neutralises each | [settings](https://code.claude.com/docs/en/settings.md#a-committed-key-doesnt-reach-teammates), [sandboxing](https://code.claude.com/docs/en/sandboxing.md#repository-settings-under-an-admin-required-sandbox) | partly live (R7, R8); the `env` redirect case is doc only | SOC 2 CC8.1, CC6.8; ISO 8.9 |

## Codex CLI

Baseline files: [`baseline/codex/requirements.toml`](../baseline/codex/requirements.toml)
(enforced) and [`baseline/codex/config.toml`](../baseline/codex/config.toml)
(defaults, deployed as `managed_config.toml`).

| ID | Requires | Why | Setting(s) | Auditor check | Doc | How verified | Could serve as evidence for |
| :- | :- | :- | :- | :- | :- | :- | :- |
| CX-01 (high) | `requirements.toml` exists and parses | It is the only file users cannot override | `/etc/codex/requirements.toml` or `%ProgramData%\OpenAI\Codex\requirements.toml` | File exists and is valid TOML | [managed-configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration.md#locations-and-precedence) | live (C1, C11: read from `/etc/codex`; a broken file stops startup) | SOC 2 CC8.1; ISO 8.9, 8.1 |
| CX-02 (critical) | Full-access sandbox not allowed | `danger-full-access` and `--yolo` remove the sandbox | `allowed_sandbox_modes = ["read-only", "workspace-write"]` | Key set and does not contain `danger-full-access` | [managed-configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration.md#example-requirementstoml) | live (C2) | SOC 2 CC6.1; ISO 8.9 |
| CX-03 (high) | "Never ask" approvals not allowed | `never` removes the human from the loop | `allowed_approval_policies = ["untrusted", "on-request"]` | Key set and does not contain `never` | [managed-configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration.md#example-requirementstoml) | live (C2) | SOC 2 CC6.1; ISO 8.9 |
| CX-04 (critical) | Effective sandbox is not full access | Catches machines without requirements | `sandbox_mode` in user, trusted project or managed config | Value after layering; passes if requirements block it | [config-reference](https://learn.chatgpt.com/docs/config-file/config-reference.md) | live (C2, C3, C4) | SOC 2 CC6.1; ISO 8.9 |
| CX-05 (high) | Effective approval policy is not `never` | Same, for approvals | `approval_policy` | Value after layering; passes if requirements block it | [config-reference](https://learn.chatgpt.com/docs/config-file/config-reference.md) | live (C2, C3, C4) | SOC 2 CC6.1; ISO 8.9 |
| CX-06 (high) | Sandbox network access off | Blocks exfiltration from commands | `[sandbox_workspace_write] network_access = false` in `managed_config.toml` | Effective value not `true`; fails if the sandbox is full access | [agent-approvals-security](https://learn.chatgpt.com/docs/agent-approvals-security.md#network-access) | live (C5) | SOC 2 CC6.6, CC6.7; ISO 8.20 |
| CX-07 (high) | Sandboxed commands cannot read credential directories | The workspace sandbox can read the whole disk | `[permissions.filesystem] deny_read = ["~/.ssh", "~/.aws", ...]` | Requirements list contains `~/.ssh`, `~/.aws`, `~/.kube`, `~/.config/gcloud` | [managed-configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration.md#enforce-deny-read-requirements) | live (C6); glob patterns behaved differently from the docs, so the baseline uses plain paths | SOC 2 CC6.1, C1.1; ISO 5.17, 8.3 |
| CX-08 (medium) | Secret-named variables not passed to commands | Docs say the default keeps `*KEY*`, `*SECRET*`, `*TOKEN*` variables | `[shell_environment_policy] inherit = "core"`, `ignore_default_excludes = false` | Effective `inherit = "none"` or `ignore_default_excludes = false` | [config-advanced](https://learn.chatgpt.com/docs/config-file/config-advanced.md#shell-environment-policy) | live (C7) | SOC 2 CC6.1; ISO 5.17 |
| CX-09 (high) | MCP servers only from an approved list | Same reason as CC-08 | `[mcp_servers]` table in requirements (empty disables all) | Table present; lists configured servers it disables | [managed-configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration.md#enforce-command-rules-from-requirements) | live (C8) | SOC 2 CC6.8, CC9.2; ISO 5.19, 8.19 |
| CX-10 (medium) | No live web search | Live pages are a prompt injection source | `allowed_web_search_modes = ["cached"]` | Key set and does not contain `live` | [managed-configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration.md#set-approval-sandbox-and-web-search-guardrails) | doc | SOC 2 CC6.8; ISO 8.23 |
| CX-11 (medium) | CLI login not stored in a plain file | `~/.codex/auth.json` holds access tokens | `cli_auth_credentials_store = "keyring"` in `managed_config.toml` | Effective store is `keyring` or `ephemeral` and no non-empty `auth.json` is left | [auth](https://learn.chatgpt.com/docs/auth.md#credential-storage) | live (C9) for `config.toml` and `managed_config.toml`. The docs also allow it in `requirements.toml`; 0.140.0 did not enforce it from there | SOC 2 CC6.1; ISO 5.17 |
| CX-12 (low) | Prompt history not written | `history.jsonl` keeps prompts in plain text | `[history] persistence = "none"` | Effective value is `none` | [config-advanced](https://learn.chatgpt.com/docs/config-file/config-advanced.md#history-persistence) | doc, schema | SOC 2 C1.2; ISO 8.10 |
| CX-13 (critical) | No plaintext secrets in config files | Same as CC-15 | none, this is a finding check | Scans user, managed and repo config (trusted or not) and prints file and key only | [extend/mcp](https://learn.chatgpt.com/docs/extend/mcp.md) | auditor tests only | SOC 2 CC6.1; ISO 5.17 |
| CX-14 (medium) | Repository config does not loosen the policy | A cloned repo is untrusted input | none, this is a finding check | Lists loosening keys in `.codex/config.toml` and whether trust, requirements or `managed_config.toml` neutralise them | [config-advanced](https://learn.chatgpt.com/docs/config-file/config-advanced.md#project-config-files-codexconfigtoml) | live (C4) | SOC 2 CC8.1, CC6.8; ISO 8.9 |

`config.toml` validates against the published Codex config schema in a test.
There is no published schema for `requirements.toml`.

## Not included, could not verify

These are documented, but I left them out of the baseline because I could
not confirm them well enough on these versions, or because they need
something I do not have.

- **Codex glob patterns in `deny_read`** (for example `"/**/*.env"`, the docs'
  own example). On 0.140.0 for Linux, `/**/*.env` blocked nothing in my test,
  `/tmp/**/.env` made every command fail, and a matching file created during
  the command was readable. Plain directory paths worked. See C6.
- **Codex `cli_auth_credentials_store` in `requirements.toml`.** Documented as
  enforceable there; in my test 0.140.0 still read `auth.json`. I kept it in
  `managed_config.toml`, where it worked.
- **Codex permission profiles** (`allowed_permission_profiles`,
  `default_permissions`). The docs prefer them over `sandbox_mode`, but they
  are marked beta and I did not test them.
- **Codex managed network proxy** (`[experimental_network]`, `managed_allowed_domains_only`).
  Needs network access turned on to matter; the baseline keeps it off.
- **Codex `allow_managed_hooks_only`** and managed hooks. I did not ship a
  Codex hook, so there was nothing to lock in.
- **Codex plugin marketplace restrictions** (`marketplaces.restrict_to_allowed_sources`).
  The string does not appear in the 0.140.0 binary, so I assume this version
  predates it.
- **Codex login restrictions** (`allowed_login_methods`, `allowed_chatgpt_workspaces`)
  and Claude Code `forceLoginOrgUUID` / `forceLoginMethod`. They need a real
  organization ID; a baseline cannot ship a placeholder that would lock
  everyone out.
- **Claude Code `sandbox.credentials`** (mask and deny modes). Newer than
  `filesystem.denyRead` and I did not test it. The auditor accepts its `deny`
  entries for CC-13.
- **Claude Code `requiredMinimumVersion`.** Useful, but the right floor is an
  organization decision and the docs say an invalid value fails open.
- **Claude Code `ANTHROPIC_BASE_URL` pinned in managed `env`.** It would stop a
  repository redirecting traffic, but the right value depends on whether the
  organization uses a gateway.
- **MDM, registry and server-managed delivery** for both tools. The auditor
  reads files only.
