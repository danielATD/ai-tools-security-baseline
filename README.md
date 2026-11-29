# AI tools security baseline

[![CI](https://github.com/danielATD/ai-tools-security-baseline/actions/workflows/ci.yml/badge.svg)](https://github.com/danielATD/ai-tools-security-baseline/actions/workflows/ci.yml)

A security baseline for AI coding assistants on company workstations (Claude
Code and the OpenAI Codex CLI), a read-only auditor that checks a machine
against it, and a hook that blocks the most common ways a secret leaks.

It is for an IT or security team that has to answer "people are running
coding agents on their laptops, what should the settings be, and how do we
know they are in place?". I built it to learn the configuration and security
controls of these tools properly, because I use both every day.

Everything here was checked against the official docs and, where I could,
against the real binaries: Claude Code 2.1.332 and Codex CLI 0.140.0 on
Linux. [docs/verification.md](docs/verification.md) says what I ran and what
happened, including where the tools did not behave the way the docs say.

## What is in the repository

| Path | What it is |
| :- | :- |
| [`baseline/claude-code/managed-settings.json`](baseline/claude-code/managed-settings.json) | Claude Code managed settings |
| [`baseline/codex/requirements.toml`](baseline/codex/requirements.toml) | Codex admin-enforced requirements |
| [`baseline/codex/config.toml`](baseline/codex/config.toml) | Codex hardened defaults (deployed as `managed_config.toml`) |
| [`hooks/block_secret_access.py`](hooks/block_secret_access.py) | Claude Code `PreToolUse` hook |
| [`src/aitools_audit/`](src/aitools_audit) | The auditor, standard library only |
| [`docs/`](docs) | Threat model, controls, verification, staff policy, rollout plan |

Each baseline folder has a README with the install path per OS.

## What the baseline covers

31 controls: 17 for Claude Code, 14 for Codex. The full list, with the exact
setting, the doc it comes from and how it was verified, is in
[docs/controls.md](docs/controls.md).

| Risk | Claude Code | Codex |
| :- | :- | :- |
| Skipping approvals | Bypass and auto mode off | No `danger-full-access`, no `never` approvals |
| Reading credential files | Read deny rules, sandbox `denyRead`, hook | Sandbox `deny_read` |
| Secrets in the environment | Subprocess credential scrub | Secret-named variables dropped |
| Exfiltration from shell commands | Sandbox with a managed-only network allowlist | Sandbox network off, no live web search |
| Untrusted MCP servers and plugins | Empty managed allowlists, sideload flags off | Empty MCP allowlist |
| A cloned repo loosening the rules | Managed-only permission rules and hooks; auditor lists what the repo tries | Requirements override trusted project config; auditor lists it |
| Secrets in config files | Auditor finding | Auditor finding, login in the OS keyring |
| Transcripts on disk | 14-day retention | No `history.jsonl` |

The [threat model](docs/threat-model.md) says what each control answers and
what it leaves open.

## Running the auditor

Python 3.12, no dependencies.

```
python -m pip install .
aitools-audit                       # this machine, current directory as the repo
python -m aitools_audit --format json
```

Options: `--home`, `--repo`, `--claude-managed-dir` and `--codex-system-dir`
point it at other directories (the tests use them for fixtures).
`--format table|json|oneline`. `--fail-on low|medium|high|critical|none`
(default `high`) sets which failures give exit code 1. `--tool claude|codex`
limits the checks. It only reads files, opens no network connections, and
never prints a secret value: a finding names the file and the key.

On the compliant fixture:

```
$ aitools-audit --home tests/fixtures/compliant/home --repo tests/fixtures/compliant/repo \
    --claude-managed-dir tests/fixtures/compliant/etc/claude-code \
    --codex-system-dir tests/fixtures/compliant/etc/codex
ID     STATUS SEVERITY  CONTROL
------------------------------------------------------------------------------
CC-01  PASS   high      Managed settings file is present and valid
CC-02  PASS   critical  Bypass permissions mode is disabled by policy
CC-03  PASS   medium    Auto mode is disabled by policy
CC-04  PASS   high      File tools cannot read credential files
CC-05  PASS   high      Only managed permission rules apply
CC-06  PASS   medium    Only managed hooks run
CC-07  PASS   medium    Secret-access hook is deployed from managed settings
CC-08  PASS   high      MCP servers are limited to a managed allowlist
CC-09  PASS   medium    Repository MCP servers cannot start without an admin decision
CC-10  PASS   medium    Plugin sources and sideload flags are locked
CC-11  PASS   high      Bash sandbox is enforced
CC-12  PASS   high      Sandbox network allowlist is managed only
CC-13  PASS   high      Sandboxed commands cannot read credential directories
CC-14  PASS   medium    Credentials are scrubbed from subprocess environments
CC-15  PASS   critical  No plaintext secrets in Claude Code config files
CC-16  PASS   low       Transcripts are kept 14 days or less
CC-17  PASS   medium    Repository settings do not loosen the policy
CX-01  PASS   high      requirements.toml is present and valid
CX-02  PASS   critical  Full-access sandbox is not allowed
CX-03  PASS   high      'Never ask' approvals are not allowed
CX-04  PASS   critical  Effective sandbox mode is not full access
CX-05  PASS   high      Effective approval policy is not 'never'
CX-06  PASS   high      Sandbox network access is off
CX-07  PASS   high      Sandboxed commands cannot read credential directories
CX-08  PASS   medium    Secret-named variables are not passed to commands
CX-09  PASS   high      MCP servers are limited to an approved list
CX-10  PASS   medium    Live web search is not allowed
CX-11  PASS   medium    CLI login is not stored in a plain file
CX-12  PASS   low       Prompt history is not written to disk
CX-13  PASS   critical  No plaintext secrets in Codex config files
CX-14  PASS   medium    Repository config does not loosen the policy
------------------------------------------------------------------------------
31 of 31 controls pass

Note: MDM profiles, the Windows registry and server- or cloud-delivered policy are not read; only files are.
```

An excerpt from the non-compliant fixture (same command with `noncompliant`;
lines between the excerpts are cut):

```
ID     STATUS SEVERITY  CONTROL
------------------------------------------------------------------------------
CC-01  FAIL   high      Managed settings file is present and valid
                        no managed-settings.json in
                        tests/fixtures/noncompliant/etc/claude-code
CC-02  FAIL   critical  Bypass permissions mode is disabled by policy
                        bypass mode is still available (--dangerously-skip-permissions works);
                        settings already lean on it
                        - user: permissions.defaultMode = bypassPermissions
                        - user: skipDangerousModePermissionPrompt = true
...
CC-15  FAIL   critical  No plaintext secrets in Claude Code config files
                        2 value(s) look like secrets (values not shown)
                        - tests/fixtures/noncompliant/home/.claude/settings.json:
                          env.ANTHROPIC_API_KEY (key name suggests a secret and the value is a
                          literal, not a variable reference)
                        - tests/fixtures/noncompliant/home/.claude.json:
                          mcpServers.unvetted-search.headers.Authorization (value looks like a
                          literal bearer token)
...
CX-04  FAIL   critical  Effective sandbox mode is not full access
                        ~/.codex/config.toml sets sandbox_mode = danger-full-access
CX-05  FAIL   high      Effective approval policy is not 'never'
                        ~/.codex/config.toml sets approval_policy = never together with
                        danger-full-access: commands run unsandboxed with no prompt
...
CX-14  PASS   medium    Repository config does not loosen the policy
------------------------------------------------------------------------------
1 of 31 controls pass

Note: MDM profiles, the Windows registry and server- or cloud-delivered policy are not read; only files are.
Note: The repository's .codex/config.toml is not loaded by Codex because the project is not trusted.
```

CX-14 passes there because the fixture's `.codex/config.toml` is in a project
Codex does not trust, so Codex ignores it. In the tests the same repository is
marked trusted and CX-14 fails.

The one-line format, for an MDM inventory script:

```
$ aitools-audit ... --format oneline --fail-on critical
FAIL 5 control(s) at or above critical: CC-02,CC-15,CX-02,CX-04,CX-13 (failed total 30/31)
```

I have not tested this inside Jamf or Intune, because I have no tenant to
test with.

## What was verified against the real tools, and what was not

Tested live (details and exact output in [docs/verification.md](docs/verification.md)):

- Claude Code, 8 `claude -p` runs with a fake managed settings file mounted at
  `/etc/claude-code` in a private mount namespace: bypass mode, sideload
  flags, a broken managed file, Read deny rules and the `.env.example`
  carve-out, the hook, the sandbox network allowlist, the environment scrub,
  `denyRead`, and what a cloned repository's `.mcp.json` and hooks do with and
  without the managed locks.
- Codex, with no model turns: requirements fallback, `managed_config.toml`
  precedence, project trust, sandbox network, `deny_read`, the shell
  environment policy, the MCP allowlist, credential storage and a broken
  requirements file, using `codex debug prompt-input`, `codex sandbox`,
  `codex mcp list` and `codex login status`.

What surprised me or did not match the docs:

- Claude Code accepted `--dangerously-skip-permissions` under
  `disableBypassPermissionsMode` and started in `default` mode. The docs say
  it rejects the flag. The result is safe, but quieter than documented.
- In `claude -p`, a cloned repository's `.mcp.json` server and its hooks ran
  without any approval in a folder I had never trusted. The docs say so too;
  it is the reason for the managed-only locks.
- Codex `deny_read` globs: the docs' own `/**/*.env` example blocked nothing on
  0.140.0, a glob over an unreadable directory made every command fail, and
  globs did not cover files created after the sandbox started. Plain paths
  worked, so the baseline uses plain paths.
- Codex 0.140.0 did not enforce `cli_auth_credentials_store` from
  `requirements.toml`, although the current docs list it there. It did work
  from `config.toml` and `managed_config.toml`.
- The Codex default passes environment variables named `*KEY*`, `*TOKEN*`,
  `*SECRET*` to commands. I confirmed it.

Not tested live: Claude Code auto mode off, the `~/` Read deny rules,
`strictKnownMarketplaces`, `failIfUnavailable`, transcript retention; Codex
web search modes and history. Nothing was tested on macOS or Windows, or
through MDM.

## Tests

144 pytest tests and ruff, run in CI on every push and pull request. Last
local run:

```
$ .venv/bin/ruff check . && .venv/bin/ruff format --check .
All checks passed!
31 files already formatted
$ .venv/bin/pytest
144 passed in 1.10s
```

The tests cover a compliant and a non-compliant fixture workstation (every
control passes on the first and fails on the second), managed settings
overriding user settings, managed drop-in files, a cloned repository that
enables every MCP server and adds allow rules, bypass mode left available, an
API key in an `env` block, Codex with a full-access sandbox and no approvals,
network access in the sandbox, trusted and untrusted project config, malformed
files, schema validation of the baseline files, 26 recorded hook inputs, the
hook's known bypasses, and that the auditor writes nothing, opens no sockets
and never prints a secret value.

Development setup:

```
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
```

## Limits

- The auditor reads files only. MDM profiles, the Windows registry,
  server-managed Claude Code settings and cloud-delivered Codex requirements
  are invisible to it, so on a machine managed that way it will report
  failures that are not real.
- It checks configuration, not behaviour. A passing audit means the settings
  are there, not that every version of each tool honours them. My own tests
  found two places where 0.140.0 or 2.1.332 differed from the docs.
- Secret detection is name and shape heuristics on config files only.
- It does not follow `CLAUDE_CONFIG_DIR` or `CODEX_HOME`. It looks under
  `--home` (default: your home directory) for `.claude/`, `.claude.json` and
  `.codex/`.
- The hook is a seatbelt. It is easy to get around with a glob, a variable or
  a script, and the tests list such bypasses. The permission deny rules and
  the sandbox are the real controls.
- The baseline is strict. With auto mode off and no "always allow", people
  will see many approval prompts. The [rollout plan](docs/rollout.md) treats
  that as the main thing to learn from the pilot.
- A local administrator can remove any of this. It depends on MDM to put it
  back.
- The compliance mapping in docs/controls.md is my reading as someone who is
  not an auditor.

## What I would do next

- Test on macOS and Windows, including the MDM delivery paths
  (configuration profiles, `HKLM` registry value, Codex `requirements_toml_base64`).
- Teach the auditor to read the macOS managed preferences and the Windows
  registry, once I can confirm the exact locations on real machines.
- Try Codex permission profiles, which the docs now prefer over
  `sandbox_mode`.
- Test whether a repository's `env` block can redirect Claude Code with
  `ANTHROPIC_BASE_URL`, and if so, add a managed value to the baseline.
- Run the pilot and replace my guesses about prompt fatigue with numbers.

## Notes on AI

AI assistance was used to draft parts of the code, tests and docs. Every
setting was checked against the official docs, every test and live check was
run before it was kept, and the results in this README come from those runs.

## License

MIT
