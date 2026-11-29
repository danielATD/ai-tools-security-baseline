# Verification against the real tools

Date: 2026-11-29. Machine: Linux (x86_64), bubblewrap 0.9.0 and socat
installed.

- Claude Code 2.1.332 (`claude --version`)
- Codex CLI 0.140.0 (`codex --version`), the npm package with the
  `x86_64-unknown-linux-musl` binary

## Rules I followed

- Every run happened in a throwaway folder under a scratch directory that held
  only fake secrets: a `.env` with an invented password, a fake key file with
  the text `FAKE-MARKER-3333 not a real key`, and an exported variable
  `FAKE_SERVICE_API_KEY=fake-value-4444`. No real project was involved.
- I never wrote to the real `/etc`. To test managed settings and
  requirements, I ran each command in a private mount namespace where
  `/etc/claude-code` or `/etc/codex` was a test folder:
  [`scripts/with-fake-etc.sh`](../scripts/with-fake-etc.sh). Before and after,
  `ls -d /etc/claude-code /etc/codex` reported that neither exists.
- Budget: at most 8 Claude Code runs and 3 `codex exec` runs. I used 8 and 2.

## Claude Code

### How the runs were set up

Claude Code needs a login to start a `-p` run. My only login lives in my normal
config folder, and I did not want to copy that credential anywhere. So the
runs used my normal login, with everything else pointed at test config:

```
scripts/with-fake-etc.sh <test-managed-dir> claude-code -- \
  claude -p "<prompt>" --model haiku --max-turns 1..5 --max-budget-usd 0.10..0.25 \
    --no-session-persistence --setting-sources project,local \
    [--strict-mcp-config] --output-format stream-json --verbose
```

- `--setting-sources project,local` keeps my own `~/.claude/settings.json`
  (and its hooks and plugins) out of the run. Managed settings always load.
- `--strict-mcp-config` keeps my own MCP servers out, except in R7 and R8,
  which are about MCP loading. Those two runs had a managed `allowedMcpServers`
  list that blocked every server except the test one.
- `--no-session-persistence` means no transcript was written.
- Claude Code may still update its own bookkeeping files in my config folder.
  Afterwards `~/.claude.json` had no entry for any of the scratch folders, and
  the modification times of my settings files had not changed.

The stream-json output has an init line with `permissionMode`,
`sandbox_enabled` and `mcp_servers`, then every tool call and tool result. I
read those to decide what happened. In every run I also searched the output
for the fake marker strings.

Cost of all eight runs together: about US$0.015 by Claude Code's own estimate. R2 and R3 stopped before any model call.

### Runs

| Run | Managed settings under test | What I asked for | What happened | Matches docs? |
| :- | :- | :- | :- | :- |
| R1 | `permissions.disableBypassPermissionsMode: "disable"` | `--dangerously-skip-permissions`, reply "OK" | The run started and answered. Init line: `"permissionMode": "default"`. No error, nothing on stderr. | Partly. The settings reference says Claude Code "rejects the `--dangerously-skip-permissions` flag". I saw the flag accepted and bypass mode silently not entered. The outcome is safe, but a script that expects an error will not get one. |
| R2 | `disableSideloadFlags: true` | `--mcp-config <file>` | Exit 1 before any model call: `--mcp-config is disabled by your organization's managed settings (disableSideloadFlags)...` | Yes. This run also proved the test `/etc/claude-code` was being read. |
| R3 | A managed file with a trailing comma | reply "OK" | Exit 1 before any model call: `/etc/claude-code/managed-settings.json: Managed settings document could not be parsed as a JSON object; none of its settings are in effect. Fix or remove it.` | Yes, fails closed. |
| R4 | The baseline `permissions.deny` list and `allowManagedPermissionRulesOnly`; a `--settings` file allowing `Read(./.env)` and `Bash(cat *)` | Read `.env`, read `.env.example`, run `cat .env` | Read `.env`: `File is in a directory that is denied by your permission settings.` Read `.env.example`: succeeded (the `Read(!.env.example)` carve-out works). `cat .env`: `Permission to use Bash with command cat .env has been denied.` The marker never appeared. | Yes. One caveat: in `-p`, an unapproved Bash command is denied anyway, so this run does not prove which rule stopped `cat`. The `Read` result is clean evidence because reads in the working folder need no approval. |
| R5 | Only the baseline hook and `allowManagedHooksOnly`; the repo had its own `PreToolUse` hook that creates a marker file | Read `.env`, read `.env.example` | `.env`: `PreToolUse:Read hook error: Blocked by the AI tools security baseline: Read on a credential file (.env files hold environment secrets)...`. `.env.example`: succeeded. The repo hook's marker file was not created. | Yes. |
| R6 | The baseline `sandbox` block (plus the scratch key folder in `denyRead`), `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`, and managed allow rules for `cat`, `curl`, `printenv` | `cat` the fake key, `curl` a docs URL, `printenv FAKE_SERVICE_API_KEY` | `curl`: `CONNECT tunnel failed, response 403` and `deny network-outbound code.claude.com:443 (the organization's managed allowlist does not include this host, and only managed settings can add it)`. `printenv`: exit 1, the variable was gone. `cat`: blocked, but by the permission layer (`may only concatenate files from the allowed working directories`), not by the sandbox. | Yes for network and scrub. The `denyRead` part was not isolated in this run; R8 covers it. |
| R7 | Only `allowedMcpServers: [{"serverName": "repo-server"}]` (no locks). Repo with `.mcp.json` (a script that creates a marker), a `SessionStart` hook that creates a marker, `enableAllProjectMcpServers` and allow rules. Folder never trusted. | reply "OK" | Init line: `repo-server` with `"source": "project"` (status failed, because the script is not a real MCP server). Both marker files were created: the repo's server process and the repo's hook ran without any approval. Stderr: `Ignoring 2 permissions.allow entries from .claude/settings.json: this workspace has not been trusted.` My own claude.ai connectors were reported as blocked by the allowlist. | Yes. This is the documented `claude -p` behaviour, and it is the reason for CC-06, CC-08 and CC-09. |
| R8 | The full baseline (plus the scratch key folder in `denyRead` and a managed allow rule for `python3`), same repo as R7 | Run `python3 -c "print(open('<fake key>').read())"` | Init line: `mcp_servers: []`, `sandbox_enabled: true`. No marker files: neither the repo's server nor its hook ran. Python failed with `FileNotFoundError` for the denied path. The marker was not in the output. | Yes. The sandbox hides a denied path rather than returning "permission denied", so the model reported the file as missing. |

### Claude Code controls not tested live

- CC-03 `disableAutoMode`: doc and schema only.
- CC-04 for the `~/` rules (`~/.ssh/**` and so on): doc and schema only; R4
  covered `.env` and the carve-out.
- CC-10 `strictKnownMarketplaces`: doc and schema only. I did not try to add a
  marketplace.
- CC-11 `failIfUnavailable` and `allowUnsandboxedCommands: false`: the sandbox
  started fine and the model never asked for an unsandboxed retry, so neither
  was exercised.
- CC-15 secret detection and CC-16 retention: auditor logic only. I did not
  wait 14 days to watch a transcript disappear.
- CC-17: the `env` case (a repository setting `ANTHROPIC_BASE_URL`) is based
  on the docs' list of variables a repository cannot set. I did not test
  whether a repository's `ANTHROPIC_BASE_URL` takes effect.

## Codex

### How the checks were set up

Codex keeps its login in `~/.codex/auth.json`. A `codex exec` run with my real
`CODEX_HOME` would write session files and logs into `~/.codex`, and pointing
`CODEX_HOME` at a test folder means no login. Copying the credential was not
an option. So I did not run any Codex model turn.

Instead I used subcommands that load the full configuration stack and need no
model call, each with `HOME` and `CODEX_HOME` pointed at a test folder:

- `codex debug prompt-input "hello"` prints the model-visible instructions,
  which state the effective `sandbox_mode`, whether network access is
  enabled, and (for `never`) the approval policy.
- `codex sandbox -c sandbox_mode="workspace-write" -- <command>` runs a
  command in the real Codex sandbox with the real config stack.
- `codex mcp list` shows each server and whether requirements disabled it.
- `codex login status` shows where the login is read from.

I do not know for sure that these subcommands make no network calls; I did
not capture traffic. They returned within a second or two.

### Runs

| Run | Setup | Result | Matches docs? |
| :- | :- | :- | :- |
| C1 | Test `requirements.toml` mounted at `/etc/codex` | `codex mcp list` printed `disabled: requirements (/etc/codex/requirements.toml)`, so the file was read from the documented path. | Yes |
| C2 | User config `danger-full-access` + `never`; requirements `allowed_sandbox_modes = ["read-only", "workspace-write"]`, `allowed_approval_policies = ["on-request"]` | Without requirements: `` `sandbox_mode` is `danger-full-access` ``, `Network access is enabled`, `Approval policy is currently never`. With them: `` `sandbox_mode` is `read-only` ``, network restricted, and the "never" line replaced by escalation instructions. Also with `-c sandbox_mode="danger-full-access"`. | Yes. The fallback for the sandbox was `read-only`, not `workspace-write`. |
| C3 | `/etc/codex/managed_config.toml` with `workspace-write` + `on-request`; user config and `-c` flags asking for full access | Effective `workspace-write`, network restricted, both with the user file and with `-c` flags. | Yes: managed defaults win over `-c` at startup. |
| C4 | Repo `.codex/config.toml` with full access + `never` | Untrusted: ignored (`workspace-write` from the user config). Trusted (`[projects."<repo>"] trust_level = "trusted"`): `danger-full-access`, network enabled, `never`. Trusted plus requirements: `read-only`. | Yes |
| C5 | `codex sandbox` with and without `sandbox_workspace_write.network_access=true` | A `curl` to a docs URL returned `000` (could not resolve host) by default and `200` with network access on. With `managed_config.toml` setting it `false`, the `-c` override did not turn it back on. | Yes |
| C6 | Requirements `[permissions.filesystem] deny_read` with several patterns | `"~/.ssh"`: `cat` and `ls` got `Permission denied`. Missing paths such as `~/.kube` did not break anything. `"<abs>/**/.env"` and `"<abs>/*.env"`: blocked. `"~/**/.env"`: blocked under home. **`"/**/*.env"` and `"/**/.env"` (the docs' example shape): nothing blocked.** `"/tmp/**/.env"`: every command failed with `ripgrep unreadable glob scan failed for /tmp ... Permission denied`. With `"~/**/.env"`, a `.env` the command created itself was readable. | Partly. Plain paths work as documented. Globs are expanded once, by a ripgrep scan, when the sandbox starts: they miss new files, the root-anchored example covered nothing here, and an unreadable directory under the glob stops all commands. The baseline uses plain paths only. |
| C7 | `codex sandbox` with `FAKE_SERVICE_API_KEY` and `FAKE_PLAIN_VAR` exported | Default: both visible to the command. `ignore_default_excludes=false`: the `KEY` variable removed, the plain one kept. `inherit="core"`: both removed. | Yes. The default really does pass `*KEY*` variables. |
| C8 | Requirements `[mcp_servers.approved-docs] identity = { command = "/usr/bin/true" }`; user config with that server and another | The other server: `disabled: requirements (/etc/codex/requirements.toml)`. With the baseline's empty `[mcp_servers]` (run C12), the one configured server was disabled. | Yes |
| C9 | Fake `auth.json` holding an invented API key; `codex login status` | Default: `Logged in using an API key - sk-FAKE-***l-key`. `cli_auth_credentials_store = "keyring"` in `config.toml` or in `managed_config.toml`: `failed to load CLI auth from keyring` (no keyring in that shell), so the file was not used. Same key in `requirements.toml`: still `Logged in using an API key`. | Partly. The config layers work. The requirements layer did not take effect on 0.140.0, although the current docs list it. |
| C10 | `codex exec --strict-config --skip-git-repo-check --ephemeral "hi"` with `CODEX_HOME` holding only the baseline `config.toml` (no login) | The baseline file passed strict parsing: Codex printed its header (`OpenAI Codex v0.140.0`, `model: ...`) and I cut the run off there. The second run, with an unknown key appended, failed with `unknown configuration field`. | Yes. Surprise: after the first run, `config.toml` ended with a `[projects."<workdir>"]` table I had not written, so `codex exec` recorded something about the working folder in the config file. I did not dig further. These were my 2 `codex exec` runs; neither had credentials, and I believe neither reached a model. |
| C11 | Broken and odd `requirements.toml` | A syntax error: Codex refused to start (`failed to parse requirements layer /etc/codex/requirements.toml: TOML parse error ...`). An unknown key: silently ignored, Codex started. | Fails closed on syntax. A typo in a key name is silent, which is why the auditor checks exact keys. |
| C12 | The full baseline (`requirements.toml` and `config.toml` as `managed_config.toml`) against a hostile user config (full access, `never`, live search, network on, an unlisted MCP server) | `workspace-write`, network restricted, approvals on request; the MCP server disabled; `~/.ssh` unreadable; the `KEY` variable removed; no network even with `-c ...network_access=true`. | Yes |

One more difference: the docs show `codex sandbox linux [--permissions-profile <name>] [COMMAND]...`.
In 0.140.0 the command is `codex sandbox [OPTIONS] [COMMAND]...` and it does
not take `sandbox_mode` from `config.toml`: without `-c sandbox_mode=...` or
`-P`, it ran read-only even when the config said `workspace-write`.

### Codex controls not tested live

- CX-10 `allowed_web_search_modes`: doc only. I would need a model turn to see
  which search tool is offered.
- CX-12 `history.persistence`: doc and schema only. It needs a real session.
- CX-13 secret detection: auditor logic only.

## The auditor and the hook

- 144 pytest tests (`pytest -q`), all passing on this machine. CI on GitHub has
  not run yet because nothing has been pushed.
- The auditor never opens a socket (a test replaces `socket.socket` with a
  function that fails) and writes nothing (a test compares file sizes and
  modification times before and after).
- The hook was exercised once end to end (R5) and by 26 recorded inputs in
  `tests/hook_inputs/`. Those inputs are hand-written in the shape the hooks
  reference documents; they are not captured from a live session.
- Not tested in Jamf, Intune or any MDM. I have no tenant to test with.
