# Claude Code baseline

One file: [`managed-settings.json`](managed-settings.json). JSON has no
comments, so this page explains each key. Source for everything here:
<https://code.claude.com/docs/en/managed-settings.md> and
<https://code.claude.com/docs/en/settings-reference.md> (checked against
Claude Code 2.1.332).

## Where it goes

| OS | Path |
| :- | :- |
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux and WSL | `/etc/claude-code/managed-settings.json` |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` |

The docs say Claude Code does not read the old Windows path
`C:\ProgramData\ClaudeCode\managed-settings.json`. The same keys can also be
delivered as a macOS configuration profile (preference domain
`com.anthropic.claudecode`), a Windows `HKLM\SOFTWARE\Policies\ClaudeCode`
registry value named `Settings`, or server-managed settings from the claude.ai
console. I only tested the file.

When more than one source is present, Claude Code by default uses the
highest-ranked one (server-managed, then MDM or registry, then the file) and
ignores the others for most keys. Check `/status` on one machine after
deploying: the `Setting sources` line should say
`Enterprise managed settings (file)`.

The hook script goes next to it:

| OS | Hook script path used in `args` |
| :- | :- |
| Linux and WSL | `/etc/claude-code/hooks/block_secret_access.py` (as shipped) |
| macOS | `/Library/Application Support/ClaudeCode/hooks/block_secret_access.py` (edit `args`) |
| Windows | `C:\Program Files\ClaudeCode\hooks\block_secret_access.py` (edit `args`; not tested) |

The hook runs `python3`. With `"onFailure": "block"`, a machine without
`python3` on `PATH` blocks every matched tool call. That is deliberate (fail
closed) but it means the pilot must check Python is there.

## What each key does

| Key | Value | Effect (per the docs) |
| :- | :- | :- |
| `permissions.disableBypassPermissionsMode` | `"disable"` | No `bypassPermissions` mode, so `--dangerously-skip-permissions` does not skip prompts. |
| `permissions.deny` | Read rules | File tools cannot read `.env` and `.env.*` (except `.env.example`), `*.pem`, `*.key`, `~/.ssh`, `~/.aws`, `~/.kube`, gcloud and Azure config, Docker, netrc, git, npm and PyPI credentials, and the Codex login file. A Read deny also blocks Edit and Write on the same path. |
| `disableAutoMode` | `"disable"` | Auto mode is removed, so sessions start in Manual and a person approves commands. |
| `allowManagedPermissionRulesOnly` | `true` | Allow, ask and deny rules from user, project, local and `--settings` files are ignored, the "always allow" choice is hidden, and no new rules are saved. |
| `allowManagedHooksOnly` | `true` | Only managed hooks (and hooks from plugins managed settings force-enable) run. |
| `allowManagedMcpServersOnly` + `allowedMcpServers` | `true`, `[]` | Only the managed allowlist counts, and it is empty, so no MCP server a user or repository adds will load. Add approved servers as `{"serverName": ...}`, `{"serverCommand": [...]}` or `{"serverUrl": ...}`. |
| `strictKnownMarketplaces` | `[]` | No plugin marketplace can be added, including the official one. Add approved sources here. |
| `disableSideloadFlags` | `true` | `--plugin-dir`, `--plugin-url`, `--agents` and `--mcp-config` are rejected at startup. |
| `cleanupPeriodDays` | `14` | Transcripts and other session files are deleted after 14 days (default 30). |
| `env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` | `"1"` | Credentials are removed from the environment of Bash commands, hooks and stdio MCP servers. The docs say GitHub tokens and proxy settings are kept, and that this turns off sandbox auto-allow. |
| `sandbox.enabled` | `true` | Bash commands run in the OS sandbox (bubblewrap and socat on Linux, Seatbelt on macOS). |
| `sandbox.failIfUnavailable` | `true` | Claude Code refuses to start if the sandbox cannot start. On native Windows the sandbox does not run, so this stops Claude Code there. |
| `sandbox.allowUnsandboxedCommands` | `false` | No retry outside the sandbox. Also makes the sandbox "admin-required", so a repository's settings cannot loosen it. |
| `sandbox.filesystem.denyRead` | paths | Sandboxed commands cannot read the listed credential paths. Plain paths only: the docs say most wildcards do not work on Linux. |
| `sandbox.network.allowManagedDomainsOnly` + `allowedDomains` | `true`, three package registries | Sandboxed commands reach only these hosts; other hosts are blocked without a prompt. The docs warn that any allowed domain is a possible exfiltration path. |
| `hooks.PreToolUse` | the secret-access hook | See [`hooks/README.md`](../../hooks/README.md). |

## What this costs the user

Be honest about it in the pilot. With auto mode off, no "always allow", and
the subprocess scrub turning off sandbox auto-allow, every Bash command that
is not read-only asks for approval. If that is too much, the documented
options are a short managed `permissions.allow` list for common commands, or
turning auto mode back on. Both widen what runs without a person looking.
