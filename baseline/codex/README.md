# Codex CLI baseline

Two files. Both have comments inline, because TOML allows them.

| File | Role | Can the user override it? |
| :- | :- | :- |
| [`requirements.toml`](requirements.toml) | Admin-enforced requirements: allowed sandbox modes, approval policies and web search modes, `deny_read` paths, MCP allowlist | No. A conflicting value falls back to an allowed one. |
| [`config.toml`](config.toml) | Hardened defaults: `workspace-write`, `on-request`, network off, trimmed environment, keyring login, no history file | Yes, during a session. Deployed as `managed_config.toml`, it is applied again at every start, over the user's `config.toml` and over `-c` flags. |

Sources: <https://learn.chatgpt.com/docs/enterprise/managed-configuration.md>,
<https://learn.chatgpt.com/docs/config-file/config-reference.md>,
<https://learn.chatgpt.com/docs/config-file/config-advanced.md>. Checked
against Codex CLI 0.140.0.

## Where they go

| File | Linux and macOS | Windows |
| :- | :- | :- |
| `requirements.toml` | `/etc/codex/requirements.toml` | `%ProgramData%\OpenAI\Codex\requirements.toml` |
| `config.toml` as managed defaults | `/etc/codex/managed_config.toml` | `~/.codex/managed_config.toml` (per the docs; this is inside the user's own folder, so the user can edit it) |
| `config.toml` without managed config | `~/.codex/config.toml` | `%USERPROFILE%\.codex\config.toml` |

On macOS the docs also describe MDM payloads in the `com.openai.codex`
preference domain: `requirements_toml_base64` and `config_toml_base64`. For
requirements, the documented order from lowest to highest priority is: the
system file, cloud requirements from the ChatGPT admin console, legacy
`managed_config.toml` fields reinterpreted as requirements, then macOS MDM. I
tested only the system files, on Linux.

The docs call `managed_config.toml` "the legacy device-managed mechanism".
It still worked on 0.140.0 and it is the only file-based way I found to set
network access, the shell environment policy and history for every start.

## Choices worth knowing

- `allowed_approval_policies` keeps `"untrusted"` because the docs say it
  preserves the stricter behaviour for projects marked
  `trust_level = "untrusted"`. It does not allow `approval_policy = "untrusted"`
  as a setting, which current Codex no longer supports.
- `deny_read` uses plain paths. Glob patterns behaved differently from the
  docs on 0.140.0 for Linux (see `docs/verification.md`, run C6).
- `[mcp_servers]` is present and empty, which the docs say disables every MCP
  server. Add approved servers as `[mcp_servers.<name>]` with an `identity`
  (`command` or `url`).
- `cli_auth_credentials_store = "keyring"` fails on machines without an OS
  credential store (for example a Linux box with no secret service). Those
  need an exception or `"ephemeral"`.
- The config reference suggests `never` for non-interactive runs. These
  requirements block it, on purpose, so `codex exec` on a workstation will
  ask (or fail) instead of running unattended. CI runners should get their own
  configuration, not this workstation baseline.
