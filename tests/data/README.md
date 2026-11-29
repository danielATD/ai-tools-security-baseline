# Vendored schemas

Copies of the published JSON schemas, so the tests run offline. Both were
downloaded on 2026-11-29.

| File | Source |
| :- | :- |
| `claude-code-settings.schema.json` | https://json.schemastore.org/claude-code-settings.json |
| `codex-config.schema.json` | https://developers.openai.com/codex/config-schema.json (redirects to https://learn.chatgpt.com/docs/config-schema.json) |

The Claude Code docs say the schema can lag behind the newest CLI releases.
There is no published schema for Codex `requirements.toml`, so that file is
checked by parsing it and by running it against the real binary (see
`docs/verification.md`).
