# Acceptable use of AI coding assistants

Applies to: everyone who uses Claude Code, Codex CLI or a similar coding
assistant on a company laptop or with company code.
Owner: IT and Security. Review: every six months, or when a tool changes in a
way that matters.

## The short version

You can use the approved assistants for your work. They run with your
permissions, so treat them like a new colleague who is fast, helpful and
easy to trick. You stay responsible for what they do on your machine.

## What you can do

- Use the approved tools, signed in with your company account: Claude Code
  and Codex CLI, at the versions IT supports.
- Let them read and edit code in the repositories you work on.
- Ask IT to approve an MCP server, plugin or network domain you need. Approved
  ones are added for everyone.

## What you must not do

1. **Do not turn off the safety settings.** Do not use
   `--dangerously-skip-permissions`, Codex `--yolo` or
   `--dangerously-bypass-approvals-and-sandbox`, and do not edit, move or
   delete the managed settings files. If a setting blocks your work, ask for an
   exception (below).
2. **Do not put secrets in front of the assistant.** No real credentials in
   prompts, in pasted logs, or in files you attach. Do not ask it to read
   `.env` files, keys or cloud credentials. If it reads one by accident,
   report it (below).
3. **Do not store secrets in the tools' config files.** No API keys in
   `settings.json`, `.mcp.json` or `~/.codex/config.toml`. Use environment
   variable references or the secret manager.
4. **Do not add MCP servers, plugins or extensions that IT has not approved.**
   They run code on your laptop with your access.
5. **Do not use personal accounts** or personal API keys for company code.
6. **Do not run an assistant in a repository you do not trust** without
   reading what its `.claude/` and `.codex/` folders and `.mcp.json` contain
   first. A cloned repository can try to change how the tool behaves.
7. **Do not approve a command you do not understand.** Read the prompt. If it
   wants to send data somewhere, delete things, or touch files outside the
   project, say no and ask.

## Data

- Company source code and internal documents may be sent to the approved
  providers under the company's agreements. Customer personal data, payment
  data, health data and production secrets may not, unless your manager and
  Security have approved that specific use in writing.
- Transcripts stay on your laptop for 14 days and are then deleted. Do not
  copy them elsewhere.

## If something goes wrong

Tell Security the same day if an assistant read or printed a secret, ran
something you did not expect, or sent data somewhere it should not. Do not
try to clean it up yourself first. A leaked credential gets rotated; that is
normal and nobody is in trouble for reporting it.

## Exceptions

Ask IT with: what you need, why, for how long, and on which machine.
Exceptions are written down, time-limited (90 days at most), and reviewed at
the end.

## Monitoring

IT checks laptops against this policy with an automated, read-only audit of
the tools' configuration files. It reports which settings are in place. It
does not read your code, your prompts or your transcripts.
