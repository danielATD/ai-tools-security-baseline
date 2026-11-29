# Secret-access hook for Claude Code

[`block_secret_access.py`](block_secret_access.py) is a `PreToolUse` command
hook. Claude Code runs it before every Bash, PowerShell, Read, Edit, Write,
Grep and Glob call and sends the tool input as JSON on stdin
(<https://code.claude.com/docs/en/hooks.md>). The hook denies the call when:

- a file tool targets a credential path: `.env` and `.env.*` (but not
  `.env.example`, `.env.sample`, `.env.template`, `.env.dist`), anything under
  `.ssh`, `.aws`, `.kube`, `.config/gcloud`, `.azure`, `.gnupg`, files named
  `id_rsa`, `id_ed25519` and similar, `*.pem`, `*.key`, `*.p12`, `*.pfx`,
  `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `.docker/config.json`,
  `~/.codex/auth.json`, `~/.claude/.credentials.json`;
- a shell command names one of those paths as a word, after the shell's own
  quote removal (so `cat .en''v` is caught);
- a shell command combines a network tool (`curl`, `wget`, `nc`, `ssh`,
  `scp`, `rsync`, `Invoke-WebRequest`, Python `urllib` and others) with an
  environment dump (`env`, `printenv`, `/proc/*/environ`, `os.environ`,
  `Get-ChildItem env:`) or with a variable whose name contains `KEY`,
  `TOKEN`, `SECRET` or `PASSWORD`.

To deny, it prints `hookSpecificOutput.permissionDecision = "deny"` with a
reason and exits 0. Otherwise it prints nothing and exits 0, so the normal
permission rules decide. If it cannot parse its input it exits 2, which
blocks the call. The managed settings set `"onFailure": "block"`, so a hook
that crashes or times out also blocks.

It never opens the files it checks, and its messages contain paths, not
contents.

## Limits

This is a seatbelt. It catches the obvious path, the mistake and the lazy
injection. It does not stop someone who tries. These all get through, and the
tests pin them down (`tests/test_hook.py::test_known_bypass_is_not_caught`):

- globs: `cat .e*v`, `cp -r ~/.s* /tmp/x`
- variables and command substitution: `f=.en; cat ${f}v`, `cat $(printf '\x2eenv')`
- encoding: `base64 -d <<< LmVudg== | xargs cat`
- any script file: `python3 read_config.py`

It also has false positives. `curl -H "Authorization: Bearer $GITHUB_TOKEN" ...`
is blocked even when the call is legitimate, and so is `openssl x509 -in server.pem`.

The real controls are the managed `permissions.deny` Read rules (applied by
Claude Code itself to its file tools and to the shell commands it can
analyse) and the sandbox's `filesystem.denyRead` and network allowlist
(enforced by the OS for every sandboxed process). The hook adds a clear message
and a second check. It does not replace either.

The hook does not run for files the user attaches with `@` in a prompt (the
docs say no tool call happens for those) or for commands a skill injects
while loading.

## Testing it by hand

```
echo '{"tool_name":"Read","tool_input":{"file_path":"/home/user/project/.env"}}' | python3 hooks/block_secret_access.py
```

prints a deny decision. The recorded inputs in `tests/hook_inputs/` are run by
`pytest tests/test_hook.py`.
