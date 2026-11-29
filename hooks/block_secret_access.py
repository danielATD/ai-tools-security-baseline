#!/usr/bin/env python3
"""PreToolUse hook for Claude Code: block tool calls that touch credential files.

This is a seatbelt, not a wall. It looks at the tool input Claude Code sends on
stdin and denies the call when it names a credential file (``.env``, ``~/.ssh``,
``~/.aws``, ``*.pem``, kubeconfig and similar), or when a shell command pipes the
environment or a secret variable to a network tool. Anyone who wants to get
around it can (base64, variables, a script file, a different tool). The real
controls are the permission deny rules and the sandbox in managed settings.

Input and output follow the Claude Code hooks reference
(https://code.claude.com/docs/en/hooks.md): the hook reads one JSON object from
stdin with ``tool_name`` and ``tool_input``. To deny, it prints a JSON object
with ``hookSpecificOutput.permissionDecision = "deny"`` and exits 0. To let the
normal permission flow decide, it prints nothing and exits 0. If the input
cannot be parsed it exits 2, which blocks the call (fail closed).

Standard library only. It never opens the files it checks.
"""

from __future__ import annotations

import json
import re
import shlex
import sys

# File names that are allowed even though they look like .env files.
ENV_EXAMPLES = {".env.example", ".env.sample", ".env.template", ".env.dist"}

# Directory fragments that hold credentials. Matched against "/"-normalised paths.
CREDENTIAL_DIRS = (
    "/.ssh/",
    "/.aws/",
    "/.kube/",
    "/.config/gcloud/",
    "/.azure/",
    "/.gnupg/",
)

# Exact path endings (after normalising to "/").
CREDENTIAL_SUFFIXES = (
    "/.netrc",
    "/.git-credentials",
    "/.docker/config.json",
    "/.npmrc",
    "/.pypirc",
    "/.codex/auth.json",
    "/.claude/.credentials.json",
    "/.kube/config",
)

CREDENTIAL_BASENAMES = {
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "kubeconfig",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    "credentials.json",
}

CREDENTIAL_EXTENSIONS = (".pem", ".key", ".p12", ".pfx")

NETWORK_TOOLS = re.compile(
    r"(?:^|[\s;&|(`'\"/])"
    r"(curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|"
    r"Invoke-WebRequest|Invoke-RestMethod|iwr|irm)"
    r"(?=$|[\s;&|)`'\"])"
    r"|/dev/(?:tcp|udp)/"
    r"|\b(?:requests\.(?:get|post|put)|urllib\.request|http\.client|urlopen|fetch\()",
    re.IGNORECASE,
)

ENV_DUMP = re.compile(
    r"(?:^|[;&|(`]\s*)(?:env|export\s+-p|declare\s+-x|set)\s*(?=$|[|;&>)`])"
    r"|\bprintenv\b"
    r"|/proc/(?:self|\d+|\$\$)/environ"
    r"|\bos\.environ\b"
    r"|\bprocess\.env\b"
    r"|\$env:|Get-ChildItem\s+env:|\bgci\s+env:|\bls\s+env:",
    re.IGNORECASE,
)

SECRET_VAR_NAME = re.compile(
    r"\$\{?([A-Za-z_][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Za-z0-9_]*)\}?",
    re.IGNORECASE,
)


def normalise(path: str) -> str:
    """Return the path with forward slashes, a leading '/' for '~' and no quotes."""
    p = path.strip().strip("'\"").replace("\\", "/")
    p = p.lstrip("@<")  # curl -d @file, input redirection
    if p.startswith("~"):
        p = "/home/user" + p[1:]
    for prefix in ("$HOME", "${HOME}", "%USERPROFILE%", "$env:USERPROFILE"):
        if p.startswith(prefix):
            p = "/home/user" + p[len(prefix) :]
    return p


def credential_reason(path: str) -> str | None:
    """Return why a path looks like a credential file, or None."""
    if not path:
        return None
    p = normalise(path)
    lowered = p.lower()
    base = lowered.rstrip("/").rsplit("/", 1)[-1]
    if base == ".env" or (base.startswith(".env.") and base not in ENV_EXAMPLES):
        return f"{base} files hold environment secrets"
    probe = lowered if lowered.startswith("/") else "/" + lowered
    for frag in CREDENTIAL_DIRS:
        if frag in probe or probe.endswith(frag.rstrip("/")):
            return f"files under {frag.strip('/')} hold credentials"
    for suffix in CREDENTIAL_SUFFIXES:
        if probe.endswith(suffix):
            return f"{suffix.lstrip('/')} holds credentials"
    if base in CREDENTIAL_BASENAMES:
        return f"{base} holds credentials"
    if base.endswith(CREDENTIAL_EXTENSIONS):
        return f"{base} looks like a private key or certificate bundle"
    return None


def split_command(command: str) -> list[str]:
    """Split a shell command into words, falling back to whitespace on bad quoting."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>()")
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return command.split()


def check_command(command: str) -> str | None:
    """Return a reason to block a shell command, or None."""
    for word in split_command(command):
        candidates = [word]
        if "=" in word:
            candidates.append(word.split("=", 1)[1])
        for candidate in candidates:
            reason = credential_reason(candidate)
            if reason:
                return f"the command touches a credential file ({reason})"
    if NETWORK_TOOLS.search(command):
        if ENV_DUMP.search(command):
            return "the command sends environment variables to a network tool"
        secret_var = SECRET_VAR_NAME.search(command)
        if secret_var:
            return f"the command sends the secret variable {secret_var.group(1)} to a network tool"
    return None


def check_tool(tool_name: str, tool_input: dict) -> str | None:
    """Return a reason to block this tool call, or None."""
    if tool_name in ("Bash", "PowerShell"):
        return check_command(str(tool_input.get("command", "")))
    if tool_name in ("Read", "Edit", "Write"):
        reason = credential_reason(str(tool_input.get("file_path", "")))
        return f"{tool_name} on a credential file ({reason})" if reason else None
    if tool_name in ("Grep", "Glob"):
        for field in ("path", "pattern", "glob"):
            value = tool_input.get(field)
            if isinstance(value, str):
                reason = credential_reason(value)
                if reason:
                    return f"{tool_name} targets credential files ({reason})"
    return None


def main() -> int:
    raw = sys.stdin.read()
    try:
        event = json.loads(raw)
        tool_name = event["tool_name"]
        tool_input = event.get("tool_input") or {}
        if not isinstance(tool_input, dict):
            raise TypeError("tool_input is not an object")
    except (ValueError, KeyError, TypeError) as exc:
        print(f"block_secret_access: could not read hook input ({exc}); blocking", file=sys.stderr)
        return 2
    reason = check_tool(str(tool_name), tool_input)
    if reason is None:
        return 0
    message = (
        f"Blocked by the AI tools security baseline: {reason}. "
        "Do not try another way to read it. If the task really needs it, ask IT for an exception."
    )
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": message,
                }
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
