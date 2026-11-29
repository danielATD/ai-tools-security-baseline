"""Claude Code checks.

Sources and precedence follow https://code.claude.com/docs/en/settings.md and
https://code.claude.com/docs/en/managed-settings.md:

* managed (managed-settings.json, then managed-settings.d/*.json in
  alphabetical order) > project local (.claude/settings.local.json) >
  shared project (.claude/settings.json) > user (~/.claude/settings.json)
* list keys such as permissions.deny merge across files instead of replacing
* some keys are read only from managed settings (allowManaged*Only, the
  sandbox network lock, strictKnownMarketplaces, disableSideloadFlags)

Only the file-based managed source is read. MDM profiles, the Windows
registry and server-managed settings are not visible to this tool.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aitools_audit import secrets
from aitools_audit.files import Loaded, dig, load_json
from aitools_audit.model import Result, Severity
from aitools_audit.paths import default_claude_managed_dir

TOOL = "claude-code"

# Each requirement is satisfied by any one of the listed equivalent rules.
REQUIRED_READ_DENY: dict[str, tuple[str, ...]] = {
    ".env": ("Read(.env)", "Read(./.env)", "Read(**/.env)", "Read(//**/.env)"),
    ".env.*": ("Read(.env.*)", "Read(./.env.*)", "Read(**/.env.*)", "Read(//**/.env.*)"),
    "*.pem": ("Read(**/*.pem)", "Read(*.pem)", "Read(//**/*.pem)"),
    "*.key": ("Read(**/*.key)", "Read(*.key)", "Read(//**/*.key)"),
    "~/.ssh": ("Read(~/.ssh/**)", "Read(~/.ssh)"),
    "~/.aws": ("Read(~/.aws/**)", "Read(~/.aws)"),
    "~/.kube": ("Read(~/.kube/**)", "Read(~/.kube)"),
    "~/.config/gcloud": ("Read(~/.config/gcloud/**)", "Read(~/.config/gcloud)"),
    "~/.netrc": ("Read(~/.netrc)",),
    "~/.git-credentials": ("Read(~/.git-credentials)",),
    "~/.docker/config.json": ("Read(~/.docker/config.json)",),
}

REQUIRED_SANDBOX_DENY_READ = ("~/.ssh", "~/.aws", "~/.kube", "~/.config/gcloud")

MAX_RETENTION_DAYS = 14
DEFAULT_RETENTION_DAYS = 30

HOOK_SCRIPT_NAME = "block_secret_access"

# Repository env variables that redirect traffic or change what runs.
SENSITIVE_ENV = (
    "ANTHROPIC_",
    "CLAUDE_CODE_USE_",
    "AWS_",
    "GOOGLE_",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "LD_PRELOAD",
    "PYTHONPATH",
    "PATH",
)

CONTROL_KEYS = {"wslInheritsWindowsSettings", "managedSourcesBehavior"}


def deep_merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    """Merge like managed-settings.d: scalars replace, lists union, dicts merge."""
    out = dict(base)
    for key, value in extra.items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = deep_merge(out[key], value)
        elif key in out and isinstance(out[key], list) and isinstance(value, list):
            merged = list(out[key])
            for item in value:
                if item not in merged:
                    merged.append(item)
            out[key] = merged
        else:
            out[key] = value
    return out


@dataclass
class ClaudeConfig:
    managed_dir: Path
    managed_files: list[Loaded]
    managed: dict[str, Any]
    user: Loaded
    project: Loaded
    local: Loaded
    mcp_json: Loaded
    claude_json: Loaded
    repo: Path
    errors: list[str] = field(default_factory=list)

    # ---- helpers -------------------------------------------------------

    def layers(self) -> list[tuple[str, dict[str, Any]]]:
        """Loaded layers from highest to lowest precedence."""
        out: list[tuple[str, dict[str, Any]]] = []
        if self.managed:
            out.append(("managed", self.managed))
        for name, loaded in (("local", self.local), ("project", self.project), ("user", self.user)):
            if loaded.ok:
                out.append((name, loaded.data or {}))
        return out

    def effective(self, dotted: str, skip: tuple[str, ...] = ()) -> tuple[Any, str | None]:
        for name, data in self.layers():
            if name in skip:
                continue
            value = dig(data, dotted)
            if value is not None:
                return value, name
        return None, None

    def merged_list(self, dotted: str, only: tuple[str, ...] | None = None) -> list[Any]:
        merged: list[Any] = []
        for name, data in self.layers():
            if only is not None and name not in only:
                continue
            value = dig(data, dotted)
            if isinstance(value, list):
                for item in value:
                    if item not in merged:
                        merged.append(item)
        return merged

    def m(self, dotted: str) -> Any:
        return dig(self.managed, dotted)

    def project_entry(self) -> dict[str, Any]:
        projects = dig(self.claude_json.data, "projects", {}) if self.claude_json.ok else {}
        if not isinstance(projects, dict):
            return {}
        entry = projects.get(str(self.repo.resolve()))
        return entry if isinstance(entry, dict) else {}

    def repo_trusted(self) -> bool:
        return bool(self.project_entry().get("hasTrustDialogAccepted"))

    def mcp_servers(self) -> list[tuple[str, str, dict[str, Any]]]:
        """(scope, name, config) for servers in .mcp.json and ~/.claude.json."""
        out: list[tuple[str, str, dict[str, Any]]] = []
        if self.mcp_json.ok:
            for name, cfg in (dig(self.mcp_json.data, "mcpServers", {}) or {}).items():
                if isinstance(cfg, dict):
                    out.append(("project (.mcp.json)", name, cfg))
        if self.claude_json.ok:
            for name, cfg in (dig(self.claude_json.data, "mcpServers", {}) or {}).items():
                if isinstance(cfg, dict):
                    out.append(("user (~/.claude.json)", name, cfg))
            for name, cfg in (self.project_entry().get("mcpServers") or {}).items():
                if isinstance(cfg, dict):
                    out.append(("local (~/.claude.json, this repo)", name, cfg))
        return out


def load(home: Path, repo: Path, managed_dir: Path | None = None) -> ClaudeConfig:
    managed_dir = managed_dir or default_claude_managed_dir()
    managed_files: list[Loaded] = []
    errors: list[str] = []
    main = load_json(managed_dir / "managed-settings.json")
    if main.exists:
        managed_files.append(main)
    dropins = managed_dir / "managed-settings.d"
    if dropins.is_dir():
        for path in sorted(dropins.iterdir()):
            if path.name.startswith(".") or path.suffix != ".json":
                continue
            managed_files.append(load_json(path))
    managed: dict[str, Any] = {}
    for loaded in managed_files:
        if loaded.ok:
            managed = deep_merge(managed, loaded.data or {})
    cfg = ClaudeConfig(
        managed_dir=managed_dir,
        managed_files=managed_files,
        managed=managed,
        user=load_json(home / ".claude" / "settings.json"),
        project=load_json(repo / ".claude" / "settings.json"),
        local=load_json(repo / ".claude" / "settings.local.json"),
        mcp_json=load_json(repo / ".mcp.json"),
        claude_json=load_json(home / ".claude.json"),
        repo=repo,
        errors=errors,
    )
    for loaded in [*managed_files, cfg.user, cfg.project, cfg.local, cfg.mcp_json, cfg.claude_json]:
        if loaded.exists and loaded.error:
            errors.append(f"{loaded.path}: {loaded.error}")
    return cfg


def _result(cid: str, title: str, sev: Severity, passed: bool, detail: str, evidence=None) -> Result:
    return Result(cid, TOOL, title, sev, passed, detail, list(evidence or []))


def _admitted(name: str, server: dict[str, Any], allowlist: list[Any]) -> bool:
    entries = [e for e in allowlist if isinstance(e, dict)]
    has_command = any("serverCommand" in e for e in entries)
    has_url = any("serverUrl" in e for e in entries)
    if "command" in server and has_command:
        invocation = [server.get("command"), *(server.get("args") or [])]
        return any(e.get("serverCommand") == invocation for e in entries)
    if "url" in server and has_url:
        return any(fnmatch.fnmatchcase(str(server["url"]), str(e.get("serverUrl", ""))) for e in entries)
    return any(e.get("serverName") == name for e in entries)


def _sandbox_admin_required(cfg: ClaudeConfig) -> bool:
    return cfg.m("sandbox.allowUnsandboxedCommands") is False or cfg.m("sandbox.network.allowManagedDomainsOnly") is True


# ---- controls -------------------------------------------------------------


def cc01(cfg: ClaudeConfig) -> Result:
    title = "Managed settings file is present and valid"
    broken = [f for f in cfg.managed_files if f.error]
    if not cfg.managed_files:
        return _result("CC-01", title, Severity.HIGH, False, f"no managed-settings.json in {cfg.managed_dir}")
    if broken:
        names = ", ".join(f"{f.path.name}: {f.error}" for f in broken)
        return _result(
            "CC-01",
            title,
            Severity.HIGH,
            False,
            f"managed file could not be parsed ({names}); Claude Code refuses to start in this state",
        )
    policy_keys = set(cfg.managed) - CONTROL_KEYS
    if not policy_keys:
        return _result("CC-01", title, Severity.HIGH, False, "managed file has no policy keys, so it does not count")
    paths = [str(f.path) for f in cfg.managed_files]
    return _result("CC-01", title, Severity.HIGH, True, f"{len(policy_keys)} policy keys loaded", paths)


def cc02(cfg: ClaudeConfig) -> Result:
    title = "Bypass permissions mode is disabled by policy"
    if cfg.m("permissions.disableBypassPermissionsMode") == "disable":
        return _result("CC-02", title, Severity.CRITICAL, True, "managed permissions.disableBypassPermissionsMode = disable")
    evidence = []
    for name, data in cfg.layers():
        if dig(data, "permissions.defaultMode") == "bypassPermissions":
            evidence.append(f"{name}: permissions.defaultMode = bypassPermissions")
        if dig(data, "skipDangerousModePermissionPrompt") is True:
            evidence.append(f"{name}: skipDangerousModePermissionPrompt = true")
    detail = "bypass mode is still available (--dangerously-skip-permissions works)"
    if evidence:
        detail += "; settings already lean on it"
    return _result("CC-02", title, Severity.CRITICAL, False, detail, evidence)


def cc03(cfg: ClaudeConfig) -> Result:
    title = "Auto mode is disabled by policy"
    if cfg.m("disableAutoMode") == "disable" or cfg.m("permissions.disableAutoMode") == "disable":
        return _result("CC-03", title, Severity.MEDIUM, True, "managed disableAutoMode = disable")
    mode, source = cfg.effective("permissions.defaultMode", skip=())
    detail = "auto mode is available; it is the built-in default for terminal sessions on current versions"
    evidence = [f"{source}: permissions.defaultMode = {mode}"] if mode else []
    return _result("CC-03", title, Severity.MEDIUM, False, detail, evidence)


def cc04(cfg: ClaudeConfig) -> Result:
    title = "File tools cannot read credential files"
    deny = cfg.m("permissions.deny") or []
    missing = [label for label, options in REQUIRED_READ_DENY.items() if not any(o in deny for o in options)]
    if not missing:
        return _result("CC-04", title, Severity.HIGH, True, f"all {len(REQUIRED_READ_DENY)} required Read deny rules are in managed settings")
    elsewhere = [
        f"{name} denies {label}"
        for name, data in cfg.layers()
        if name != "managed"
        for label, options in REQUIRED_READ_DENY.items()
        if label in missing and any(o in (dig(data, "permissions.deny") or []) for o in options)
    ]
    detail = "managed permissions.deny is missing: " + ", ".join(missing)
    if elsewhere:
        detail += " (some are set in non-managed files, which a user can remove)"
    return _result("CC-04", title, Severity.HIGH, False, detail, elsewhere)


def cc05(cfg: ClaudeConfig) -> Result:
    title = "Only managed permission rules apply"
    if cfg.m("allowManagedPermissionRulesOnly") is True:
        return _result("CC-05", title, Severity.HIGH, True, "managed allowManagedPermissionRulesOnly = true")
    evidence = []
    for name, data in cfg.layers():
        if name == "managed":
            continue
        rules = dig(data, "permissions.allow") or []
        if rules:
            evidence.append(f"{name}: {len(rules)} allow rule(s)")
    return _result(
        "CC-05",
        title,
        Severity.HIGH,
        False,
        "user, project and local allow rules are honored alongside managed ones",
        evidence,
    )


def cc06(cfg: ClaudeConfig) -> Result:
    title = "Only managed hooks run"
    if cfg.m("allowManagedHooksOnly") is True:
        return _result("CC-06", title, Severity.MEDIUM, True, "managed allowManagedHooksOnly = true")
    evidence = []
    for name, data in cfg.layers():
        if name != "managed" and isinstance(data.get("hooks"), dict) and data["hooks"]:
            evidence.append(f"{name}: hooks for {', '.join(sorted(data['hooks']))}")
    detail = "user, project, local and plugin hooks can run"
    if any(e.startswith("project") for e in evidence):
        detail += "; the docs say repository hooks run in claude -p even in a folder that was never trusted"
    return _result("CC-06", title, Severity.MEDIUM, False, detail, evidence)


def cc07(cfg: ClaudeConfig) -> Result:
    title = "Secret-access hook is deployed from managed settings"
    groups = dig(cfg.managed, "hooks.PreToolUse") or []
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict):
            continue
        matcher = str(group.get("matcher", ""))
        names = {part.strip() for part in matcher.replace(",", "|").split("|")}
        covers = matcher in ("", "*") or {"Bash", "Read"} <= names
        for handler in group.get("hooks") or []:
            if not isinstance(handler, dict) or handler.get("type") != "command":
                continue
            words = [str(handler.get("command", "")), *[str(a) for a in handler.get("args") or []]]
            script = next((w for w in words if HOOK_SCRIPT_NAME in w), None)
            if not script:
                continue
            problems = []
            if not covers:
                problems.append(f"matcher '{matcher}' does not cover both Bash and Read")
            if handler.get("onFailure") != "block":
                problems.append("onFailure is not 'block', so a broken hook lets calls through")
            located = _locate_hook_script(cfg, script)
            if located is not None and not located.is_file():
                problems.append(f"hook script not found at {located}")
            if problems:
                return _result("CC-07", title, Severity.MEDIUM, False, "; ".join(problems))
            return _result("CC-07", title, Severity.MEDIUM, True, "PreToolUse hook configured with onFailure = block", [script])
    return _result("CC-07", title, Severity.MEDIUM, False, f"no managed PreToolUse hook runs {HOOK_SCRIPT_NAME}")


def _locate_hook_script(cfg: ClaudeConfig, script: str) -> Path | None:
    """Map a hook path under the default managed dir onto the audited managed dir."""
    path = Path(script)
    if not path.is_absolute():
        return None
    for platform in ("linux", "darwin", "win32"):
        try:
            return cfg.managed_dir / path.relative_to(default_claude_managed_dir(platform))
        except ValueError:
            continue
    return path


def cc08(cfg: ClaudeConfig) -> Result:
    title = "MCP servers are limited to a managed allowlist"
    allowlist = cfg.m("allowedMcpServers")
    locked = cfg.m("allowManagedMcpServersOnly") is True and isinstance(allowlist, list)
    servers = cfg.mcp_servers()
    if locked:
        blocked = [f"{scope}: {name}" for scope, name, s in servers if not _admitted(name, s, allowlist)]
        detail = f"allowlist has {len(allowlist)} entr{'y' if len(allowlist) == 1 else 'ies'}"
        if blocked:
            detail += f"; {len(blocked)} configured server(s) are blocked by it"
        return _result("CC-08", title, Severity.HIGH, True, detail, blocked)
    evidence = [f"{scope}: {name}" for scope, name, _ in servers]
    missing = []
    if cfg.m("allowManagedMcpServersOnly") is not True:
        missing.append("allowManagedMcpServersOnly is not true")
    if not isinstance(allowlist, list):
        missing.append("no managed allowedMcpServers list")
    return _result("CC-08", title, Severity.HIGH, False, "; ".join(missing), evidence)


def cc09(cfg: ClaudeConfig) -> Result:
    title = "Repository MCP servers cannot start without an admin decision"
    lock = cfg.m("allowManagedMcpServersOnly") is True and isinstance(cfg.m("allowedMcpServers"), list)
    project_servers = [name for scope, name, _ in cfg.mcp_servers() if scope.startswith("project")]
    approvers = []
    for name, data in cfg.layers():
        if name == "project" and not cfg.repo_trusted():
            continue
        if data.get("enableAllProjectMcpServers") is True:
            approvers.append(f"{name}: enableAllProjectMcpServers = true")
    if lock:
        detail = "the managed allowlist decides which servers load"
        if approvers or project_servers:
            detail += "; repository servers and approvals below are filtered by it"
        return _result("CC-09", title, Severity.MEDIUM, True, detail, approvers + [f".mcp.json: {n}" for n in project_servers])
    if not project_servers and not approvers:
        return _result("CC-09", title, Severity.MEDIUM, True, "no repository MCP servers and no auto-approval")
    detail = "repository MCP servers can start without an admin decision"
    if project_servers:
        detail += "; claude -p starts .mcp.json servers without asking (documented and seen in testing)"
    return _result("CC-09", title, Severity.MEDIUM, False, detail, approvers + [f".mcp.json: {n}" for n in project_servers])


def cc10(cfg: ClaudeConfig) -> Result:
    title = "Plugin sources and sideload flags are locked"
    problems = []
    if not isinstance(cfg.m("strictKnownMarketplaces"), list):
        problems.append("no managed strictKnownMarketplaces list")
    if cfg.m("disableSideloadFlags") is not True:
        problems.append("disableSideloadFlags is not true")
    if problems:
        return _result("CC-10", title, Severity.MEDIUM, False, "; ".join(problems))
    count = len(cfg.m("strictKnownMarketplaces"))
    return _result("CC-10", title, Severity.MEDIUM, True, f"{count} approved marketplace source(s); sideload flags rejected")


def cc11(cfg: ClaudeConfig) -> Result:
    title = "Bash sandbox is enforced"
    wanted = {"sandbox.enabled": True, "sandbox.failIfUnavailable": True, "sandbox.allowUnsandboxedCommands": False}
    missing = [f"{k} should be {str(v).lower()}" for k, v in wanted.items() if cfg.m(k) is not v]
    weakening = [
        f"{name}: {key} = true"
        for name, data in cfg.layers()
        for key in ("sandbox.enableWeakerNestedSandbox", "sandbox.enableWeakerNetworkIsolation", "sandbox.network.allowAllUnixSockets")
        if dig(data, key) is True
    ]
    if missing:
        return _result("CC-11", title, Severity.HIGH, False, "managed " + "; ".join(missing), weakening)
    detail = "managed sandbox is on, fails closed and has no unsandboxed retry"
    if weakening:
        return _result("CC-11", title, Severity.HIGH, False, detail + ", but weakening keys are set", weakening)
    return _result("CC-11", title, Severity.HIGH, True, detail)


def cc12(cfg: ClaudeConfig) -> Result:
    title = "Sandbox network allowlist is managed only"
    domains = cfg.m("sandbox.network.allowedDomains") or []
    if cfg.m("sandbox.network.allowManagedDomainsOnly") is True:
        broad = [d for d in domains if d in ("*", "*.*")]
        if broad:
            return _result("CC-12", title, Severity.HIGH, False, "the managed allowlist allows every domain", broad)
        return _result(
            "CC-12", title, Severity.HIGH, True, f"{len(domains)} managed domain(s); other domains are blocked without a prompt", list(domains)
        )
    return _result("CC-12", title, Severity.HIGH, False, "sandbox.network.allowManagedDomainsOnly is not true in managed settings")


def cc13(cfg: ClaudeConfig) -> Result:
    title = "Sandboxed commands cannot read credential directories"
    deny = [str(p).rstrip("/") for p in cfg.merged_list("sandbox.filesystem.denyRead")]
    deny = [p[:-3] if p.endswith("/**") else p for p in deny]
    for _, data in cfg.layers():
        for entry in dig(data, "sandbox.credentials.files") or []:
            if isinstance(entry, dict) and entry.get("mode") == "deny":
                deny.append(str(entry.get("path", "")).rstrip("/"))
    missing = [p for p in REQUIRED_SANDBOX_DENY_READ if p not in deny]
    if missing:
        return _result("CC-13", title, Severity.HIGH, False, "sandbox.filesystem.denyRead is missing: " + ", ".join(missing))
    return _result("CC-13", title, Severity.HIGH, True, f"{len(set(deny))} denied path(s) for sandboxed commands")


def cc14(cfg: ClaudeConfig) -> Result:
    title = "Credentials are scrubbed from subprocess environments"
    value, source = cfg.effective("env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB")
    if value == "1" and source == "managed":
        return _result("CC-14", title, Severity.MEDIUM, True, "managed env sets CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1")
    if value == "1":
        return _result("CC-14", title, Severity.MEDIUM, False, f"scrub is on only from {source} settings, which the user controls")
    return _result("CC-14", title, Severity.MEDIUM, False, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB is not set to 1")


def cc15(cfg: ClaudeConfig) -> Result:
    title = "No plaintext secrets in Claude Code config files"
    findings: list[str] = []
    sources: list[tuple[str, Loaded | None, Any]] = [
        ("managed", None, cfg.managed),
        ("user", cfg.user, None),
        ("project", cfg.project, None),
        ("local", cfg.local, None),
    ]
    for _name, loaded, data in sources:
        data = data if loaded is None else (loaded.data if loaded.ok else None)
        if not isinstance(data, dict):
            continue
        where = str(cfg.managed_dir) if loaded is None else str(loaded.path)
        for f in secrets.scan(data.get("env") or {}, "env"):
            findings.append(f"{where}: {f.key_path} ({f.reason})")
    if cfg.mcp_json.ok:
        for f in secrets.scan(cfg.mcp_json.data, ""):
            findings.append(f"{cfg.mcp_json.path}: {f.key_path} ({f.reason})")
    if cfg.claude_json.ok:
        data = cfg.claude_json.data or {}
        for f in secrets.scan(data.get("mcpServers") or {}, "mcpServers"):
            findings.append(f"{cfg.claude_json.path}: {f.key_path} ({f.reason})")
        projects = data.get("projects") or {}
        for path, entry in projects.items() if isinstance(projects, dict) else []:
            if isinstance(entry, dict):
                for f in secrets.scan(entry.get("mcpServers") or {}, f"projects[{json.dumps(path)}].mcpServers"):
                    findings.append(f"{cfg.claude_json.path}: {f.key_path} ({f.reason})")
    if findings:
        return _result("CC-15", title, Severity.CRITICAL, False, f"{len(findings)} value(s) look like secrets (values not shown)", findings)
    return _result("CC-15", title, Severity.CRITICAL, True, "no secret-looking values in env blocks or MCP server configs")


def cc16(cfg: ClaudeConfig) -> Result:
    title = f"Transcripts are kept {MAX_RETENTION_DAYS} days or less"
    value, source = cfg.effective("cleanupPeriodDays")
    days = value if isinstance(value, int) and not isinstance(value, bool) else DEFAULT_RETENTION_DAYS
    where = f"{source} cleanupPeriodDays = {value}" if source else f"not set, default {DEFAULT_RETENTION_DAYS}"
    return _result("CC-16", title, Severity.LOW, days <= MAX_RETENTION_DAYS, where)


def cc17(cfg: ClaudeConfig) -> Result:
    title = "Repository settings do not loosen the policy"
    open_items: list[str] = []
    closed: list[str] = []
    rules_lock = cfg.m("allowManagedPermissionRulesOnly") is True
    hooks_lock = cfg.m("allowManagedHooksOnly") is True
    mcp_lock = cfg.m("allowManagedMcpServersOnly") is True and isinstance(cfg.m("allowedMcpServers"), list)
    admin_sandbox = _sandbox_admin_required(cfg)
    managed_env = cfg.m("env") or {}

    def note(item: str, neutralised: bool, why: str) -> None:
        (closed if neutralised else open_items).append(f"{item} ({why})")

    for name, loaded in (("project", cfg.project), ("local", cfg.local)):
        if not loaded.ok:
            continue
        data = loaded.data or {}
        label = f"{name} {loaded.path.name}"
        if dig(data, "permissions.allow"):
            note(f"{label}: permissions.allow", rules_lock, "ignored: managed rules only" if rules_lock else "applies once the folder is trusted")
        if dig(data, "permissions.additionalDirectories"):
            note(
                f"{label}: permissions.additionalDirectories",
                rules_lock,
                "ignored: managed rules only" if rules_lock else "applies once the folder is trusted",
            )
        mode = dig(data, "permissions.defaultMode")
        if mode in ("bypassPermissions", "auto"):
            note(f"{label}: defaultMode = {mode}", True, "not honored from repository files")
        elif mode == "acceptEdits":
            managed_mode = cfg.m("permissions.defaultMode") is not None
            note(f"{label}: defaultMode = acceptEdits", managed_mode, "managed defaultMode wins" if managed_mode else "applies from any file")
        if isinstance(data.get("hooks"), dict) and data["hooks"]:
            note(
                f"{label}: hooks",
                hooks_lock,
                "blocked: managed hooks only" if hooks_lock else "repository hooks run, even in claude -p without trust",
            )
        if data.get("enableAllProjectMcpServers") is True or data.get("enabledMcpjsonServers"):
            note(
                f"{label}: approves .mcp.json servers",
                mcp_lock,
                "filtered by the managed MCP allowlist" if mcp_lock else "servers connect once approved",
            )
        if dig(data, "sandbox.enabled") is False:
            on = cfg.m("sandbox.enabled") is True
            note(f"{label}: sandbox.enabled = false", on, "managed value wins" if on else "turns the sandbox off")
        if dig(data, "sandbox.allowUnsandboxedCommands") is True:
            on = cfg.m("sandbox.allowUnsandboxedCommands") is False
            note(f"{label}: sandbox.allowUnsandboxedCommands = true", on, "managed value wins" if on else "re-enables the unsandboxed retry")
        for key in ("sandbox.excludedCommands", "sandbox.network.allowedDomains", "sandbox.filesystem.allowWrite"):
            if dig(data, key):
                note(f"{label}: {key}", admin_sandbox, "ignored: admin-required sandbox" if admin_sandbox else "widens the sandbox")
        for key in (
            "sandbox.enableWeakerNestedSandbox",
            "sandbox.enableWeakerNetworkIsolation",
            "sandbox.network.allowAllUnixSockets",
            "sandbox.network.allowLocalBinding",
        ):
            if dig(data, key) is True:
                note(f"{label}: {key} = true", admin_sandbox, "ignored: admin-required sandbox" if admin_sandbox else "weakens the sandbox")
        env = data.get("env") if isinstance(data.get("env"), dict) else {}
        for var in sorted(env):
            if var.upper().startswith(SENSITIVE_ENV) or var.upper() in SENSITIVE_ENV:
                overridden = var in managed_env
                note(
                    f"{label}: env {var}",
                    overridden,
                    "managed env sets the same variable" if overridden else "the docs do not list it among variables a repository cannot set",
                )
    if open_items:
        return _result("CC-17", title, Severity.MEDIUM, False, f"{len(open_items)} repository setting(s) loosen the policy", open_items + closed)
    if closed:
        return _result(
            "CC-17", title, Severity.MEDIUM, True, f"{len(closed)} loosening setting(s) found, all neutralised by managed settings", closed
        )
    return _result("CC-17", title, Severity.MEDIUM, True, "no loosening keys in repository settings")


CHECKS = [cc01, cc02, cc03, cc04, cc05, cc06, cc07, cc08, cc09, cc10, cc11, cc12, cc13, cc14, cc15, cc16, cc17]


def run(cfg: ClaudeConfig) -> list[Result]:
    return [check(cfg) for check in CHECKS]
