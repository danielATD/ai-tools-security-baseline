"""Codex CLI checks.

Sources and precedence follow
https://learn.chatgpt.com/docs/enterprise/managed-configuration.md and
https://learn.chatgpt.com/docs/config-file/config-advanced.md:

* requirements.toml constrains values. When a configured value is not in an
  allowed list, the client falls back to a compatible value.
* defaults: managed_config.toml > project .codex/config.toml (only when the
  project is trusted) > ~/.codex/config.toml. managed_config.toml also wins
  over -c flags at startup.

Requirements delivered from the cloud or through macOS MDM, and permission
profiles, are not evaluated by this tool.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aitools_audit import secrets
from aitools_audit.files import Loaded, dig, load_toml
from aitools_audit.model import Result, Severity
from aitools_audit.paths import codex_managed_config_path, default_codex_system_dir

TOOL = "codex"

REQUIRED_DENY_READ = ("~/.ssh", "~/.aws", "~/.kube", "~/.config/gcloud")
SAFE_CREDENTIAL_STORES = ("keyring", "ephemeral")


@dataclass
class CodexConfig:
    system_dir: Path
    requirements: Loaded
    managed_config: Loaded
    user: Loaded
    project: Loaded
    repo: Path
    codex_home: Path
    errors: list[str] = field(default_factory=list)

    @property
    def req(self) -> dict[str, Any]:
        return self.requirements.data if self.requirements.ok else {}

    def project_trusted(self) -> bool:
        projects = dig(self.user.data, "projects", {}) if self.user.ok else {}
        if not isinstance(projects, dict):
            return False
        entry = projects.get(str(self.repo.resolve()))
        return isinstance(entry, dict) and entry.get("trust_level") == "trusted"

    def layers(self) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        if self.managed_config.ok:
            out.append(("managed_config.toml", self.managed_config.data or {}))
        if self.project.ok and self.project_trusted():
            out.append(("project .codex/config.toml", self.project.data or {}))
        if self.user.ok:
            out.append(("~/.codex/config.toml", self.user.data or {}))
        return out

    def configured(self, dotted: str) -> tuple[Any, str | None]:
        for name, data in self.layers():
            value = dig(data, dotted)
            if value is not None:
                return value, name
        return None, None

    def allowed(self, key: str) -> list[Any] | None:
        value = self.req.get(key)
        return value if isinstance(value, list) else None

    def effective_with_requirement(self, dotted: str, req_key: str) -> tuple[Any, str | None, bool]:
        """Return (value, source, blocked_by_requirements)."""
        value, source = self.configured(dotted)
        allowed = self.allowed(req_key)
        blocked = value is not None and allowed is not None and value not in allowed
        return value, source, blocked

    def mcp_servers(self) -> list[tuple[str, str, dict[str, Any]]]:
        out = []
        for name, data in self.layers():
            for server, cfg in (data.get("mcp_servers") or {}).items():
                if isinstance(cfg, dict):
                    out.append((name, server, cfg))
        return out


def load(home: Path, repo: Path, system_dir: Path | None = None) -> CodexConfig:
    system_dir = system_dir or default_codex_system_dir()
    codex_home = home / ".codex"
    cfg = CodexConfig(
        system_dir=system_dir,
        requirements=load_toml(system_dir / "requirements.toml"),
        managed_config=load_toml(codex_managed_config_path(system_dir, home)),
        user=load_toml(codex_home / "config.toml"),
        project=load_toml(repo / ".codex" / "config.toml"),
        repo=repo,
        codex_home=codex_home,
    )
    for loaded in (cfg.requirements, cfg.managed_config, cfg.user, cfg.project):
        if loaded.exists and loaded.error:
            cfg.errors.append(f"{loaded.path}: {loaded.error}")
    return cfg


def _result(cid: str, title: str, sev: Severity, passed: bool, detail: str, evidence=None) -> Result:
    return Result(cid, TOOL, title, sev, passed, detail, list(evidence or []))


def _value_matches(rule: Any, actual: Any) -> bool:
    """Match one documented identity rule: exact, prefix or full-value regex."""
    if isinstance(rule, str):
        return actual == rule
    if not isinstance(rule, dict) or not isinstance(actual, str):
        return False
    mode = rule.get("match", "exact")
    if mode == "exact":
        return actual == rule.get("value")
    if mode == "prefix":
        return actual.startswith(str(rule.get("value", "")))
    if mode == "regex":
        try:
            return re.fullmatch(str(rule.get("expression", "")), actual) is not None
        except re.error:
            return False
    return False


def _server_approved(name: str, server: dict[str, Any], approved: dict[str, Any]) -> bool:
    """Name and identity must both match, per the managed-configuration docs."""
    entry = approved.get(name)
    identity = entry.get("identity") if isinstance(entry, dict) else None
    if not isinstance(identity, dict):
        return False
    if "command" in identity:
        want = identity["command"]
        if isinstance(want, str):
            # The string form matches only the command, not args, cwd or env.
            return server.get("command") == want
        if isinstance(want, dict):
            if server.get("command") != want.get("executable"):
                return False
            rules = want.get("args")
            if rules is None:
                return True
            args = server.get("args") or []
            return len(rules) == len(args) and all(_value_matches(r, a) for r, a in zip(rules, args, strict=True))
        return False
    if "url" in identity:
        return _value_matches(identity["url"], server.get("url"))
    return False


# ---- controls -------------------------------------------------------------


def cx01(cfg: CodexConfig) -> Result:
    title = "requirements.toml is present and valid"
    r = cfg.requirements
    if not r.exists:
        return _result("CX-01", title, Severity.HIGH, False, f"no requirements.toml in {cfg.system_dir}")
    if r.error:
        return _result("CX-01", title, Severity.HIGH, False, f"requirements.toml could not be parsed ({r.error})")
    return _result("CX-01", title, Severity.HIGH, True, f"{len(r.data or {})} top-level requirement(s)", [str(r.path)])


def cx02(cfg: CodexConfig) -> Result:
    title = "Full-access sandbox is not allowed"
    allowed = cfg.allowed("allowed_sandbox_modes")
    if allowed is None:
        return _result("CX-02", title, Severity.CRITICAL, False, "allowed_sandbox_modes is not set, so danger-full-access and --yolo are allowed")
    if "danger-full-access" in allowed:
        return _result("CX-02", title, Severity.CRITICAL, False, "allowed_sandbox_modes includes danger-full-access", [str(allowed)])
    return _result("CX-02", title, Severity.CRITICAL, True, f"allowed_sandbox_modes = {allowed}")


def cx03(cfg: CodexConfig) -> Result:
    title = "'Never ask' approvals are not allowed"
    allowed = cfg.allowed("allowed_approval_policies")
    if allowed is None:
        return _result("CX-03", title, Severity.HIGH, False, "allowed_approval_policies is not set, so approval_policy = never is allowed")
    if "never" in allowed:
        return _result("CX-03", title, Severity.HIGH, False, "allowed_approval_policies includes never", [str(allowed)])
    return _result("CX-03", title, Severity.HIGH, True, f"allowed_approval_policies = {allowed}")


def cx04(cfg: CodexConfig) -> Result:
    title = "Effective sandbox mode is not full access"
    value, source, blocked = cfg.effective_with_requirement("sandbox_mode", "allowed_sandbox_modes")
    if value is None:
        return _result("CX-04", title, Severity.CRITICAL, True, "sandbox_mode not set; Codex picks read-only or workspace-write")
    if value == "danger-full-access" and not blocked:
        return _result("CX-04", title, Severity.CRITICAL, False, f"{source} sets sandbox_mode = danger-full-access")
    if blocked:
        return _result("CX-04", title, Severity.CRITICAL, True, f"{source} sets {value}, but requirements block it and Codex falls back")
    return _result("CX-04", title, Severity.CRITICAL, True, f"sandbox_mode = {value} ({source})")


def cx05(cfg: CodexConfig) -> Result:
    title = "Effective approval policy is not 'never'"
    value, source, blocked = cfg.effective_with_requirement("approval_policy", "allowed_approval_policies")
    if isinstance(value, dict):
        return _result("CX-05", title, Severity.HIGH, True, f"granular approval policy in {source}; review its categories by hand")
    if value == "never" and not blocked:
        sandbox, _, sb_blocked = cfg.effective_with_requirement("sandbox_mode", "allowed_sandbox_modes")
        detail = f"{source} sets approval_policy = never"
        if sandbox == "danger-full-access" and not sb_blocked:
            detail += " together with danger-full-access: commands run unsandboxed with no prompt"
        return _result("CX-05", title, Severity.HIGH, False, detail)
    if blocked:
        return _result("CX-05", title, Severity.HIGH, True, f"{source} sets {value}, but requirements block it and Codex falls back")
    if value is None:
        return _result("CX-05", title, Severity.HIGH, True, "approval_policy not set")
    return _result("CX-05", title, Severity.HIGH, True, f"approval_policy = {value} ({source})")


def cx06(cfg: CodexConfig) -> Result:
    title = "Sandbox network access is off"
    sandbox, _, sb_blocked = cfg.effective_with_requirement("sandbox_mode", "allowed_sandbox_modes")
    if sandbox == "danger-full-access" and not sb_blocked:
        return _result("CX-06", title, Severity.HIGH, False, "full-access sandbox has no network restriction")
    value, source = cfg.configured("sandbox_workspace_write.network_access")
    if value is True:
        return _result("CX-06", title, Severity.HIGH, False, f"{source} sets sandbox_workspace_write.network_access = true")
    if cfg.configured("default_permissions")[0] is not None or cfg.configured("permissions")[0] is not None:
        return _result("CX-06", title, Severity.HIGH, True, "network_access not enabled; permission profiles are set and not evaluated by this tool")
    where = f"{source} sets false" if source else "not set, default false"
    return _result("CX-06", title, Severity.HIGH, True, where)


def cx07(cfg: CodexConfig) -> Result:
    title = "Sandboxed commands cannot read credential directories"
    deny = dig(cfg.req, "permissions.filesystem.deny_read") or []
    deny = [str(p).rstrip("/") for p in deny] if isinstance(deny, list) else []
    missing = [p for p in REQUIRED_DENY_READ if p not in deny]
    if missing:
        return _result("CX-07", title, Severity.HIGH, False, "requirements deny_read is missing: " + ", ".join(missing))
    return _result("CX-07", title, Severity.HIGH, True, f"{len(deny)} path(s) in requirements deny_read")


def cx08(cfg: CodexConfig) -> Result:
    title = "Secret-named variables are not passed to commands"
    inherit, inherit_src = cfg.configured("shell_environment_policy.inherit")
    ide, ide_src = cfg.configured("shell_environment_policy.ignore_default_excludes")
    if inherit == "none":
        return _result("CX-08", title, Severity.MEDIUM, True, f"shell_environment_policy.inherit = none ({inherit_src})")
    if ide is False:
        return _result("CX-08", title, Severity.MEDIUM, True, f"ignore_default_excludes = false ({ide_src})")
    detail = "ignore_default_excludes is true or unset (docs: default true), so variables named *KEY*, *SECRET*, *TOKEN* reach commands"
    return _result("CX-08", title, Severity.MEDIUM, False, detail)


def cx09(cfg: CodexConfig) -> Result:
    title = "MCP servers are limited to an approved list"
    approved = cfg.req.get("mcp_servers")
    servers = cfg.mcp_servers()
    if isinstance(approved, dict):
        blocked = [f"{src}: {name}" for src, name, s in servers if not _server_approved(name, s, approved)]
        detail = f"{len(approved)} approved server(s)"
        if blocked:
            detail += f"; {len(blocked)} configured server(s) will be disabled"
        return _result("CX-09", title, Severity.HIGH, True, detail, blocked)
    return _result("CX-09", title, Severity.HIGH, False, "no mcp_servers allowlist in requirements", [f"{s}: {n}" for s, n, _ in servers])


def cx10(cfg: CodexConfig) -> Result:
    title = "Live web search is not allowed"
    allowed = cfg.allowed("allowed_web_search_modes")
    if allowed is None:
        return _result("CX-10", title, Severity.MEDIUM, False, "allowed_web_search_modes is not set")
    if "live" in allowed:
        return _result("CX-10", title, Severity.MEDIUM, False, "allowed_web_search_modes includes live", [str(allowed)])
    return _result("CX-10", title, Severity.MEDIUM, True, f"allowed_web_search_modes = {allowed}")


def cx11(cfg: CodexConfig) -> Result:
    title = "CLI login is not stored in a plain file"
    req_value = cfg.req.get("cli_auth_credentials_store")
    value, source = (req_value, "requirements.toml") if req_value else cfg.configured("cli_auth_credentials_store")
    auth_file = cfg.codex_home / "auth.json"
    evidence = []
    if auth_file.is_file() and auth_file.stat().st_size > 0:
        evidence.append(f"{auth_file} exists (contents not read)")
    if value in SAFE_CREDENTIAL_STORES and not evidence:
        detail = f"cli_auth_credentials_store = {value} ({source})"
        if source == "requirements.toml":
            detail += "; note: Codex 0.140.0 did not enforce this key from requirements.toml in testing"
        return _result("CX-11", title, Severity.MEDIUM, True, detail)
    if value in SAFE_CREDENTIAL_STORES:
        return _result("CX-11", title, Severity.MEDIUM, False, f"store is {value}, but an old file-based login is still on disk", evidence)
    where = f"{source} sets {value}" if source else "not set (docs: default is file)"
    return _result("CX-11", title, Severity.MEDIUM, False, f"credentials can be kept in auth.json: {where}", evidence)


def cx12(cfg: CodexConfig) -> Result:
    title = "Prompt history is not written to disk"
    value, source = cfg.configured("history.persistence")
    if value == "none":
        return _result("CX-12", title, Severity.LOW, True, f"history.persistence = none ({source})")
    where = f"{source} sets {value}" if source else "not set, default save-all"
    return _result("CX-12", title, Severity.LOW, False, where)


def cx13(cfg: CodexConfig) -> Result:
    title = "No plaintext secrets in Codex config files"
    findings = []
    for loaded in (cfg.managed_config, cfg.user, cfg.project):
        if loaded.ok:
            for f in secrets.scan(loaded.data or {}):
                findings.append(f"{loaded.path}: {f.key_path} ({f.reason})")
    if findings:
        return _result("CX-13", title, Severity.CRITICAL, False, f"{len(findings)} value(s) look like secrets (values not shown)", findings)
    return _result("CX-13", title, Severity.CRITICAL, True, "no secret-looking values in config files")


def cx14(cfg: CodexConfig) -> Result:
    title = "Repository config does not loosen the policy"
    if not cfg.project.ok:
        return _result("CX-14", title, Severity.MEDIUM, True, "no readable .codex/config.toml in the repository")
    data = cfg.project.data or {}
    trusted = cfg.project_trusted()
    managed = cfg.managed_config.data if cfg.managed_config.ok else {}
    open_items, closed = [], []

    def note(item: str, neutralised: bool, why: str) -> None:
        (closed if neutralised else open_items).append(f"{item} ({why})")

    checks = [
        ("sandbox_mode", lambda v: v == "danger-full-access", "allowed_sandbox_modes"),
        ("approval_policy", lambda v: v == "never", "allowed_approval_policies"),
        ("web_search", lambda v: v == "live", "allowed_web_search_modes"),
    ]
    for key, loosens, req_key in checks:
        value = data.get(key)
        if value is not None and loosens(value):
            allowed = cfg.allowed(req_key)
            blocked = allowed is not None and value not in allowed
            why = "not loaded: project not trusted" if not trusted else ("blocked by requirements" if blocked else "applies")
            note(f"{key} = {value}", (not trusted) or blocked, why)
    for key in ("sandbox_workspace_write.network_access", "shell_environment_policy.ignore_default_excludes"):
        if dig(data, key) is True:
            overridden = dig(managed, key) is not None
            why = "not loaded: project not trusted" if not trusted else ("managed_config.toml wins" if overridden else "applies")
            note(f"{key} = true", (not trusted) or overridden, why)
    if dig(data, "shell_environment_policy.inherit") == "all":
        overridden = dig(managed, "shell_environment_policy.inherit") is not None
        why = "not loaded: project not trusted" if not trusted else ("managed_config.toml wins" if overridden else "applies")
        note("shell_environment_policy.inherit = all", (not trusted) or overridden, why)
    if dig(data, "sandbox_workspace_write.writable_roots"):
        note("sandbox_workspace_write.writable_roots", not trusted, "not loaded: project not trusted" if not trusted else "adds writable paths")
    approved = cfg.req.get("mcp_servers")
    for name, server in (data.get("mcp_servers") or {}).items():
        ok = isinstance(approved, dict) and _server_approved(name, server if isinstance(server, dict) else {}, approved)
        disabled = isinstance(approved, dict) and not ok
        why = (
            "not loaded: project not trusted"
            if not trusted
            else ("disabled by requirements" if disabled else ("approved by requirements" if ok else "starts with the project"))
        )
        note(f"mcp_servers.{name}", (not trusted) or isinstance(approved, dict), why)
    if open_items:
        return _result("CX-14", title, Severity.MEDIUM, False, f"{len(open_items)} repository setting(s) loosen the policy", open_items + closed)
    if closed:
        return _result("CX-14", title, Severity.MEDIUM, True, f"{len(closed)} loosening setting(s) found, all neutralised", closed)
    return _result("CX-14", title, Severity.MEDIUM, True, "no loosening keys in repository config")


CHECKS = [cx01, cx02, cx03, cx04, cx05, cx06, cx07, cx08, cx09, cx10, cx11, cx12, cx13, cx14]


def run(cfg: CodexConfig) -> list[Result]:
    return [check(cfg) for check in CHECKS]
