"""Command line entry point: aitools-audit / python -m aitools_audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from aitools_audit import __version__, claude, codex
from aitools_audit.model import Audit, Severity
from aitools_audit.report import render_json, render_oneline, render_table

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aitools-audit",
        description=(
            "Check this workstation's Claude Code and Codex CLI configuration against the "
            "AI tools security baseline. Read-only: no writes, no network."
        ),
    )
    p.add_argument("--home", type=Path, default=Path.home(), help="home directory to audit (default: yours)")
    p.add_argument("--repo", type=Path, default=Path.cwd(), help="repository to audit project settings for (default: current dir)")
    p.add_argument(
        "--claude-managed-dir", type=Path, default=None, help="directory holding managed-settings.json (default: the OS path from the docs)"
    )
    p.add_argument(
        "--codex-system-dir",
        type=Path,
        default=None,
        help="directory holding requirements.toml and managed_config.toml (default: the OS path from the docs)",
    )
    p.add_argument("--tool", choices=["all", "claude", "codex"], default="all")
    p.add_argument("--format", choices=["table", "json", "oneline"], default="table")
    p.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "none"],
        default="high",
        help="exit 1 when a control at or above this severity fails (default: high)",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="table: show detail for passing controls too")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def run_audit(args: argparse.Namespace) -> Audit:
    home = args.home.expanduser().resolve()
    repo = args.repo.expanduser().resolve()
    results, sources, errors = [], [], []
    notes = ["MDM profiles, the Windows registry and server- or cloud-delivered policy are not read; only files are."]
    if args.tool in ("all", "claude"):
        cfg = claude.load(home, repo, args.claude_managed_dir)
        results += claude.run(cfg)
        errors += cfg.errors
        sources += [str(f.path) for f in cfg.managed_files]
        sources += [str(x.path) for x in (cfg.user, cfg.project, cfg.local, cfg.mcp_json, cfg.claude_json) if x.exists]
    if args.tool in ("all", "codex"):
        cfg = codex.load(home, repo, args.codex_system_dir)
        results += codex.run(cfg)
        errors += cfg.errors
        sources += [str(x.path) for x in (cfg.requirements, cfg.managed_config, cfg.user, cfg.project) if x.exists]
        if cfg.project.exists and not cfg.project_trusted():
            notes.append("The repository's .codex/config.toml is not loaded by Codex because the project is not trusted.")
    return Audit(results=results, sources=sources, errors=errors, notes=notes)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code not in (0, None) else EXIT_OK
    threshold = None if args.fail_on == "none" else Severity.parse(args.fail_on)
    audit = run_audit(args)
    if args.format == "json":
        print(render_json(audit, threshold))
    elif args.format == "oneline":
        print(render_oneline(audit, threshold))
    else:
        print(render_table(audit, verbose=args.verbose))
    return EXIT_FAIL if audit.failing(threshold) else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
