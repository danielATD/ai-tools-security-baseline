# Rollout plan

How I would roll this baseline out. Parts marked **(untested)** are plans,
not things I have done: I have no MDM tenant, no Windows test machine and no
fleet.

## 1. Before the pilot (week 0)

- Pick the versions to support: Claude Code 2.1.332 and Codex CLI 0.140.0 are
  what I tested. Several keys need a minimum version (the docs give one per
  key), so an older client can silently ignore part of the policy.
- Fill in what the baseline leaves empty on purpose: the approved MCP servers,
  plugin marketplaces and sandbox network domains. Each one gets an owner and
  a reason.
- Decide what happens on Windows. The Claude Code sandbox does not run on
  native Windows and `failIfUnavailable: true` stops Claude Code from
  starting there. Options from the docs: deploy the sandbox keys to macOS and
  Linux only, or move Windows users into WSL2. **(untested)**
- Run `aitools-audit --format json` on a handful of machines, read-only, to
  see the starting point.

## 2. Pilot (weeks 1 to 3)

- 5 to 10 volunteers from different teams, on macOS and Linux first.
- Deploy the three files and the hook, ask each person to run `/status` in
  Claude Code and check that `Setting sources` says
  `Enterprise managed settings (file)`, and run the auditor.
- Expect complaints about prompts. With auto mode off, no "always allow" and
  the environment scrub on, most Bash commands ask for approval. Collect which
  commands people approve most and decide, per command, whether it goes into a
  short managed allow list. Write down each decision.
- Expect blocked network calls from package installs and tests. Add domains
  one at a time, with a reason.
- Success means: no one needed bypass mode, the auditor passes on every pilot
  machine, and people still use the tools.

## 3. Deployment path per OS

All of this is **(untested)**: I describe the documented file locations and
the usual MDM mechanism, but I have not run it in Jamf or Intune.

| OS | Claude Code | Codex | Delivery |
| :- | :- | :- | :- |
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` and `hooks/` | `/etc/codex/requirements.toml`, `/etc/codex/managed_config.toml` | Jamf (or similar) policy that installs a package with the files, owned by root and not writable by the user, and re-installs it on a schedule. The docs also describe configuration profiles (`com.anthropic.claudecode`, and `com.openai.codex` with base64 TOML payloads); I would test those as a second step. |
| Linux | `/etc/claude-code/managed-settings.json` and `hooks/` | `/etc/codex/requirements.toml`, `/etc/codex/managed_config.toml` | Configuration management (Ansible or similar), files `root:root` mode `0644`. |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` (or the `HKLM\SOFTWARE\Policies\ClaudeCode` registry value) | `%ProgramData%\OpenAI\Codex\requirements.toml`; the docs put `managed_config.toml` in `~/.codex`, which the user can edit | Intune Win32 app or a remediation script. The hook path in `args` has to change, and Python has to be present. Not tested at all. |

The auditor's `--format oneline` prints one line. On the non-compliant
fixture with `--fail-on critical` it prints
`FAIL 5 control(s) at or above critical: CC-02,CC-15,CX-02,CX-04,CX-13 (failed total 30/31)`.
An MDM inventory script (a Jamf extension attribute, an Intune remediation
detection script) could run it and report that line. I have not tested it in
either, and each MDM expects its own output format, so the wrapper script
would need adjusting.

## 4. Exception process

- Request through the IT ticket queue: what, why, which machine, how long.
- Approved by the requester's manager and Security.
- Implemented as a separate managed file for that machine or group (for
  Claude Code, a drop-in in `managed-settings.d/`), never by giving the user
  write access to the managed files.
- 90 days maximum, with an expiry date in the ticket. The auditor's JSON
  output on that machine is attached at approval and at expiry.
- Common expected exceptions: a domain for a team's internal registry, an MCP
  server, `.env.example`-style files with another name, a machine without a
  keyring (Codex login storage).

## 5. Review cadence

- **Monthly:** collect auditor results from the fleet, list failing controls
  per machine, follow up on anything critical within a week.
- **On each tool release that IT approves:** re-read the changelog and the
  settings pages, re-run the tests in `tests/`, and repeat the live checks in
  `docs/verification.md` on a test machine. Both tools change fast; some docs I
  used describe behaviour newer than the versions I tested.
- **Every six months:** review the policy, the exceptions still open, and
  whether the network and MCP allowlists still match what teams use.

## 6. Rollback

Removing the managed files returns each tool to the user's own settings at
the next start (the docs say file changes are picked up on reload or at
start). Keep the previous version of each file in the MDM package so a bad
change can be reverted in one step. **(untested at fleet scale)**
