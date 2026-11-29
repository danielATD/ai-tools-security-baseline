#!/bin/bash
# Run a command with a test directory mounted at /etc/<name>, without touching
# the real /etc. Linux only; needs bubblewrap and unprivileged user namespaces.
#
#   scripts/with-fake-etc.sh <dir> <name> -- <command> [args...]
#
# Example:
#   scripts/with-fake-etc.sh ./test-etc/codex codex -- codex mcp list
#
# The command sees a private /etc: a tmpfs that re-exposes every real /etc
# entry read-only, plus <dir> at /etc/<name>. The rest of the filesystem and
# the network are shared with the host. Nothing outside the namespace changes.
set -euo pipefail
if [ "$#" -lt 4 ] || [ "$3" != "--" ]; then
  echo "usage: $0 <dir> <name> -- <command> [args...]" >&2
  exit 2
fi
src="$(cd "$1" && pwd)"
name="$2"
shift 3
args=(--dev-bind / / --tmpfs /etc)
for entry in /etc/* /etc/.[!.]*; do
  [ -e "$entry" ] || [ -L "$entry" ] || continue
  base="$(basename "$entry")"
  [ "$base" = "$name" ] && continue
  if [ -L "$entry" ]; then
    args+=(--symlink "$(readlink "$entry")" "/etc/$base")
  else
    args+=(--ro-bind "$entry" "/etc/$base")
  fi
done
args+=(--ro-bind "$src" "/etc/$name")
exec bwrap "${args[@]}" -- "$@"
