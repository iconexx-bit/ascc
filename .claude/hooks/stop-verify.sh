#!/usr/bin/env bash
# Claude Code Stop hook: run `just verify` before the agent may finish a turn.
#
# Hooks run on the host, outside the Bash sandbox, while the agent may edit
# src/ and tests/. Running pytest directly from here would execute agent-written
# code with the operator's privileges. Everything the repository controls
# (git, just, pytest) therefore runs inside bwrap: no network, empty home,
# read-only checkout, clean environment. No bwrap means no run, never a fallback.
#
# Red: block once; if still red after the retry, let the turn end and say so.
# Could not check: say NOT VERIFIED, never report it as green.
# Answers are JSON: with exit 2 Claude Code stops blocking when stderr contains
# "No such file", which pytest output often does.
# This is fast feedback. The gate is CI.
set -uo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)" || exit 1
STATE="$HOME/.local/state/ascc-stop-verify"
LIMIT=240            # seconds; the hook timeout in settings.json must be longer
RED_PHASE_MINUTES=240

started=$SECONDS
retry=unknown

# finish <outcome> [message for the operator]: log one line, end the turn
finish() {
  printf '%s\t%s\t%s\tretry=%s\n' "$(date -u +%FT%TZ)" "$1" "$((SECONDS - started))" "$retry" \
    >>"$STATE/log.tsv"
  [[ -z "${2:-}" ]] || jq -n --arg m "$2" '{systemMessage: $m}'
  exit 0
}

if ! command -v jq >/dev/null || ! (umask 077 && mkdir -p "$STATE"); then
  echo "stop-verify: NOT VERIFIED (jq or $STATE unavailable)" >&2
  exit 1
fi

retry="$(jq -r '.stop_hook_active | tostring' 2>/dev/null)" || retry=unknown
[[ "$retry" == true || "$retry" == false ]] || finish error "stop-verify: NOT VERIFIED (unexpected hook input)"

# TDD red phase: the operator runs `touch ~/.local/state/ascc-stop-verify/red-phase`.
# It expires, so a forgotten marker cannot switch the hook off for good.
if [[ -n "$(find "$STATE/red-phase" -mmin "-$RED_PHASE_MINUTES" 2>/dev/null)" ]]; then
  finish red-phase "stop-verify: skipped, red phase marker is set"
fi

[[ -x /usr/bin/bwrap ]] || finish error "stop-verify: NOT VERIFIED (/usr/bin/bwrap is missing)"

jail=(
  /usr/bin/bwrap --unshare-all --die-with-parent --new-session --clearenv
  --ro-bind /usr /usr
  --symlink usr/bin /bin --symlink usr/sbin /sbin
  --symlink usr/lib /lib --symlink usr/lib64 /lib64
  --ro-bind-try /etc/alternatives /etc/alternatives
  --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache
  --ro-bind-try /etc/passwd /etc/passwd
  --ro-bind-try /etc/group /etc/group
  --proc /proc --dev /dev --tmpfs /tmp
  --tmpfs "$HOME"
  --ro-bind-try "$HOME/.local/bin" "$HOME/.local/bin"
  --ro-bind-try "$HOME/.local/share/uv" "$HOME/.local/share/uv"
  --ro-bind "$ROOT" "$ROOT"
)
# Output goes back to the agent, so files it may not read must not be readable here.
while IFS= read -r -d '' path; do
  if [[ -d "$path" ]]; then jail+=(--tmpfs "$path"); else jail+=(--ro-bind /dev/null "$path"); fi
done < <(find "$ROOT" -path "$ROOT/.venv" -prune -o -path "$ROOT/.git" -prune -o \
  \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -path "$ROOT/secrets" \) -print0)
jail+=(
  --chdir "$ROOT"
  --setenv HOME "$HOME"
  --setenv PATH "$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
  --setenv LANG C.UTF-8
  --setenv GIT_OPTIONAL_LOCKS 0
  --setenv UV_NO_SYNC 1 --setenv UV_OFFLINE 1 --setenv UV_CACHE_DIR /tmp/uv-cache
  --setenv PYTHONDONTWRITEBYTECODE 1 --setenv PYTEST_ADDOPTS "-p no:cacheprovider"
)

# Same tree as the last green run: nothing to do.
# shellcheck disable=SC2016  # expands inside the jail
tree="$(timeout -k 5 30 "${jail[@]}" bash -c '
  set -euo pipefail
  { git rev-parse HEAD
    git status --porcelain=v1 -z
    git ls-files -z -co --exclude-standard | { xargs -0 sha256sum 2>/dev/null || true; }
  } | sha256sum | cut -d" " -f1' </dev/null 2>/dev/null)"
[[ "$tree" =~ ^[0-9a-f]{64}$ ]] || finish error "stop-verify: NOT VERIFIED (the jail did not start or git failed)"
[[ "$(cat "$STATE/last-green" 2>/dev/null)" != "$tree" ]] || finish unchanged

out="$(timeout -k 10 "$LIMIT" "${jail[@]}" just verify </dev/null 2>&1)"
rc=$?

if ((rc == 0)); then
  printf '%s\n' "$tree" >"$STATE/last-green"
  finish green
fi
((rc != 124 && rc != 137)) || finish timeout "stop-verify: NOT VERIFIED (just verify exceeded ${LIMIT}s)"
[[ "$retry" == false ]] || finish still-red "stop-verify: STILL RED after one retry (just verify rc=$rc). Do not commit."

printf '%s\tred\t%s\tretry=false\n' "$(date -u +%FT%TZ)" "$((SECONDS - started))" >>"$STATE/log.tsv"
jq -n --arg rc "$rc" --arg out "$(tail -n 60 <<<"$out" | tail -c 6000)" '{
  decision: "block",
  reason: ("`just verify` failed (rc=" + $rc + "). Fix the code within the scope of the current task. "
    + "Do not weaken, skip or delete tests. If a test itself looks wrong, or the fix is out of scope, "
    + "stop and report it instead.\n\n" + $out)
}'
