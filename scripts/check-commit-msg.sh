#!/usr/bin/env bash
# check-commit-msg.sh — single source of truth for the commit header format.
# Used by .githooks/commit-msg (local) and .github/workflows/commitlint.yml (CI).
#
# Usage:
#   check-commit-msg.sh --range BASE..HEAD   every non-merge commit in the range (CI)
#   check-commit-msg.sh --file MSGFILE       first non-comment line of a message file (hook)
#   check-commit-msg.sh --subject TEXT       a single subject line
#
# Header: type(scope)!: subject. Scope is free-form kebab-case: the fixed scope
# list went stale and rejected 117 of 153 commits on main. 100 = @commitlint/config-conventional.
set -euo pipefail

VALID_TYPES="feat|fix|docs|style|refactor|perf|test|build|chore|ci|security"
PATTERN="^($VALID_TYPES)(\([a-z0-9][a-z0-9-]*\))?!?: [^ ].*$"
MAX_HEADER=100

usage() { sed -n '2,10p' "$0" >&2; exit 2; }

is_valid() {
  local subject="$1"
  grep -qE "$PATTERN" <<<"$subject" && [ "${#subject}" -le "$MAX_HEADER" ]
}

[[ $# -eq 2 ]] || usage

failed=0
case "$1" in
  --subject)
    is_valid "$2" || { echo "❌ Invalid: $2" >&2; failed=1; }
    ;;
  --file)
    [[ -r "$2" ]] || { echo "error: cannot read $2" >&2; exit 2; }
    subject="$(awk '!/^#/ { print; exit }' "$2")"
    subject="${subject%$'\r'}"
    is_valid "$subject" || { echo "❌ Invalid: $subject" >&2; failed=1; }
    ;;
  --range)
    # Assignment form: a bad range (unknown SHA) must fail loudly, not pass as "no commits".
    commits="$(git rev-list --no-merges "$2")"
    while IFS= read -r commit; do
      [[ -n "$commit" ]] || continue
      subject="$(git log --format=%s -n 1 "$commit")"
      is_valid "$subject" || { echo "❌ Invalid: $subject" >&2; failed=1; }
    done <<<"$commits"
    ;;
  *) usage ;;
esac

if [[ "$failed" -ne 0 ]]; then
  echo "   Format: <type>(<scope>): <subject>, header <= $MAX_HEADER chars" >&2
  echo "   Types: $VALID_TYPES" >&2
  exit 1
fi
if [[ "$1" == "--range" ]]; then echo "✅ All commits valid"; fi
