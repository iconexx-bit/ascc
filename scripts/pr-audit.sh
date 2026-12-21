#!/usr/bin/env bash
# pr-audit.sh — read-only PR audit for ASCC pre-release checks.
# Shows: open PRs, CI check status per PR, Dependabot PRs.
# Only calls `gh pr list` (read). No writes, no merges.
#
# Usage:
#   scripts/pr-audit.sh [-r OWNER/REPO] [-n LIMIT] [--strict]
#     -r  repo (default: current git repo / $GH_REPO)
#     -n  max PRs to fetch (default 100)
#     --strict  exit 1 if any open PR has failing checks (release gate)
set -euo pipefail

REPO="${GH_REPO:-}"
LIMIT=100
STRICT=0

die() { echo "error: $*" >&2; exit 2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -r|--repo)  [[ $# -ge 2 ]] || die "$1 needs a value"; REPO="$2"; shift 2 ;;
    -n|--limit) [[ $# -ge 2 ]] || die "$1 needs a value"; LIMIT="$2"; shift 2 ;;
    --strict)   STRICT=1; shift ;;
    -h|--help)  sed -n '2,11p' "$0"; exit 0 ;;
    *)          die "unknown arg: $1" ;;
  esac
done

command -v gh >/dev/null 2>&1 || die "gh not found"
command -v jq >/dev/null 2>&1 || die "jq not found"
[[ "$LIMIT" =~ ^[0-9]+$ ]] || die "LIMIT must be a number"
if [[ -n "$REPO" ]]; then
  [[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die "REPO must be OWNER/REPO"
fi
gh auth status >/dev/null 2>&1 || die "gh is not authenticated (gh auth login)"

# Portable table aligner (column(1) is not installed everywhere)
tbl() {
  awk -F'\t' '{ for (i=1;i<=NF;i++) { if (length($i)>w[i]) w[i]=length($i); c[NR,i]=$i } n=NF; r=NR }
    END { for (j=1;j<=r;j++) { line=""; for (i=1;i<=n;i++) line = line sprintf("%-" w[i] "s  ", c[j,i]); sub(/ +$/,"",line); print line } }'
}

repo_args=()
[[ -n "$REPO" ]] && repo_args=(--repo "$REPO")

data="$(gh pr list ${repo_args[@]+"${repo_args[@]}"} \
  --state open --limit "$LIMIT" \
  --json number,title,author,isDraft,headRefName,updatedAt,statusCheckRollup,url)"

# jq: PR titles/branches are attacker-controlled -> strip control chars (terminal escape injection).
# shellcheck disable=SC2016
JQ_DEFS='
  def clean: tostring | gsub("[\u0000-\u001f\u007f]"; " ");
  def bad:  ((.conclusion // .state // "") | IN("FAILURE","TIMED_OUT","CANCELLED","ACTION_REQUIRED","STARTUP_FAILURE","ERROR"));
  def pend: ((.status // "") | IN("QUEUED","IN_PROGRESS","PENDING","WAITING","REQUESTED"))
            or ((.state // "") | IN("PENDING","EXPECTED"));
  def row: {
    n: .number,
    author: ((.author.login // "?") | clean),
    draft: .isDraft,
    total: ((.statusCheckRollup // []) | length),
    fail:  ([(.statusCheckRollup // [])[] | select(bad)]  | length),
    pend:  ([(.statusCheckRollup // [])[] | select(pend)] | length),
    title: (.title | clean | .[0:60]),
    updated: (.updatedAt | .[0:10])
  };
  def status: if .fail > 0 then "FAIL" elif .pend > 0 then "PENDING" elif .total == 0 then "NO-CHECKS" else "OK" end;
'

echo "== Open PRs${REPO:+ ($REPO)} =="
jq -r "$JQ_DEFS"'
  if length == 0 then "  (none)" else
  (["PR","STATUS","FAIL","PEND","DRAFT","AUTHOR","UPDATED","TITLE"] | @tsv),
  (.[] | row | [("#"+(.n|tostring)), status, .fail, .pend, .draft, .author, .updated, .title] | @tsv)
  end' <<<"$data" | tbl

echo
echo "== Dependabot PRs =="
jq -r "$JQ_DEFS"'
  [.[] | select((.author.login // "") | test("dependabot"; "i"))] as $d
  | if ($d|length) == 0 then "  (none)" else
    (["PR","STATUS","BRANCH","TITLE"] | @tsv),
    ($d[] | . as $pr | row | [("#"+(.n|tostring)), status, ($pr.headRefName | clean | .[0:40]), .title] | @tsv)
    end' <<<"$data" | tbl

fail_prs="$(jq -r "$JQ_DEFS"'[.[] | row | select(.fail > 0) | .n] | length' <<<"$data")"
total_prs="$(jq -r 'length' <<<"$data")"
echo
echo "== Summary: ${total_prs} open, ${fail_prs} with failing checks =="

if [[ "$STRICT" -eq 1 && "$fail_prs" -gt 0 ]]; then
  echo "STRICT: release gate FAILED" >&2
  exit 1
fi
