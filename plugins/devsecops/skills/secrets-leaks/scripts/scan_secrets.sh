#!/usr/bin/env bash
# Scan for leaked secrets with gitleaks, always redacted.
# Usage: scan_secrets.sh history|staged|files [PATH] [REPORT.json]
#   history  every commit of every local branch and tag
#   staged   what is about to be committed
#   files    files on disk, including ignored and untracked ones
# Exit codes: 0 clean, 1 secrets found, 2 error.
set -euo pipefail

mode=${1:-} path=${2:-.} report=${3:-}
case "$mode" in
  history) args=(git --log-opts=--all) ;;
  staged) args=(git --staged) ;;
  files) args=(dir) ;;
  *) sed -n '2,7s/^# //p' "$0" >&2; exit 2 ;;
esac
command -v gitleaks >/dev/null || { echo 'error: gitleaks 8.19 or later is required' >&2; exit 2; }
[[ -e $path ]] || { echo "error: $path does not exist" >&2; exit 2; }
if [[ $mode == history && $(git -C "$path" rev-parse --is-shallow-repository) == true ]]; then
  echo 'error: shallow clone, history is incomplete; run: git fetch --unshallow' >&2
  exit 2
fi
[[ -z $report ]] || args+=(--report-format json --report-path "$report")

# A distinct exit code separates "leaks found" from a gitleaks failure.
status=0
gitleaks "${args[@]}" --redact --no-banner --verbose --exit-code 10 "$path" || status=$?
case "$status" in
  0) echo 'no secret found' ;;
  10) echo 'secrets found' >&2; exit 1 ;;
  *) echo "error: gitleaks failed with status $status" >&2; exit 2 ;;
esac
