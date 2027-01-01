#!/usr/bin/env bash
# Install the skills for Claude Code and/or Codex by copying them.
#
# Usage: ./install.sh [--target claude|codex|all] [--project DIR] [--only a,b] [--link]
#                     [--uninstall] [--dry-run] [--list]
#   --target     agent to install for (default: all)
#   --project    install in this repository instead of the user account
#   --only       comma-separated skill names
#   --link       symlink instead of copy, to follow updates of this folder
#   --uninstall  remove what this script installed
#
# A skill with the same name that this script did not install is never touched.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
src=$root/plugins/devsecops/skills
marker=.installed-by-devsecops-skills
target=all project='' only='' link=0 uninstall=0 dry=0

usage() { sed -n '2,13s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; }
fail() { echo "error: $*" >&2; exit 2; }

while (($#)); do
  case "$1" in
    --target | --project | --only)
      if (($# < 2)) || [[ -z $2 ]]; then fail "$1 needs a value"; fi
      case "$1" in --target) target=$2 ;; --project) project=$2 ;; --only) only=$2 ;; esac
      shift
      ;;
    --link) link=1 ;;
    --uninstall) uninstall=1 ;;
    --dry-run) dry=1 ;;
    --list) ls "$src"; exit 0 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; fail "unknown option: $1" ;;
  esac
  shift
done
[[ $target =~ ^(claude|codex|all)$ ]] || fail '--target must be claude, codex or all'

if [[ -n $project ]]; then
  [[ -d $project ]] || fail "$project is not a directory"
  base=$(cd "$project" && pwd) claude_dir=$base/.claude/skills
else
  base=$HOME claude_dir=${CLAUDE_CONFIG_DIR:-$HOME/.claude}/skills
fi
dests=()
[[ $target == codex ]] || dests+=("$claude_dir")
[[ $target == claude ]] || dests+=("$base/.agents/skills")

names=()
if [[ -n $only ]]; then
  IFS=, read -ra names <<<"$only"
  for name in "${names[@]}"; do
    [[ $name =~ ^[a-z0-9-]+$ && -d $src/$name ]] || fail "unknown skill: $name (see --list)"
  done
else
  for dir in "$src"/*/; do names+=("$(basename "$dir")"); done
fi

run() { if ((dry)); then echo "would run: $*"; else "$@"; fi; }
ours() { [[ -f $1/$marker && ! -L $1 ]] || [[ -L $1 && $(readlink "$1") == "$src/"* ]]; }

skipped=0
for dest in "${dests[@]}"; do
  count=0
  ((uninstall)) || run mkdir -p "$dest"
  for name in "${names[@]}"; do
    path=$dest/$name
    if [[ -e $path || -L $path ]]; then
      if ! ours "$path"; then
        ((uninstall)) || { echo "skipped: $path exists and was not installed by this script" >&2; skipped=1; }
        continue
      fi
      run rm -rf "$path"
    elif ((uninstall)); then
      continue
    fi
    if ((!uninstall)); then
      if ((link)); then
        run ln -s "$src/$name" "$path"
      else
        run cp -R "$src/$name" "$path"
        ((dry)) || : >"$path/$marker"
      fi
    fi
    count=$((count + 1))
  done
  if ((uninstall)); then verb=removed; else verb=installed; fi
  ((dry)) && verb="to be $verb"
  echo "$count skill(s) $verb: $dest"
done
exit "$skipped"
