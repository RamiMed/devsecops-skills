#!/usr/bin/env bash
# Collect read-only Kubernetes diagnostics for a namespace into a directory.
# Usage: collect_diagnostics.sh -n NAMESPACE [-c CONTEXT] [-l LABEL_SELECTOR] [-o OUTPUT_DIR]
# Only runs get, describe, logs, top, rollout history and version. Secret objects are never
# read, but logs and environment values can hold sensitive data: review before sharing.
set -euo pipefail

usage() { sed -n '2,5s/^# //p' "$0"; }

namespace='' context='' selector='' out=''
while getopts 'n:c:l:o:h' opt; do
  case "$opt" in
    n) namespace=$OPTARG ;;
    c) context=$OPTARG ;;
    l) selector=$OPTARG ;;
    o) out=$OPTARG ;;
    h) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[[ -n $namespace ]] || { usage >&2; exit 2; }
command -v kubectl >/dev/null || { echo 'error: kubectl not found' >&2; exit 2; }
[[ -n $context ]] || context=$(kubectl config current-context)
out=${out:-"k8s-diagnostics-$namespace-$(date -u +%Y%m%dT%H%M%SZ)"}
umask 077
mkdir -p "$out/logs"

k() { kubectl --context "$context" --request-timeout=20s "$@"; }
# A forbidden or missing resource must not stop the collection: keep the error in the file.
save() { local file=$1; shift; k "$@" >"$out/$file" 2>&1 || echo "warning: failed: kubectl $*" >&2; }

select_args=()
[[ -z $selector ]] || select_args=(-l "$selector")

echo "context=$context namespace=$namespace selector=${selector:-<all>}" | tee "$out/scope.txt"
k get namespace "$namespace" -o name >/dev/null

save version.txt version
save nodes.txt get nodes -o wide
save events.txt -n "$namespace" get events --sort-by=.lastTimestamp
save workloads.txt -n "$namespace" get deploy,sts,ds,job,cronjob,hpa,pdb -o wide
save pods.txt -n "$namespace" get pods -o wide "${select_args[@]}"
save pods-describe.txt -n "$namespace" describe pods "${select_args[@]}"
save network.txt -n "$namespace" get svc,ingress,endpointslices,networkpolicy -o wide
save storage.txt -n "$namespace" get pvc -o wide
save quota.txt -n "$namespace" describe resourcequota,limitrange
save top.txt -n "$namespace" top pods --containers
save rollout.txt -n "$namespace" rollout history deploy

while read -r pod; do
  [[ -n $pod ]] || continue
  name=${pod#pod/}
  k -n "$namespace" logs "$name" --all-containers --prefix --tail=300 >"$out/logs/$name.log" 2>&1 || true
  # The logs of the crashed container are usually the ones that explain the restart.
  k -n "$namespace" logs "$name" --all-containers --prefix --tail=300 --previous \
    >"$out/logs/$name.previous.log" 2>/dev/null || rm -f "$out/logs/$name.previous.log"
done < <(k -n "$namespace" get pods "${select_args[@]}" -o name)

echo "written to $out"
