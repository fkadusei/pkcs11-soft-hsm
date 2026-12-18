#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p .lab
if [ -e .lab/retained-store.json ]; then
  printf 'Retained recovery is configured; use labctl start and the recorded store guard. Generic deployment is refused.\n' >&2
  exit 1
fi
had_target=false
if [ -f .lab/kube-context ]; then had_target=true; fi
if [ -n "${HSM_KUBE_CONTEXT:-}" ]; then context=$HSM_KUBE_CONTEXT
elif [ -f .lab/kube-context ]; then context=$(cat .lab/kube-context)
else context=$(kubectl config current-context)
fi
if [ "$had_target" = true ] && ! kubectl --context "$context" -n hsm-lab get pvc hsm-data >/dev/null 2>&1; then
  printf 'Saved lab target has no HSM PVC. Deployment refused to prevent an empty replacement store; use the recovery runbook.\n' >&2
  exit 1
fi
printf '%s\n' "$context" > .lab/kube-context
case "$context" in
  kind-*) cluster=${context#kind-}; kind load docker-image hsm-lab/server:local hsm-lab/client:local --name "$cluster" ;;
  docker-desktop) : ;;
  *) printf 'Unsupported automatic image loading for context %s. See Operator Guide.\n' "$context" >&2; exit 1 ;;
esac
kubectl --context "$context" apply -f deploy/kubernetes.yaml
kubectl --context "$context" -n hsm-lab rollout restart deployment/hsm-lab
kubectl --context "$context" -n hsm-lab rollout status deployment/hsm-lab --timeout=180s
printf '\nRun make serve to open the console and documentation on http://localhost:8084\n'
