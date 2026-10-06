#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p .lab
if [ -n "${HSM_KUBE_CONTEXT:-}" ]; then context=$HSM_KUBE_CONTEXT
elif [ -f .lab/kube-context ]; then context=$(cat .lab/kube-context)
else context=$(kubectl config current-context)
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
