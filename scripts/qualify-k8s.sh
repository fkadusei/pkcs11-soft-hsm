#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p outputs
context=${HSM_KUBE_CONTEXT:-$(cat .lab/kube-context)}
kubectl --context "$context" -n hsm-lab exec deployment/hsm-lab -c hsm -- cat /data/bootstrap-admin.key |
  kubectl --context "$context" -n hsm-lab exec -i deployment/hsm-lab -c client -- python3 /opt/tests/qualify.py "$@"
kubectl --context "$context" -n hsm-lab exec deployment/hsm-lab -c client -- cat /tmp/qualification.json > outputs/qualification.json
