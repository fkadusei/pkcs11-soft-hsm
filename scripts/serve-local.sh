#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ -e .lab/retained-store.json ]; then
  exec ./scripts/labctl start
fi
context=${HSM_KUBE_CONTEXT:-$(cat .lab/kube-context)}
exec kubectl --context "$context" -n hsm-lab port-forward --address 127.0.0.1 service/hsm-lab 8084:8080
