#!/usr/bin/env bash
# Create the kless demo workloads on the local OrbStack cluster.
# Pinned to the orbstack context so it can never touch another cluster.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
kubectl --context orbstack apply -f "$here/kless-demo.yaml"
echo
echo "Give it about 5 minutes so restarts and events pile up, then:"
echo "  kubectl --context orbstack -n kless-demo get pods -o wide"
