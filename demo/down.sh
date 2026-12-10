#!/usr/bin/env bash
# Remove the kless demo workloads from the local OrbStack cluster.
set -euo pipefail
kubectl --context orbstack delete namespace kless-demo --wait=false
