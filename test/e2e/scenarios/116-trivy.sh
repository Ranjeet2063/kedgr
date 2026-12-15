#!/bin/bash
# Scenario 116 is reserved for deterministic single-server Trivy coverage.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
export FS_HOME="$RUN/trivy-home"
export HOME="$FS_HOME"
bash "$REPO/test/e2e/trivyfixture/self-checks.sh" || { fail "Trivy fixture self-checks" "self-check failed"; finish; }
finish
