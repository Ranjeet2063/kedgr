#!/bin/bash
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
LOG="$LOG/trivy-selfchecks"
mkdir -p "$LOG" || exit 1
TRIVY_LABEL=trivy-selfchecks
TWO_SERVERS_NAME=trivy-self-checks
. "$(dirname "$0")/../two-servers.sh"
export HOME="$FS_HOME"
. "$REPO/test/e2e/trivy.sh" || die "missing Trivy fixture harness"
. "$REPO/test/e2e/trivyfixture/delivery-self-check.sh"

trivy_begin || die "cannot build isolated fixture"
trivy_setup off || die "initial setup failed"
install_trivy_fixture "$server_a" || die "cannot prepare fixture on server"
set_trivy_result "$server_a" clean || die "cannot set clean fixture"
trivy_setup enabled --enable-trivy || die "enabled setup failed"
installed=$(inside "$server_a" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash installed scanner"
[ "${installed%% *}" = "$TRIVY_BINARY_SHA" ] || die "setup installed wrong executable"

# The previous executable must survive failed ordinary setup verification.
inside "$server_a" cp /usr/local/bin/kedgr /usr/local/lib/kedgr/trivy || die "cannot prepare previous executable"
previous=$(inside "$server_a" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash previous executable"
python3 - "$TRIVY_PRIVATE/trivy.tar.gz" <<'PY' || die "cannot corrupt served archive"
from pathlib import Path
import sys
p = Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[len(b)//2] ^= 1
p.write_bytes(b)
PY
if trivy_setup corrupt --enable-trivy; then die "corrupt archive was accepted"; fi
jq -e '.steps | any(.status == "failed" and (.detail | contains("archive checksum mismatch")))' "$LOG/trivy-setup-corrupt.json" >/dev/null || die "corruption failed for the wrong reason"
after=$(inside "$server_a" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash preserved executable"
[ "$after" = "$previous" ] || die "failed setup replaced the previous executable"
cp "$TRIVY_PRIVATE/good.tar.gz" "$TRIVY_PRIVATE/trivy.tar.gz" || die "cannot restore archive"
trivy_setup restored --enable-trivy || die "cannot restore verified installation"
pass "archive self-check: setup verifies matching bytes and preserves executable on corruption"

trivy_deploy web "$WEB_V1_DIGEST" || die "cannot deploy self-check workload"
advance_trivy_slot || die "cannot advance first slot"
first=$TRIVY_SLOT
wait_trivy_report "$server_a" succeeded "$first" || die "first report missing"
wait_trivy_state 'first accepted coverage' trivy_cluster_is ok 'coverage complete' || die "first coverage incomplete"
[ "$(trivy_invocation_count "$server_a" scan)" = 1 ] || die "setup did not produce exactly one image scan"
pass "setup self-check: ordinary SSH setup installs the pinned fake and scans exactly once"
advance_trivy_slot || die "cannot advance second slot"
second=$TRIVY_SLOT
wait_trivy_report "$server_a" succeeded "$second" || die "second report missing"
wait_trivy_state 'second accepted coverage' trivy_cluster_is ok 'coverage complete' || die "second coverage incomplete"
[ "$first" != "$second" ] || die "clock reused one slot"
report=$(trivy_report "$server_a") || die "cannot read second report"
jq -e --arg slot "$second" '.slot == $slot and .finished == $slot and .last_success == $slot' <<<"$report" >/dev/null || die "timestamps do not use the shared scanner clock"
[ "$(trivy_invocation_count "$server_a" scan)" = 2 ] || die "two clock advances did not produce two scans"
coverage=$(trivy_cluster_checks) || die "cannot read monitor timestamp"
real_year=$(date -u +%Y)
jq -e --arg year "$real_year" '.[] | select(.name == "trivy:scanner") | .since | startswith($year + "-")' <<<"$coverage" >/dev/null || die "scanner clock changed ordinary monitor time"
pass "clock self-check: two acknowledged daily slots publish accepted future timestamps and OK coverage"

curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/block" >/dev/null || die "cannot arm scan gate"
set_trivy_result "$server_a" blocked || die "cannot block scanner"
advance_trivy_slot || die "cannot start blocked slot"
wait_trivy_state 'blocked scanner acknowledgement' trivy_block_entered || die "scanner did not acknowledge gate"
real_before=$(date +%s)
overdue=$(date -u -d "$TRIVY_SLOT + 1 hour 1 minute" +%Y-%m-%dT%H:%M:%SZ) || die "cannot calculate overdue time"
advance_trivy_slot "$overdue" || die "cannot advance freshness clock"
wait_trivy_state 'overdue scanner' trivy_cluster_is warning overdue || die "blocked scanner never became overdue"
real_after=$(date +%s)
[ "$((real_after-real_before))" -lt 3600 ] || die "freshness followed real time"
curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/release" >/dev/null || die "cannot release scanner"
wait_trivy_report "$server_a" succeeded "$TRIVY_SLOT" || die "released scanner did not finish"
pass "freshness self-check: scanner becomes overdue after virtual budget while real time stays within the budget"
inside "$server_a" systemctl stop kedgr.service || die "cannot stop self-check agent"
no_clock_waiters() {
  local state host
  state=$(trivy_clock_state) || return 1
  host=$(inside "$server_a" hostname) || return 1
  jq -e --arg host "$host" 'all(.waiters[]; .host != $host)' <<<"$state" >/dev/null
}
wait_trivy_state 'cancelled clock subscriptions' no_clock_waiters || die "clock kept cancelled acknowledgements"
finish
