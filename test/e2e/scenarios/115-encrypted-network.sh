#!/bin/bash
# A fresh cluster encrypts application traffic; a separate plain overlay controls the underlay capture.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077
start_seconds=$SECONDS

TWO_SERVERS_NAME="encrypted-network"
. "$(dirname "$0")/../two-servers.sh"
export HOME="$FS_HOME"

capture_bg=
capture_pidfile=
owned_boxes=() owned_ids=()
plain_id=
encrypted_cleanup() {
  local rc=$? cleanup_rc=0 i label
  trap - EXIT
  if [ -n "$capture_bg" ]; then
    inside "$pg_box" sh -c 'test ! -f "$1" || kill -INT "$(cat "$1")"' sh "$capture_pidfile" </dev/null || rc=1
    wait "$capture_bg" || rc=1
  fi
  for i in "${!owned_ids[@]}"; do
    label=$(inside "${owned_boxes[$i]}" docker inspect -f '{{index .Config.Labels "kedgr.capture.owner"}}' "${owned_ids[$i]}" </dev/null) || { rc=1; continue; }
    [ "$label" = "$nonce" ] || { echo "refusing to remove a foreign capture container" >&2; rc=1; continue; }
    inside "${owned_boxes[$i]}" docker rm -f "${owned_ids[$i]}" >/dev/null </dev/null || rc=1
  done
  if [ -n "$plain_id" ]; then
    label=$(inside "$pg_box" docker network inspect -f '{{index .Labels "kedgr.capture.owner"}}' "$plain_id" </dev/null) || rc=1
    if [ "$label" = "$nonce" ]; then
      inside "$pg_box" docker network rm "$plain_id" >/dev/null </dev/null || rc=1
    else
      echo "refusing to remove a foreign control network" >&2
      rc=1
    fi
  fi
  (two_servers_cleanup "$rc") || cleanup_rc=$?
  printf 'MEASURED 115-encrypted-network %s seconds (including owned-fixture cleanup)\n' "$((SECONDS - start_seconds))"
  exit "$cleanup_rc"
}
trap encrypted_cleanup EXIT

pg_box=$server_a
api1_box=$server_b
start_server "$pg_box" || die "cannot start pg"
start_server "$api1_box" || die "cannot start api1"
for box in "$pg_box" "$api1_box"; do
  inside "$box" sh -c 'command -v tcpdump && command -v ping && command -v nsenter' >/dev/null </dev/null || die "rebuild the fakeserver image with tcpdump and ping"
done
ip_pg=$(bash "$fixture" ip "$pg_box") || die "cannot read pg address"
ip_api1=$(bash "$fixture" ip "$api1_box") || die "cannot read api1 address"
[ -n "$ip_pg" ] && [ -n "$ip_api1" ] || die "empty server address"
dev=$(inside "$pg_box" ip -j address show </dev/null | jq -er --arg ip "$ip_pg" '[.[] | select(any(.addr_info[]; .local == $ip)) | .ifname] | select(length == 1) | .[0]') || die "cannot find pg underlay interface"

cfg="$private/cli.json"
mdir="$private/manifest"
network="$PROJECT-$ENVN"
mkdir -p "$mdir" || die "cannot create manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }
cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
servers:
  pg:
    ssh: ops@$pg_box
    address: $ip_pg
    agent: true
  api1:
    ssh: ops@$api1_box
    address: $ip_api1
apps:
  web:
    kind: image
    image: $REG/e2e/web
    placement:
      server: api1
    roles:
      web:
        replicas: 1
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML

setup_server() {
  "$BIN" setup -e "$ENVN" --server "$1" --binary "$BIN" --no-install-docker --manifest-dir "$mdir" --config "$cfg" --json </dev/null \
    >"$private/setup-$1.json" 2>"$LOG/encrypted-network-setup-$1.stderr" || {
      jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup-$1.json" >&2
      die "setup $1 failed"
    }
  jq -e '.ok and all(.steps[]; .status == "ok" or .status == "changed" or .status == "skipped")' "$private/setup-$1.json" >/dev/null || die "setup $1 did not complete"
}
setup_server pg
jq -e --arg want "created network $network" '.steps | any(.step == "network" and .status == "changed" and .detail == $want)' "$private/setup-pg.json" >/dev/null || die "pg did not create the shared network"
options=$(inside "$pg_box" docker network inspect -f '{{json .Options}}' "$network" </dev/null) || die "cannot inspect the new network"
jq -e 'type == "object" and has("encrypted") and (has("com.docker.network.driver.mtu") | not)' <<<"$options" >/dev/null || die "new network is not encrypted with the default MTU"
pass "step 1: pg network: created network $network; options=$options"

token=$(jq -er '.token | select(startswith("bty."))' "$private/setup-pg.json") || die "setup returned no admin token"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env | select(length > 0)' "$cfg") || die "config names no token variable"
export "$token_env=$token"
unset token
setup_server api1
jq -e --arg want "$network carries traffic to pg (encrypted)" '.steps | any(.step == "network" and .status == "ok" and .detail == $want)' "$private/setup-api1.json" >/dev/null || die "api1 did not prove encrypted traffic to pg"
servers=$(complete_listing cli server list --json) || die "cannot list servers"
jq -e '[.[] | select(.name == "api1" and .availability == "active")] | length == 1' <<<"$servers" >/dev/null || die "api1 is not active"
pass "step 2: api1 network: $network carries traffic to pg (encrypted); server list: api1 active"

cd "$mdir" || die "cannot enter manifest directory"
cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null >"$LOG/encrypted-network-deploy.out" 2>&1 || { cat "$LOG/encrypted-network-deploy.out" >&2; die "deploy on api1 failed"; }
grep -Fq 'state: succeeded' "$LOG/encrypted-network-deploy.out" || die "deploy did not report terminal success"
replicas=$(cli ps --json </dev/null) || die "cannot read deployed replicas"
jq -e '[.[] | select(.app_key == "web") | .roles[].replicas[] | select(.state == "running" and .health == "healthy" and .server == "api1")] | length == 1' <<<"$replicas" >/dev/null || die "web is not healthy on api1"
cli doctor --json </dev/null >"$LOG/encrypted-network-doctor.json" 2>"$LOG/encrypted-network-doctor.stderr" || die "doctor failed"
jq -e --arg net "$network" '[.checks[] | select(.name == "network")] | length == 1 and .[0].ok and .[0].detail == $net' "$LOG/encrypted-network-doctor.json" >/dev/null || die "doctor network check is not ok"
app_id=$(complete_listing inside "$api1_box" docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$PROJECT-$ENVN-web-web") || die "cannot list app containers"
[[ "$app_id" =~ ^[a-f0-9]{64}$ ]] || die "expected exactly one running app container"
app_addr=$(inside "$api1_box" docker inspect -f "{{(index .NetworkSettings.Networks \"$network\").IPAddress}}" "$app_id" </dev/null) || die "cannot read replica address"
[ -n "$app_addr" ] || die "replica has no shared-network address"
pass "step 3: one healthy web replica on api1; doctor exit 0; network ok: $network"

# Every control object is named, refused if present, and labelled before it is tracked for cleanup.
run_client() {
  local box=$1 name=$2 net=$3 listing id
  listing=$(complete_listing inside "$box" docker ps -a --format '{{.Names}}') || die "cannot list capture containers"
  if grep -Fxq "$name" <<<"$listing"; then die "capture container $name already exists"; fi
  id=$(inside "$box" docker run -d --name "$name" --label "kedgr.capture.owner=$nonce" --network "$net" "$REG/e2e/web@$WEB_V1_DIGEST" </dev/null) || die "cannot start capture container"
  [[ "$id" =~ ^[a-f0-9]{64}$ ]] || die "invalid capture container ID"
  owned_boxes+=("$box") owned_ids+=("$id")
  client_id=$id
}

cap_start() {
  capture_name=$1
  capture_file="/run/$PROJECT-$ENVN-$nonce-$1.pcap"
  capture_pidfile="/run/$PROJECT-$ENVN-$nonce-$1.pid"
  inside "$pg_box" timeout --signal=INT --kill-after=5s 60s sh -c 'set -C; echo $$ > "$1" || exit; test ! -e "$3" || exit 1; exec tcpdump -Z root -U -ni "$2" -w "$3" "$4"' sh \
    "$capture_pidfile" "$dev" "$capture_file" "$2" </dev/null >"$LOG/encrypted-network-$1-capture.log" 2>&1 &
  capture_bg=$!
  capture_ready() { grep -Fq "listening on $dev," "$LOG/encrypted-network-$capture_name-capture.log"; }
  wait_for "tcpdump listening on $dev" capture_ready || die "tcpdump did not become ready"
}
cap_read() {
  local flags=(-Z root -nn -q)
  if [ "$1" = -v ]; then flags=(-Z root -nn -v); shift; fi
  # tcpdump's normal file header is stderr; preserve every other diagnostic for complete_listing.
  complete_listing inside "$pg_box" sh -c 'err=$1; shift; tcpdump "$@" 2>"$err"; rc=$?; sed "/^reading from file /d" "$err" >&2; exit "$rc"' sh \
    "/run/$PROJECT-$ENVN-$nonce-read.err" "${flags[@]}" -r "$capture_file" "$1"
}
packet_count() { awk 'NF {n++} END {print n+0}'; }
cap_seen_reply() {
  local packets
  packets=$(cap_read "src host $ip_api1" 2>/dev/null) || return 1
  [ -n "$packets" ] || return 1
  packets=$(cap_read "src host $ip_pg" 2>/dev/null) || return 1
  [ -n "$packets" ]
}
cap_stop() {
  local summary="$LOG/encrypted-network-$capture_name-capture.log"
  wait_for "captured reply from api1" cap_seen_reply || die "capture missed the reply"
  inside "$pg_box" sh -c 'kill -INT "$(cat "$1")"' sh "$capture_pidfile" </dev/null || die "cannot stop tcpdump"
  wait "$capture_bg" || die "tcpdump failed"
  capture_bg=
  if ! awk '
    /^[0-9]+ packets? captured$/ {captured=$1; nc++}
    /^[0-9]+ packets? received by filter$/ {received=$1; nr++}
    /^[0-9]+ packets? dropped by kernel$/ {dropped=$1; nd++}
    END {exit !(nc == 1 && nr == 1 && nd == 1 && dropped == 0 && captured == received)}
  ' "$summary"; then
    cat "$summary" >&2
    die "capture $capture_name has missing statistics or packet loss"
  fi
  printf 'capture %s summary:\n' "$capture_name"
  cat "$summary" || die "cannot read capture summary"
  inside "$pg_box" cat "$capture_file" </dev/null >"$LOG/encrypted-network-$capture_name.pcap" || die "cannot save capture"
}

plain="$PROJECT-$ENVN-plain-$nonce"
networks=$(complete_listing inside "$pg_box" docker network ls --format '{{.Name}}') || die "cannot list networks"
if grep -Fxq "$plain" <<<"$networks"; then die "control network already exists"; fi
plain_id=$(inside "$pg_box" docker network create --driver overlay --attachable --label "kedgr.capture.owner=$nonce" "$plain" </dev/null) || die "cannot create plain control network"
[ -n "$plain_id" ] || die "empty control network ID"
run_client "$api1_box" "$PROJECT-$ENVN-listener-$nonce" "$plain"
listener=$client_id
plain_addr=$(inside "$api1_box" docker inspect -f "{{(index .NetworkSettings.Networks \"$plain\").IPAddress}}" "$listener" </dev/null) || die "cannot read plain listener address"
[ -n "$plain_addr" ] || die "empty plain listener address"
run_client "$pg_box" "$PROJECT-$ENVN-control-$nonce" "$plain"
control=$client_id
plain_ready() { inside "$pg_box" docker exec "$control" wget -q -O /dev/null -T 5 "http://$plain_addr/" </dev/null; }
wait_for "plain listener" plain_ready || die "plain listener did not answer"
cap_start plain "(esp or udp port 4789) and host $ip_api1"
plain_ready || die "plain request failed during capture"
cap_stop
packets=$(cap_read 'udp port 4789') || die "cannot read VXLAN control capture"
vxlan=$(packet_count <<<"$packets")
packets=$(cap_read esp) || die "cannot read ESP control capture"
esp=$(packet_count <<<"$packets")
[ "$vxlan" -gt 0 ] && [ "$esp" -eq 0 ] || die "plain control: VXLAN=$vxlan ESP=$esp"
pass "step 4: plain HTTP answered; capture VXLAN=$vxlan ESP=$esp"

run_client "$pg_box" "$PROJECT-$ENVN-client-$nonce" "$network"
client=$client_id
cap_start encrypted "(esp or udp port 4789) and host $ip_api1"
inside "$pg_box" docker exec "$client" wget -q -O /dev/null -T 5 "http://$app_addr/" </dev/null || die "encrypted request to replica failed"
cap_stop
packets=$(cap_read esp) || die "cannot read encrypted ESP capture"
esp=$(packet_count <<<"$packets")
packets=$(cap_read 'udp port 4789') || die "cannot read encrypted VXLAN capture"
vxlan=$(packet_count <<<"$packets")
[ "$esp" -gt 0 ] && [ "$vxlan" -eq 0 ] || die "encrypted traffic: ESP=$esp VXLAN=$vxlan"
pass "step 5: replica HTTP answered; capture ESP=$esp VXLAN=$vxlan"

M=$(inside "$pg_box" docker exec "$client" cat /sys/class/net/eth0/mtu </dev/null) || die "cannot read client MTU"
replica_mtu=$(inside "$api1_box" docker exec "$app_id" cat /sys/class/net/eth0/mtu </dev/null) || die "cannot read replica MTU"
[ "$M" = 1424 ] && [ "$replica_mtu" = 1424 ] || die "unexpected MTU: client=$M replica=$replica_mtu"
pid=$(inside "$pg_box" docker inspect -f '{{.State.Pid}}' "$client" </dev/null) || die "cannot read client namespace PID"
[[ "$pid" =~ ^[1-9][0-9]*$ ]] || die "invalid client namespace PID"
cap_start mtu "(esp or (ip[6:2] & 0x3fff != 0)) and host $ip_api1"
inside "$pg_box" nsenter -t "$pid" -n ping -c 1 -W 5 -M do -s "$((M-28))" "$app_addr" </dev/null >"$LOG/encrypted-network-ping.out" 2>&1 || { cat "$LOG/encrypted-network-ping.out" >&2; die "MTU-sized DF ping failed"; }
cap_stop
packets=$(cap_read 'ip[6:2] & 0x3fff != 0') || die "cannot read fragment capture"
fragments=$(packet_count <<<"$packets")
packets=$(cap_read esp) || die "cannot read MTU ESP capture"
esp=$(packet_count <<<"$packets")
headers=$(cap_read -v esp) || die "cannot read outer packet lengths"
lengths=$(awk '/proto ESP \(50\)/ {sub(/^.*length /, ""); sub(/\).*$/, ""); print}' <<<"$headers") || die "cannot parse ESP lengths"
[ "$(packet_count <<<"$lengths")" -eq "$esp" ] || die "missing ESP outer lengths"
largest=0
while read -r length; do
  [[ "$length" =~ ^[0-9]+$ ]] || die "invalid ESP outer length"
  [ "$length" -le "$largest" ] || largest=$length
done <<<"$lengths"
[ "$esp" -gt 0 ] && [ "$fragments" -eq 0 ] && [ "$largest" -le 1500 ] || die "MTU capture: ESP=$esp fragments=$fragments largest=$largest"
code=0
inside "$pg_box" nsenter -t "$pid" -n ping -c 1 -W 5 -M do -s "$((M-27))" "$app_addr" </dev/null >"$LOG/encrypted-network-oversize.out" 2>&1 || code=$?
[ "$code" -ne 0 ] && grep -Fiq 'message too long' "$LOG/encrypted-network-oversize.out" || die "one byte above MTU did not fail locally with message too long"
pass "step 6: client MTU=$M replica MTU=$replica_mtu; DF ping answered; ESP=$esp fragments=$fragments largest outer IP=$largest; one byte more: message too long"
finish
