#!/bin/bash
# 111-every-server-role proves placement.every_server: true for an image app/role on a real three-server Swarm:
# s1 runs the agent (no tier label initially); s2 (a2) and s3 (a3) carry tier=api.
# Step 0 verifies Docker's global start-first health-before-die behaviour and container events directly (claims C1, C4).
# Steps 1-7 prove mode-switch refusals (dry-run and deploy, both directions), remove+deploy switching, ps/describe
# global marks, three start-first digest redeploys and two start-first restarts without replacing the service, and
# kedgr scale refusal. Step 8 adds tier=api to s1 without a deploy and proves Swarm starts a healthy replica on s1 (C5).
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

TWO_SERVERS_NAME="every-server-role"
. "$(dirname "$0")/../two-servers.sh"
# two-servers.sh already isolates HOME; run.sh looks for this line in every scenario that runs setup.
export HOME="$FS_HOME"

s1=$server_a
s2=$server_b
s3="c${scope}-$nonce"
start_server "$s1"
start_server "$s2"
start_server "$s3"
ip1=$(bash "$fixture" ip "$s1") || die "cannot find s1's address"
ip2=$(bash "$fixture" ip "$s2") || die "cannot find s2's address"
ip3=$(bash "$fixture" ip "$s3") || die "cannot find s3's address"

# Form one Swarm: s1 as manager, s2 and s3 as workers. The join token passes through a pipe, never a variable or log.
inside "$s1" docker swarm init --advertise-addr "$ip1" >/dev/null </dev/null || die "cannot init s1's Swarm"
join_worker() {
  local box=$1 ip=$2
  inside "$s1" docker swarm join-token -q worker </dev/null |
    inside "$box" sh -c 'read -r token && exec docker swarm join --advertise-addr "$1" --token "$token" "$2:2377"' sh "$ip" "$ip1" >/dev/null ||
    die "$box could not join s1's Swarm"
}
join_worker "$s2" "$ip2"
join_worker "$s3" "$ip3"
node1=$(inside "$s1" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read s1's node ID"
node2=$(inside "$s2" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read s2's node ID"
node3=$(inside "$s3" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read s3's node ID"
node_ready() { [ "$(inside "$s1" docker node inspect --format '{{.Status.State}}' "$1" </dev/null)" = ready ]; }
wait_for "s2 as a ready Swarm node" node_ready "$node2" || die "s2 did not become a ready node"
wait_for "s3 as a ready Swarm node" node_ready "$node3" || die "s3 did not become a ready node"

host2=$(inside "$s1" docker node inspect --format '{{.Description.Hostname}}' "$node2" </dev/null) || die "cannot read s2's hostname"
host3=$(inside "$s1" docker node inspect --format '{{.Description.Hostname}}' "$node3" </dev/null) || die "cannot read s3's hostname"
[ -n "$host2" ] && [ -n "$host3" ] || die "empty node hostname(s): host2='$host2' host3='$host3'"
expected_worker_hosts=$(printf '%s\n%s\n' "$host2" "$host3" | sort) || die "cannot sort worker hostnames"
[ -n "$expected_worker_hosts" ] || die "sorted worker hostnames are empty"

# Label s2 (a2) and s3 (a3) with tier=api; leave s1 unlabelled so LabelOwnNode sets kedgr.server=s1 (no tier).
inside "$s1" docker node update --label-add kedgr.server=a2 --label-add tier=api "$node2" >/dev/null </dev/null || die "cannot label s2"
inside "$s1" docker node update --label-add kedgr.server=a3 --label-add tier=api "$node3" >/dev/null </dev/null || die "cannot label s3"

# one_container_id SERVER SVC: asserts exactly one running container ID for SVC on SERVER and prints it.
one_container_id() {
  local server=$1 target_svc=$2 ids count
  ids=$(complete_listing inside "$server" docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$target_svc") || return 1
  if [ -z "$ids" ]; then
    return 1
  fi
  count=$(printf '%s\n' "$ids" | wc -l)
  [ "$count" -eq 1 ] || return 1
  printf '%s' "$ids"
}

# check_start_first LABEL TARGET_SVC ACTION...: proves that on both s2 and s3 a single start-first update starts
# exactly one new container (distinct from old), logs health_status: healthy <new> before die <old>, and leaves only
# <new> running afterwards.
check_start_first() {
  local label=$1 target_svc=$2
  shift 2
  local old_s2 old_s3 since until out code
  local server old_id ev_code events start_count new_id healthy_line die_line after_id tag

  old_s2=$(one_container_id "$s2" "$target_svc") || { fail "$label: record old container on s2" "expected 1 running container on s2"; return; }
  [ -n "$old_s2" ] || { fail "$label: record old container on s2" "empty container ID on s2"; return; }
  old_s3=$(one_container_id "$s3" "$target_svc") || { fail "$label: record old container on s3" "expected 1 running container on s3"; return; }
  [ -n "$old_s3" ] || { fail "$label: record old container on s3" "empty container ID on s3"; return; }

  since=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
  out=$("$@" </dev/null 2>&1); code=$?
  until=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
  tag=$(printf '%s' "$label" | tr ' /:' '---')
  printf '%s\n' "$out" >"$LOG/every-server-${tag}.out"
  expect_code "$label: action exits 0" 0 "$code" "$out"
  [ "$code" -eq 0 ] || return

  for server in "$s2" "$s3"; do
    if [ "$server" = "$s2" ]; then old_id=$old_s2; else old_id=$old_s3; fi
    events=$(complete_listing inside "$server" docker events --since "$since" --until "$until" \
      --filter type=container \
      --filter "label=com.docker.swarm.service.name=$target_svc" \
      --format '{{.Action}} {{.Actor.ID}}'); ev_code=$?
    printf '%s\n' "$events" >"$LOG/every-server-${tag}-${server}.events"
    expect_code "$label ($server): list container events" 0 "$ev_code" "$events"
    [ "$ev_code" -eq 0 ] || continue

    start_count=$(awk '$1 == "start" && NF == 2 { c++ } END { print c + 0 }' <<<"$events")
    if [ "$start_count" -ne 1 ]; then
      fail "$label ($server): exactly one start event" "got $start_count start events"
      detail_block "$events"
      continue
    fi
    new_id=$(awk '$1 == "start" && NF == 2 { print $2 }' <<<"$events")
    if [ -z "$new_id" ] || [ "$new_id" = "$old_id" ]; then
      fail "$label ($server): new container differs from old" "old='$old_id' new='$new_id'"
      detail_block "$events"
      continue
    fi

    healthy_line=$(awk -v target="health_status: healthy $new_id" '$0 == target { print NR; exit }' <<<"$events")
    die_line=$(awk -v target="die $old_id" '$0 == target { print NR; exit }' <<<"$events")
    if [ -n "$healthy_line" ] && [ -n "$die_line" ] && [ "$healthy_line" -lt "$die_line" ]; then
      pass "$label ($server): healthy($new_id) at line $healthy_line before die($old_id) at line $die_line"
    else
      fail "$label ($server): health_status: healthy <new> before die <old>" \
        "healthy_line='${healthy_line:-missing}' die_line='${die_line:-missing}' old=$old_id new=$new_id"
      detail_block "$events"
      continue
    fi

    after_id=$(one_container_id "$server" "$target_svc") || { fail "$label ($server): record running container after" "expected 1 running container"; continue; }
    [ -n "$after_id" ] || { fail "$label ($server): record running container after" "empty container ID"; continue; }
    expect_eq "$label ($server): running container after equals new ID" "$new_id" "$after_id"
  done
}

# Step 0: check claims C1 and C4 directly against Docker on a throwaway global service before running Kedgr.
probe_svc="$PROJECT-$ENVN-probe-$nonce"
existing_svcs=$(complete_listing inside "$s1" docker service ls --format '{{.Name}}') || die "cannot list services on s1"
if grep -Fxq -- "$probe_svc" <<<"$existing_svcs"; then
  die "throwaway service $probe_svc already exists"
fi
inside "$s1" docker service create --detach=true --name "$probe_svc" --mode global \
  --constraint "node.labels.tier==api" \
  --update-order start-first \
  --health-cmd 'wget -q -O /dev/null http://127.0.0.1/' \
  --health-interval 2s --health-timeout 2s --health-start-period 1s --health-retries 3 \
  "$REG/e2e/web@$WEB_V1_DIGEST" </dev/null >/dev/null || die "cannot create throwaway global service $probe_svc"

probe_healthy_on() {
  local box=$1 ids
  ids=$(inside "$box" docker ps -q --filter "label=com.docker.swarm.service.name=$probe_svc" --filter health=healthy </dev/null 2>/dev/null) || return 1
  [ -n "$ids" ] && [ "$(printf '%s\n' "$ids" | wc -l)" -eq 1 ]
}
wait_for "step 0 throwaway healthy on s2" probe_healthy_on "$s2" || {
  inside "$s1" docker service rm "$probe_svc" </dev/null >/dev/null 2>&1 || :
  fail "step 0 throwaway global service healthy on s2" "timed out waiting for healthy container"
  finish
}
wait_for "step 0 throwaway healthy on s3" probe_healthy_on "$s3" || {
  inside "$s1" docker service rm "$probe_svc" </dev/null >/dev/null 2>&1 || :
  fail "step 0 throwaway global service healthy on s3" "timed out waiting for healthy container"
  finish
}

check_start_first "step 0 throwaway global update" "$probe_svc" \
  inside "$s1" docker service update --force --detach=false "$probe_svc"
inside "$s1" docker service rm "$probe_svc" </dev/null >/dev/null || die "cannot remove throwaway service $probe_svc"
if [ "$E2E_FAILS" -ne 0 ]; then
  finish
fi

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" || die "cannot make the manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }

write_web_manifest() {
  local mode=$1
  cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
servers:
  s1:
    ssh: ops@$s1
    address: $ip1
    agent: true
  a2:
    ssh: ops@$s2
    address: $ip2
  a3:
    ssh: ops@$s3
    address: $ip3
apps:
  web:
    kind: image
    image: $REG/e2e/web
    placement:
YML
  if [ "$mode" = every_server ]; then
    cat >>"$mdir/kedgr.yml" <<YML
      every_server: true
      labels:
        tier: api
    roles:
      web:
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
  elif [ "$mode" = replicated ]; then
    cat >>"$mdir/kedgr.yml" <<YML
      labels:
        tier: api
    roles:
      web:
        replicas: 2
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
  else
    die "unknown manifest mode: $mode"
  fi
}
write_web_manifest replicated

# Set up the agent on s1 from the manifest's s1 entry so setup writes agent.json server=s1 and LabelOwnNode labels s1.
"$BIN" setup -e "$ENVN" --server s1 --binary "$BIN" --no-install-docker \
  --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup.json" 2>"$LOG/every-server-setup.stderr" ||
  { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup.json" >&2; die "setup failed on s1"; }
token=$(jq -er '.token | select(startswith("bty."))' "$private/setup.json") || die "setup returned no token"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg") || die "the config names no token variable"
export "$token_env=$token"
pass "setup on s1 with manifest server s1"

# Install kedgr and a kedgr user on s2 and s3, register both on the stopped agent, and start kedgr-node on each.
prepare_worker() {
  local box=$1
  inside "$box" sh -c 'cat > /usr/local/bin/kedgr && chmod 755 /usr/local/bin/kedgr' <"$BIN" || die "cannot copy kedgr to $box"
  inside "$box" sh -ec 'useradd --system --no-create-home --shell /usr/sbin/nologin kedgr; usermod -aG docker kedgr' </dev/null ||
    die "cannot add the kedgr user to $box"
}
prepare_worker "$s2"
prepare_worker "$s3"

as_kedgr() { inside "$s1" setpriv --reuid=kedgr --regid=kedgr --init-groups "$@" </dev/null; }
inside "$s1" systemctl stop kedgr </dev/null || die "cannot stop the agent"
register_and_start_node() {
  local box=$1 node_id=$2 ip=$3 digest
  digest=$(as_kedgr /usr/local/bin/kedgr agent server-register "$node_id" "$ip:7711") || die "server-register failed for $box"
  digest=${digest#sha256:}
  printf '{"listen":"%s:7711","token_digest":"%s"}\n' "$ip" "$digest" |
    inside "$box" sh -ec 'install -d -m 755 /etc/kedgr; umask 027; cat > /etc/kedgr/node.json; chgrp kedgr /etc/kedgr/node.json' ||
    die "cannot write node.json on $box"
  inside "$box" systemctl reset-failed kedgr-node-e2e >/dev/null 2>&1 </dev/null || :
  inside "$box" systemd-run --quiet --unit kedgr-node-e2e --uid kedgr --gid kedgr -p StateDirectory=kedgr-node -p StateDirectoryMode=0700 \
    /usr/local/bin/kedgr node --config /etc/kedgr/node.json </dev/null || die "cannot start kedgr-node on $box"
  node_listening() { [ "$(inside "$s1" curl -s -o /dev/null -w '%{http_code}' "http://$ip:7711/v1.44/swarm" </dev/null)" = 401 ]; }
  wait_for "$box's node" node_listening || die "$box's node did not answer"
}
register_and_start_node "$s2" "$node2" "$ip2"
register_and_start_node "$s3" "$node3" "$ip3"
inside "$s1" systemctl start kedgr </dev/null || die "cannot start the agent"
wait_for "the agent" curl_local -fsS -o /dev/null "http://$ip1:7710/healthz" || die "the agent did not answer /healthz"

# Verify cluster servers before deploying.
out=$(cli server list --json </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-servers.json"
expect_code "server list answers" 0 "$code" "$out"
expect_eq "s1 carries kedgr.server=s1" s1 "$(jq -r '.[] | select(.name == "s1") | .labels["kedgr.server"] // empty' <<<"$out" 2>&1)"
expect_eq "a2's node is current" current "$(jq -r '.[] | select(.name == "a2") | .node // empty' <<<"$out" 2>&1)"
expect_eq "a3's node is current" current "$(jq -r '.[] | select(.name == "a3") | .node // empty' <<<"$out" 2>&1)"

cd "$mdir" || die "cannot enter the manifest directory"

svc="$PROJECT-$ENVN-web-web"
switch_text='a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again'

# service_id SVC: prints one non-empty Swarm service ID line on s1, or returns 1.
service_id() {
  local target=$1 out
  out=$(complete_listing inside "$s1" docker service inspect --format '{{.ID}}' "$target") || { echo "cannot inspect service ID for $target" >&2; return 1; }
  if [ -z "$out" ] || [ "$(printf '%s\n' "$out" | wc -l)" -ne 1 ]; then
    echo "expected one service ID for $target, got: $out" >&2
    return 1
  fi
  printf '%s' "$out"
}

# service_version SVC: prints one numeric Swarm service spec version index on s1, or returns 1.
service_version() {
  local target=$1 out
  out=$(complete_listing inside "$s1" docker service inspect --format '{{.Version.Index}}' "$target") || { echo "cannot inspect service version for $target" >&2; return 1; }
  if ! [[ $out =~ ^[0-9]+$ ]]; then
    echo "expected one numeric version for $target, got: $out" >&2
    return 1
  fi
  printf '%s' "$out"
}

ps_snapshot() {
  local raw snap
  raw=$(cli ps --json </dev/null) || return 1
  [ -n "$raw" ] || return 1
  snap=$(jq -cS '[.[] | {app: .app_key, roles: [.roles[]? | {role: .name, desired: .desired, running: .running, every_server: (.every_server // false), replicas: [.replicas[] | {id: .container_id, server: .server, state: .state}]}]}]' <<<"$raw") || return 1
  [ -n "$snap" ] || return 1
  printf '%s' "$snap"
}

# check_every_server_state LABEL: all step 2 predicates on ps --json, Docker view, absence on s1, ps text, describe.
check_every_server_state() {
  local label=$1 ps_json nodes sorted_nodes s1_cids ps_text desc_text tag code
  tag=$(printf '%s' "$label" | tr ' /:' '---')

  ps_json=$(cli ps --json </dev/null) || { fail "$label: ps --json" "command failed"; return; }
  printf '%s\n' "$ps_json" >"$LOG/every-server-${tag}-ps.json"
  expect_eq "$label: ps --json reports running=2 desired=2 every_server=true" "2/2/true" \
    "$(jq -r '.[] | select(.app_key == "web") | .roles[0] | "\(.running)/\(.desired)/\(.every_server)"' <<<"$ps_json")"
  expect_eq "$label: ps --json sorted healthy servers equal [a2,a3]" '["a2","a3"]' \
    "$(jq -c '[.[] | select(.app_key == "web") | .roles[0].replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort' <<<"$ps_json")"

  nodes=$(complete_listing inside "$s1" docker service ps --filter desired-state=running --format '{{.Node}}' "$svc") ||
    { fail "$label: docker service ps nodes" "listing failed"; return; }
  [ -n "$nodes" ] || { fail "$label: docker service ps nodes" "listing was empty"; return; }
  sorted_nodes=$(printf '%s\n' "$nodes" | sort) || { fail "$label: sort docker service ps nodes" "sort failed"; return; }
  expect_eq "$label: docker service ps nodes match s2 and s3 hostnames" "$expected_worker_hosts" "$sorted_nodes"

  s1_cids=$(complete_listing inside "$s1" docker ps -q --filter "label=com.docker.swarm.service.name=$svc") ||
    { fail "$label: list web containers on s1" "listing failed"; return; }
  expect_eq "$label: no web container runs on s1" "" "$s1_cids"

  ps_text=$(cli ps </dev/null 2>&1); code=$?
  printf '%s\n' "$ps_text" >"$LOG/every-server-${tag}-ps.txt"
  expect_code "$label: kedgr ps exits 0" 0 "$code" "$ps_text"
  expect_contains "$label: kedgr ps shows 2/2 (one per server)" "$ps_text" "2/2 (one per server)"

  desc_text=$(cli describe web </dev/null 2>&1); code=$?
  printf '%s\n' "$desc_text" >"$LOG/every-server-${tag}-describe.txt"
  expect_code "$label: kedgr describe web exits 0" 0 "$code" "$desc_text"
  expect_contains "$label: kedgr describe web shows every_server: true" "$desc_text" "every_server: true"
}

# Step 1: deploy replicated v1, prove mode-switch refusal (dry-run and deploy) leaves everything untouched, then
# remove and deploy as every_server.
out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s1-deploy-replicated.out"
expect_code "step 1: deploy replicated v1" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

id_repl=$(service_id "$svc") || die "cannot read service ID after step 1 replicated deploy"
[ -n "$id_repl" ] || die "empty service ID after step 1 replicated deploy"
ver_repl=$(service_version "$svc") || die "cannot read service version after step 1 replicated deploy"
[ -n "$ver_repl" ] || die "empty service version after step 1 replicated deploy"
ps_repl=$(ps_snapshot) || die "cannot snapshot ps after step 1 replicated deploy"
[ -n "$ps_repl" ] || die "empty ps snapshot after step 1 replicated deploy"

write_web_manifest every_server
out=$(cli deploy web --dry-run --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s1-dryrun-refuse.out"
expect_code "step 1: dry-run replicated->every_server is refused" 1 "$code" "$out"
expect_contains "step 1: dry-run refusal carries switch text" "$out" "$switch_text"

out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s1-deploy-refuse.out"
expect_code "step 1: deploy replicated->every_server is refused" 1 "$code" "$out"
expect_contains "step 1: deploy refusal carries switch text" "$out" "$switch_text"

id_after=$(service_id "$svc") || die "cannot read service ID after step 1 refused switch"
[ -n "$id_after" ] || die "empty service ID after step 1 refused switch"
ver_after=$(service_version "$svc") || die "cannot read service version after step 1 refused switch"
[ -n "$ver_after" ] || die "empty service version after step 1 refused switch"
ps_after=$(ps_snapshot) || die "cannot snapshot ps after step 1 refused switch"
[ -n "$ps_after" ] || die "empty ps snapshot after step 1 refused switch"
expect_eq "step 1: service ID unchanged after refused switch" "$id_repl" "$id_after"
expect_eq "step 1: service version unchanged after refused switch" "$ver_repl" "$ver_after"
expect_eq "step 1: ps snapshot unchanged after refused switch" "$ps_repl" "$ps_after"

out=$(cli remove web </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s1-remove.out"
expect_code "step 1: remove web succeeds" 0 "$code" "$out"

out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s1-deploy-global.out"
expect_code "step 1: deploy every_server v1 after remove succeeds" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

id_global=$(service_id "$svc") || die "cannot read global service ID after step 1 deploy"
[ -n "$id_global" ] || die "empty global service ID after step 1 deploy"
if [ "$id_global" != "$id_repl" ]; then
  pass "step 1: new global service ID differs from replicated ID ($id_repl -> $id_global)"
else
  fail "step 1: new global service ID differs from replicated ID" "ID stayed $id_repl"
fi
svc_spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$svc") || die "cannot inspect $svc spec"
expect_eq "step 1: service spec is Mode.Global with no Mode.Replicated" true \
  "$(jq -r '(.Mode.Global != null) and (.Mode.Replicated == null)' <<<"$svc_spec")"

# Step 2: ps --json, Docker view, absence on s1, ps text, describe web.
check_every_server_state "step 2"

# Step 3: three digest redeploys (v2, v1, v2) with start-first healthy-before-die check on each.
check_start_first "step 3 redeploy v2" "$svc" cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir"
check_start_first "step 3 redeploy v1" "$svc" cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir"
check_start_first "step 3 redeploy v2 again" "$svc" cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir"
check_every_server_state "step 3"

# Step 4: two kedgr restart web calls with start-first healthy-before-die check on each.
check_start_first "step 4 restart 1" "$svc" cli restart web
check_start_first "step 4 restart 2" "$svc" cli restart web
check_every_server_state "step 4"

# Step 5: five updates replaced no service.
id_after_five=$(service_id "$svc") || die "cannot read service ID in step 5"
[ -n "$id_after_five" ] || die "empty service ID in step 5"
expect_eq "step 5: service ID unchanged across five updates" "$id_global" "$id_after_five"

# Step 6: kedgr scale web --replicas 3 is refused and leaves service version unchanged.
ver_before_scale=$(service_version "$svc") || die "cannot read service version before step 6 scale"
[ -n "$ver_before_scale" ] || die "empty service version before step 6 scale"
out=$(cli scale web --replicas 3 </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s6-scale.out"
expect_code "step 6: scale on every_server role is refused" 1 "$code" "$out"
expect_contains "step 6: scale refusal carries exact text" "$out" \
  "the role runs on every matching server; change its placement in the manifest instead"
ver_after_scale=$(service_version "$svc") || die "cannot read service version after step 6 scale"
[ -n "$ver_after_scale" ] || die "empty service version after step 6 scale"
expect_eq "step 6: service version unchanged after refused scale" "$ver_before_scale" "$ver_after_scale"

# Step 7: switch back to replicated (refused, then remove+deploy), then switch back to every_server (refused, remove+deploy).
write_web_manifest replicated
id_before_s7a=$(service_id "$svc") || die "cannot read service ID before step 7a"
[ -n "$id_before_s7a" ] || die "empty service ID before step 7a"
ver_before_s7a=$(service_version "$svc") || die "cannot read service version before step 7a"
[ -n "$ver_before_s7a" ] || die "empty service version before step 7a"
ps_before_s7a=$(ps_snapshot) || die "cannot snapshot ps before step 7a"
[ -n "$ps_before_s7a" ] || die "empty ps snapshot before step 7a"

out=$(cli deploy web --dry-run --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s7a-dryrun-refuse.out"
expect_code "step 7: dry-run every_server->replicated is refused" 1 "$code" "$out"
expect_contains "step 7: dry-run refusal carries switch text" "$out" "$switch_text"

out=$(cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s7a-deploy-refuse.out"
expect_code "step 7: deploy every_server->replicated is refused" 1 "$code" "$out"
expect_contains "step 7: deploy refusal carries switch text" "$out" "$switch_text"

id_after=$(service_id "$svc") || die "cannot read service ID after step 7a refused switch"
[ -n "$id_after" ] || die "empty service ID after step 7a refused switch"
ver_after=$(service_version "$svc") || die "cannot read service version after step 7a refused switch"
[ -n "$ver_after" ] || die "empty service version after step 7a refused switch"
ps_after=$(ps_snapshot) || die "cannot snapshot ps after step 7a refused switch"
[ -n "$ps_after" ] || die "empty ps snapshot after step 7a refused switch"
expect_eq "step 7: service ID unchanged after refused switch to replicated" "$id_before_s7a" "$id_after"
expect_eq "step 7: service version unchanged after refused switch to replicated" "$ver_before_s7a" "$ver_after"
expect_eq "step 7: ps snapshot unchanged after refused switch to replicated" "$ps_before_s7a" "$ps_after"

out=$(cli remove web </dev/null 2>&1); code=$?
expect_code "step 7: remove web before replicated deploy succeeds" 0 "$code" "$out"
out=$(cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s7a-deploy-replicated.out"
expect_code "step 7: deploy replicated after remove succeeds" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

svc_spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$svc") || die "cannot inspect $svc spec in step 7a"
expect_eq "step 7: replicated service spec has Replicas=2 and no Mode.Global" true \
  "$(jq -r '(.Mode.Global == null) and (.Mode.Replicated.Replicas == 2)' <<<"$svc_spec")"
ps_s7a=$(cli ps --json </dev/null) || die "ps --json failed after step 7a"
printf '%s\n' "$ps_s7a" >"$LOG/every-server-s7a-ps.json"
expect_eq "step 7: ps --json shows 2/2 without every_server" "2/2/false" \
  "$(jq -r '.[] | select(.app_key == "web") | .roles[0] | "\(.running)/\(.desired)/\(has("every_server"))"' <<<"$ps_s7a")"

write_web_manifest every_server
id_before_s7b=$(service_id "$svc") || die "cannot read service ID before step 7b"
[ -n "$id_before_s7b" ] || die "empty service ID before step 7b"
ver_before_s7b=$(service_version "$svc") || die "cannot read service version before step 7b"
[ -n "$ver_before_s7b" ] || die "empty service version before step 7b"
ps_before_s7b=$(ps_snapshot) || die "cannot snapshot ps before step 7b"
[ -n "$ps_before_s7b" ] || die "empty ps snapshot before step 7b"

out=$(cli deploy web --dry-run --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s7b-dryrun-refuse.out"
expect_code "step 7: dry-run replicated->every_server again is refused" 1 "$code" "$out"
expect_contains "step 7: dry-run refusal carries switch text again" "$out" "$switch_text"

out=$(cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s7b-deploy-refuse.out"
expect_code "step 7: deploy replicated->every_server again is refused" 1 "$code" "$out"
expect_contains "step 7: deploy refusal carries switch text again" "$out" "$switch_text"

id_after=$(service_id "$svc") || die "cannot read service ID after step 7b refused switch"
[ -n "$id_after" ] || die "empty service ID after step 7b refused switch"
ver_after=$(service_version "$svc") || die "cannot read service version after step 7b refused switch"
[ -n "$ver_after" ] || die "empty service version after step 7b refused switch"
ps_after=$(ps_snapshot) || die "cannot snapshot ps after step 7b refused switch"
[ -n "$ps_after" ] || die "empty ps snapshot after step 7b refused switch"
expect_eq "step 7: service ID unchanged after second refused switch" "$id_before_s7b" "$id_after"
expect_eq "step 7: service version unchanged after second refused switch" "$ver_before_s7b" "$ver_after"
expect_eq "step 7: ps snapshot unchanged after second refused switch" "$ps_before_s7b" "$ps_after"

out=$(cli remove web </dev/null 2>&1); code=$?
expect_code "step 7: remove web before second every_server deploy succeeds" 0 "$code" "$out"
out=$(cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/every-server-s7b-deploy-global.out"
expect_code "step 7: deploy every_server after second remove succeeds" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

svc_spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$svc") || die "cannot inspect $svc spec in step 7b"
expect_eq "step 7: global service spec restored with Mode.Global and no Mode.Replicated" true \
  "$(jq -r '(.Mode.Global != null) and (.Mode.Replicated == null)' <<<"$svc_spec")"
check_every_server_state "step 7"

# Step 8: claim C5 — add tier=api to s1 with no deploy; Swarm starts a healthy replica on s1.
inside "$s1" docker node update --label-add tier=api "$node1" </dev/null >/dev/null || die "cannot add tier=api to s1"
s1_replica_healthy() {
  local js
  js=$(cli ps --json </dev/null) || return 1
  jq -e '.[] | select(.app_key == "web") | .roles[0].replicas |
    any(.[]; .server == "s1" and .state == "running" and .health == "healthy")' <<<"$js" >/dev/null
}
if wait_for "step 8 healthy replica on s1 without deploy" s1_replica_healthy; then
  pass "step 8: healthy replica appeared on s1 without a deploy"
else
  fail "step 8: healthy replica appeared on s1 without a deploy" "timed out waiting for healthy replica on s1"
  finish
fi

ps_s8=$(cli ps --json </dev/null) || die "ps --json failed in step 8"
printf '%s\n' "$ps_s8" >"$LOG/every-server-s8-ps.json"
expect_eq "step 8: sorted healthy servers equal [a2,a3,s1]" '["a2","a3","s1"]' \
  "$(jq -c '[.[] | select(.app_key == "web") | .roles[0].replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort' <<<"$ps_s8")"
expect_eq "step 8: ps --json reports running=3 desired=3 every_server=true" "3/3/true" \
  "$(jq -r '.[] | select(.app_key == "web") | .roles[0] | "\(.running)/\(.desired)/\(.every_server)"' <<<"$ps_s8")"

finish
