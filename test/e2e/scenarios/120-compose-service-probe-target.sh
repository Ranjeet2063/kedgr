#!/bin/bash
# Service probes distinguish Compose projects sharing web, follow remote placement and use a running replica.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

TWO_SERVERS_NAME="compose service probe target"
. "$(dirname "$0")/../two-servers.sh"
export HOME="$FS_HOME"

start_server "$server_a"
start_server "$server_b"
ip_a=$(bash "$fixture" ip "$server_a") || die "cannot find A's address"
ip_b=$(bash "$fixture" ip "$server_b") || die "cannot find B's address"
inside "$server_a" docker swarm init --advertise-addr "$ip_a" >/dev/null </dev/null || die "cannot init A's Swarm"
inside "$server_a" docker swarm join-token -q worker </dev/null |
  inside "$server_b" sh -c 'read -r token && exec docker swarm join --advertise-addr "$1" --token "$token" "$2:2377"' sh "$ip_b" "$ip_a" >/dev/null ||
  die "B could not join A's Swarm"
node_b=$(inside "$server_b" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read B's node ID"
node_ready() { [ "$(inside "$server_a" docker node inspect --format '{{.Status.State}}' "$node_b" </dev/null)" = ready ]; }
wait_for "B as a ready Swarm node" node_ready || die "B did not become ready"
inside "$server_a" docker node update --label-add kedgr.server=b "$node_b" >/dev/null </dev/null || die "cannot label B"

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" || die "cannot make the manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }
probes=()
write_probe_manifest() {
  local probe app role
  cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
network: $NETWORK
servers:
  a:
    ssh: ops@$server_a
    address: $ip_a
    agent: true
  b:
    ssh: ops@$server_b
    address: $ip_b
apps:
  alpha:
    kind: compose
    file: alpha.yml
    placement: {server: b}
  beta:
    kind: compose
    file: beta.yml
    placement: {server: a}
  gamma:
    kind: compose
    file: gamma.yml
    placement: {server: a}
YML
  if [ "${#probes[@]}" -gt 0 ]; then
    echo 'probes:' >>"$mdir/kedgr.yml"
    for probe in "${probes[@]}"; do
      app=${probe%%_*}
      role=', role: web'
      [ "$probe" != alpha_only ] || role=
      cat >>"$mdir/kedgr.yml" <<YML
  $probe:
    service: {app: $app$role, port: 80}
    interval: 2s
    timeout: 2s
    failures: 1
YML
    done
  fi
}
for app in alpha beta gamma; do
  cat >"$mdir/$app.yml" <<YML
services:
  web:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    networks: [env]
YML
  case $app in
    alpha) echo "    container_name: $PROJECT-$ENVN-alpha-custom" >>"$mdir/$app.yml" ;;
    beta) echo '    entrypoint: ["tail", "-f", "/dev/null"]' >>"$mdir/$app.yml" ;;
    gamma) printf '    restart: "no"\n    deploy:\n      replicas: 2\n' >>"$mdir/$app.yml" ;;
  esac
  cat >>"$mdir/$app.yml" <<'YML'
networks:
  env:
    external: true
    name: ${KEDGR_NETWORK}
YML
done
write_probe_manifest

"$BIN" setup -e "$ENVN" --server a --binary "$BIN" --no-install-docker \
  --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup.json" 2>"$LOG/compose-probe-setup.stderr" ||
  { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup.json" >&2; die "setup failed on A"; }
token=$(jq -er '.token | select(startswith("bty."))' "$private/setup.json") || die "setup returned no token"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg") || die "the config names no token variable"
export "$token_env=$token"

# The remote node serves Docker for the app's placement, as in scenario 105.
inside "$server_b" sh -c 'cat > /usr/local/bin/kedgr && chmod 755 /usr/local/bin/kedgr' <"$BIN" || die "cannot copy kedgr to B"
inside "$server_b" sh -ec 'useradd --system --no-create-home --shell /usr/sbin/nologin kedgr; usermod -aG docker kedgr' </dev/null || die "cannot add B's kedgr user"
inside "$server_a" systemctl stop kedgr </dev/null || die "cannot stop the agent"
digest=$(inside "$server_a" setpriv --reuid=kedgr --regid=kedgr --init-groups \
  /usr/local/bin/kedgr agent server-register "$node_b" "$ip_b:7711" </dev/null) || die "cannot register B"
printf '{"listen":"%s:7711","token_digest":"%s"}\n' "$ip_b" "${digest#sha256:}" |
  inside "$server_b" sh -ec 'install -d -m 755 /etc/kedgr; umask 027; cat > /etc/kedgr/node.json; chgrp kedgr /etc/kedgr/node.json' || die "cannot write B's node config"
inside "$server_b" systemd-run --quiet --unit kedgr-node-e2e --uid kedgr --gid kedgr \
  -p StateDirectory=kedgr-node -p StateDirectoryMode=0700 /usr/local/bin/kedgr node --config /etc/kedgr/node.json </dev/null || die "cannot start B's node"
node_listening() { [ "$(inside "$server_a" curl -s -o /dev/null -w '%{http_code}' "http://$ip_b:7711/v1.44/swarm" </dev/null)" = 401 ]; }
wait_for "B's node" node_listening || die "B's node did not answer"
inside "$server_a" systemctl start kedgr </dev/null || die "cannot start the agent"
wait_for "the agent" curl_local -fsS -o /dev/null "http://$ip_a:7710/healthz" || die "the agent did not answer"
cd "$mdir" || die "cannot enter the manifest directory"
for app in alpha beta gamma; do
  cli deploy "$app" --manifest-dir "$mdir" >"$LOG/compose-probe-deploy-$app.out" 2>&1 || die "cannot deploy $app"
done

# Each assertion reads one successful JSON listing; wait_for supplies polling and a failure-only watchdog.
check_state() {
  checks=$(cli checks --json </dev/null) || return 1
  jq -e --arg n "probe:$1" --arg s "$2" '[.[] | select(.name == $n)] | length == 1 and .[0].state == $s' <<<"$checks" >/dev/null
}
wait_check() {
  local attempt
  for attempt in $(seq 1 8); do
    wait_for "probe:$1=$2" check_state "$1" "$2" 2>/dev/null && return 0
  done
  return 1
}
assert_probe() {
  local name=$1 want=$2
  if wait_check "$name" "$want"; then
    pass "$name reaches $want"
  else
    printf '%s\n' "$checks" >"$LOG/compose-probe-$name.json"
    got=$(jq -r --arg n "probe:$name" '.[] | select(.name == $n) | .state' <<<"$checks") || die "invalid checks JSON"
    fail "$name reaches $want" "want '$want', got '$got'"
  fi
}
add_probes() {
  probes+=("$@")
  write_probe_manifest
  cli apply --manifest-dir "$mdir" >"$LOG/compose-probe-apply-${probes[-1]}.out" 2>&1 || die "cannot apply probes"
}

add_probes alpha_named alpha_only beta_web
assert_probe alpha_named ok
assert_probe alpha_only ok
assert_probe beta_web critical

# A single complete listing proves both replica identities and states before any stop or start.
gamma_project="$PROJECT-$ENVN-gamma"
gamma=$(complete_listing inside "$server_a" docker ps -a --filter "label=com.docker.compose.project=$gamma_project" \
  --format '{{.Label "com.docker.compose.container-number"}} {{.Names}} {{.State}}') || die "cannot list gamma's containers"
expect_eq "gamma starts with two running replicas" \
  "$(printf '1 %s-web-1 running\n2 %s-web-2 running' "$gamma_project" "$gamma_project")" "$(sort <<<"$gamma")"
[ "$(wc -l <<<"$gamma")" -eq 2 ] || die "gamma does not have two replicas"
replica1="$gamma_project-web-1"
replica2="$gamma_project-web-2"
web_ready() { inside "$server_a" docker exec "$1" wget -q -O /dev/null http://127.0.0.1/ </dev/null; }
wait_for "gamma replica 1's listener" web_ready "$replica1" || die "replica 1 did not listen"
wait_for "gamma replica 2's listener" web_ready "$replica2" || die "replica 2 did not listen"
assert_gamma_states() {
  local listing
  listing=$(complete_listing inside "$server_a" docker ps -a --filter "label=com.docker.compose.project=$gamma_project" \
    --format '{{.Names}} {{.State}}') || die "cannot list gamma's states"
  expect_eq "gamma replicas are $1 and $2" \
    "$(printf '%s %s\n%s %s' "$replica1" "$1" "$replica2" "$2")" "$(sort <<<"$listing")"
}

inside "$server_a" docker stop "$replica2" >/dev/null </dev/null || die "cannot stop replica 2"
assert_gamma_states running exited
add_probes gamma_r1_running
assert_probe gamma_r1_running ok

inside "$server_a" docker start "$replica2" >/dev/null </dev/null || die "cannot start replica 2"
wait_for "gamma replica 2's listener" web_ready "$replica2" || die "replica 2 did not listen after starting"
inside "$server_a" docker stop "$replica1" >/dev/null </dev/null || die "cannot stop replica 1"
assert_gamma_states exited running
add_probes gamma_r2_running
assert_probe gamma_r2_running ok

inside "$server_a" docker stop "$replica2" >/dev/null </dev/null || die "cannot stop replica 2 again"
assert_gamma_states exited exited
add_probes gamma_down
assert_probe gamma_down critical

finish
