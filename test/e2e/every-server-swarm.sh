#!/bin/bash
# Shared three-server Swarm cluster setup for every_server scenarios, sourced after lib.sh and two-servers.sh.
# s1 runs the agent without a tier label; s2 (a2) and s3 (a3) carry tier=api.
# Callers write $mdir/kedgr.yml and then invoke setup_every_server_agent [LOG_PREFIX].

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

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" || die "cannot make the manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }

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

# setup_every_server_agent [LOG_PREFIX]: runs kedgr setup on s1 from $mdir, installs and registers kedgr-node on s2
# and s3, starts the agent, verifies server list, and enters $mdir.
setup_every_server_agent() {
  local prefix=${1:-every-server} token token_env out code

  "$BIN" setup -e "$ENVN" --server s1 --binary "$BIN" --no-install-docker \
    --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup.json" 2>"$LOG/${prefix}-setup.stderr" ||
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
  printf '%s\n' "$out" >"$LOG/${prefix}-servers.json"
  expect_code "server list answers" 0 "$code" "$out"
  expect_eq "s1 carries kedgr.server=s1" s1 "$(jq -r '.[] | select(.name == "s1") | .labels["kedgr.server"] // empty' <<<"$out" 2>&1)"
  expect_eq "a2's node is current" current "$(jq -r '.[] | select(.name == "a2") | .node // empty' <<<"$out" 2>&1)"
  expect_eq "a3's node is current" current "$(jq -r '.[] | select(.name == "a3") | .node // empty' <<<"$out" 2>&1)"

  cd "$mdir" || die "cannot enter the manifest directory"
}
