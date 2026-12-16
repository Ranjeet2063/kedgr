#!/bin/bash
# 119-public-port-findings proves that a port opening while public_ports already warns reaches the server's channels at
# once, with reminders off. Marker A keeps the check warning. Marker B then opens, and both channels get one new-finding
# alert naming B and not A. B closes and opens again at the same binding, which alerts again. Marker C opens on a later
# restart: its alert shows that an evaluation ran, and B is not alerted again. Other runs on the shared daemon can publish
# their own ports, so finding counts select this run's server, check, message form and marker. Initial warnings name A
# unless marked as truncated, in which case A's delivered key proves its inclusion in the same persisted incident.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

marker_owner="$FIXTURE_ID.$(openssl rand -hex 8)"
private=$(mktemp -d "$E2E_ROOT/public-port-findings.XXXXXX") || exit 1
server_chat=119

# marker_name LETTER: the container that publishes marker LETTER.
marker_name() { printf '%s-%s-finding-%s' "$PROJECT" "$ENVN" "$1"; }

# owned_marker LETTER: verify the run's label, and the recorded ID when recording succeeded.
owned_marker() {
  local id want
  want=""
  if [ -f "$private/marker-$1" ]; then
    want=$(cat "$private/marker-$1" 2>/dev/null) || want=""
  fi
  [[ $want =~ ^[0-9a-f]{64}$ ]] || want=""
  id=$(d inspect --format '{{.Id}} {{index .Config.Labels "kedgr.e2e.fixture"}}' "$(marker_name "$1")" 2>/dev/null |
    awk -v owner="$marker_owner" -v want="$want" '$2 == owner && (want == "" || $1 == want) { print $1 }') || return 1
  [[ $id =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s\n' "$id"
}

# remove_marker LETTER: removes this run's marker LETTER after rechecking its label and ID.
remove_marker() {
  local id existing
  existing=$(d ps -aq --no-trunc --filter "name=^/$(marker_name "$1")\$") || return 1
  if [ -z "$existing" ]; then
    rm -f "$private/marker-$1"
    return
  fi
  id=$(owned_marker "$1") || return 1
  [ "$id" = "$existing" ] || return 1
  d rm -f "$id" >/dev/null || return 1
  rm -f "$private/marker-$1"
}

cleanup() {
  local letter
  for letter in a b c; do
    remove_marker "$letter" || echo "could not remove public port marker $letter" >&2
  done
  rm -rf -- "$private"
}
trap cleanup EXIT

# port_busy PORT: true when a socket listens on PORT on any address. It reads the kernel's tables, as the agent does.
port_busy() {
  awk -v p="$(printf '%04X' "$1")" '$4 == "0A" { split($2, a, ":"); if (a[2] == p) found = 1 } END { exit !found }' /proc/net/tcp /proc/net/tcp6 2>/dev/null
}
port_free() { ! port_busy "$1"; }

# Keep marker rendering exact: these are the producer's named ports, which precede "on ADDRESS" with a note.
# free_port EXCLUDED...: an unnamed free port in 20000-39999 other than the excluded ones.
free_port() {
  local candidate taken excluded
  for _ in $(seq 1 50); do
    candidate=$((20000 + RANDOM % 20000))
    case $candidate in 22|80|443|2375|2376|2377|7946|5432|3306|6379|27017) continue ;; esac
    taken=0
    for excluded in "$@"; do [ "$candidate" != "$excluded" ] || taken=1; done
    if [ "$taken" -eq 0 ] && port_free "$candidate"; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

# start_marker LETTER PORT: publishes the web image on 0.0.0.0:PORT under this run's label and records its one ID.
start_marker() {
  local name existing id labelled
  name=$(marker_name "$1")
  existing=$(d ps -aq --no-trunc --filter "name=^/${name}\$") || return 1
  [ -z "$existing" ] || { echo "container $name already exists" >&2; return 1; }
  id=$(d create --name "$name" --label "kedgr.e2e.fixture=$marker_owner" -p "0.0.0.0:$2:80" \
    "$REG/e2e/web@$WEB_V1_DIGEST") || return 1
  [[ $id =~ ^[0-9a-f]{64}$ ]] || { echo "unexpected container ID for $name" >&2; return 1; }
  printf '%s\n' "$id" > "$private/marker-$1" || return 1
  labelled=$(owned_marker "$1") || return 1
  [ "$labelled" = "$id" ] || return 1
  d start "$id" >/dev/null || return 1
  wait_for "port $2 listening" port_busy "$2"
}

die() { fail "$1" "$2"; finish; }

port_a=$(free_port) || die "a free port for marker A" "none found in 20000-39999"
port_b=$(free_port "$port_a") || die "a free port for marker B" "none found in 20000-39999"
port_c=$(free_port "$port_a" "$port_b") || die "a free port for marker C" "none found in 20000-39999"
echo "  marker ports: A $port_a, B $port_b, C $port_c"
server=$(jq -er '.server | strings | select(test("^[a-z0-9][a-z0-9_-]*$"))' "$RUN/agent.json") ||
  die "read the fixture server" "agent.json names no usable server"

# 1. Marker A runs, and the server's Telegram and webhook destinations are configured with reminders off.
stop_agent
(umask 077; jq --arg chat "$server_chat" '.cluster.alerts = {reminder: "0s",
  telegram: {bot_token_secret: "SERVER_TG", chat_id: $chat}, webhook: {url_secret: "SERVER_HOOK"}}' \
  "$RUN/agent.json" > "$RUN/agent.json.new") && mv -f "$RUN/agent.json.new" "$RUN/agent.json" ||
  die "configure server destinations" "agent.json could not be written"
tr -d '\r\n' < "$RUN/tg-token" | "$CLUSTER_BIN" secret "$RUN/agent.json" SERVER_TG ||
  die "store the server Telegram token" "fixture-cluster secret failed"
printf 'http://%s/server' "$HOOK_LISTEN" | "$CLUSTER_BIN" secret "$RUN/agent.json" SERVER_HOOK ||
  die "store the server webhook URL" "fixture-cluster secret failed"
tg_reset || die "reset Telegram" "fake Telegram did not answer"
hook_reset || die "reset the webhook" "fake webhook did not answer"
start_marker a "$port_a" || die "start marker A" "the marker could not be started and identified"
start_agent || die "start the agent with server destinations" "agent did not answer"

# The jq helpers select one port's line in a public_ports detail or alert: it starts the text or follows a colon or a comma.
names_port='def names($p): test("(^|: |, )" + $p + " on 0\\.0\\.0\\.0( |,|\\.|$)");'
# An empty PORT counts full alerts.
# telegram_count FORM PORT [EXCLUDED]: messages that name PORT and not EXCLUDED.
telegram_count() {
  tg_messages | jq -e --arg chat "$server_chat" --arg form "$1" --arg port "$2" --arg excluded "${3:-}" "$names_port"'
    [.[] | select(.chat_id == $chat and (.text | test($form)) and
      ($port == "" or (.text | names($port))) and
      ($excluded == "" or (.text | names($excluded) | not)))] | length'
}
# webhook_count FORM PORT [EXCLUDED]: alerts with PORT in either field and EXCLUDED in neither.
webhook_count() {
  hook_requests | jq -e --arg server "$server" --arg form "$1" --arg port "$2" --arg excluded "${3:-}" "$names_port"'
    [.[] | select(.method == "POST" and .path == "/server") | .body | fromjson |
      select(.kind == "check" and .name == "public_ports" and .state == "warning" and .server == $server and
        .environment == "" and (.text | test($form)) and
        ($port == "" or (.text | names($port)) or (.detail | names($port))) and
        ($excluded == "" or (((.text | names($excluded)) or (.detail | names($excluded))) | not)))] | length'
}
subject="server $server( \\([^)]*\\))? public_ports: "
full_form="^🟠 $subject"
finding_form="^🟠 new findings?: $subject"

# initial_warning_names_a CHANNEL: each field must independently name A or carry the producer's truncation marker.
initial_warning_names_a() {
  case $1 in
    telegram)
      tg_messages | jq -e --arg chat "$server_chat" --arg form "$full_form" --arg a "$port_a" "$names_port"'
        [.[] | select(.chat_id == $chat and (.text | test($form)) and
          ((.text | names($a)) or (.text | endswith("..."))))] | length'
      ;;
    webhook)
      hook_requests | jq -e --arg server "$server" --arg form "$full_form" --arg a "$port_a" "$names_port"'
        [.[] | select(.method == "POST" and .path == "/server") | .body | fromjson |
          select(.kind == "check" and .name == "public_ports" and .state == "warning" and .server == $server and
            .environment == "" and (.text | test($form)) and
            ((.text | names($a)) or (.text | endswith("..."))) and
            ((.detail | names($a)) or (.detail | endswith("..."))))] | length'
      ;;
    *) return 1 ;;
  esac
}

delivered() { # FORM PORT COUNT [EXCLUDED]
  [ "$(telegram_count "$1" "$2" "${4:-}")" -ge "$3" ] && [ "$(webhook_count "$1" "$2" "${4:-}")" -ge "$3" ]
}
expect_delivered() { # WHAT FORM PORT COUNT [EXCLUDED]
  expect_eq "server Telegram $1" "$4" "$(telegram_count "$2" "$3" "${5:-}")"
  expect_eq "server webhook $1" "$4" "$(webhook_count "$2" "$3" "${5:-}")"
}
notified() { "$CLUSTER_BIN" notified "$RUN/cluster/state/state.db" public_ports warning; }
public_row() {
  python3 - "$RUN/cluster/state/state.db" <<'PY'
import json, sqlite3, sys

with sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True) as db:
    rows = db.execute("SELECT state, incident_started, incident_delivered, notified_state, delivered_keys "
                      "FROM checks WHERE environment=? AND name=?", ("cluster", "public_ports")).fetchall()
if len(rows) != 1:
    sys.exit("expected exactly one persisted public_ports check")
state, started, delivered, notified, raw = rows[0]
keys = json.loads(raw)
if not isinstance(keys, list) or not all(isinstance(k, str) and k for k in keys) or len(set(keys)) != len(keys):
    sys.exit("invalid persisted delivered keys")
print(json.dumps(dict(state=state, incident_started=started, incident_delivered=bool(delivered),
                      notified_state=notified, delivered_keys=keys)))
PY
}
incident_started=0
# stored PORT... [-PORT...]: exact delivered bindings in the same warning incident, independent of display truncation.
# After B was delivered, only a complete reading can remove B while this incident and A's key remain.
stored() {
  local row arg
  row=$(public_row) || return 1
  jq -e --argjson started "$incident_started" '.state == "warning" and .notified_state == "warning" and
    .incident_delivered and .incident_started > 0 and ($started == 0 or .incident_started == $started)' \
    <<< "$row" >/dev/null || return 1
  for arg in "$@"; do
    case $arg in
      -*) jq -e --arg key "0.0.0.0:${arg#-}" '.delivered_keys | index($key) == null' <<< "$row" >/dev/null || return 1 ;;
      *) jq -e --arg key "0.0.0.0:$arg" '.delivered_keys | index($key) != null' <<< "$row" >/dev/null || return 1 ;;
    esac
  done
}
initial_delivered() {
  [ "$(initial_warning_names_a telegram)" -ge 1 ] &&
    [ "$(initial_warning_names_a webhook)" -ge 1 ] && notified && stored "$port_a"
}

# 2. Each channel names A or carries a truncation marker, and the untruncated delivery checkpoint includes A.
wait_for "the initial warning delivering A" initial_delivered || die "initial warning delivering A" "no delivery or checkpoint"
incident_started=$(public_row | jq -er '.incident_started | numbers | select(. > 0)') ||
  die "record the warning incident" "no persisted incident start"
expect_eq "server Telegram warning names A unless truncated" 1 "$(initial_warning_names_a telegram)"
expect_eq "server webhook warning names A unless truncated" 1 "$(initial_warning_names_a webhook)"
pass "the initial public_ports warning records marker A"

# 3. B opens while A keeps the check warning. One new-finding alert names B and not A.
stop_agent
start_marker b "$port_b" || die "start marker B" "the marker could not be started and identified"
start_agent || die "restart the agent with marker B" "agent did not answer"
wait_for "the stored delivery keys for A and B" stored "$port_a" "$port_b" ||
  die "stored delivery keys include B" "$(public_row 2>&1)"
if ! wait_for "the new-finding alert naming B" delivered "$finding_form" "$port_b" 1 "$port_a"; then
  fail "new-finding alert naming B" "Telegram: $(tg_messages | jq -c --arg chat "$server_chat" '[.[] | select(.chat_id == $chat) | .text]')"
  finish
fi
expect_delivered "new finding B" "$finding_form" "$port_b" 1 "$port_a"
expect_delivered "new finding naming A" "$finding_form" "$port_a" 0
expect_delivered "full warning for the same incident" "$full_form" "" 1

# 4. B closes while A remains, and a complete reading records its absence. B then opens at the same binding and alerts again.
stop_agent
remove_marker b || die "remove marker B" "ownership could not be verified or docker rm failed"
wait_for "port $port_b released" port_free "$port_b" || die "release port B" "port $port_b still listens"
start_agent || die "restart the agent without marker B" "agent did not answer"
wait_for "the stored warning without B" stored "$port_a" "-$port_b" ||
  die "stored warning forgets B" "$(public_row 2>&1)"
stop_agent
start_marker b "$port_b" || die "restart marker B" "the marker could not be started and identified"
start_agent || die "restart the agent with marker B again" "agent did not answer"
wait_for "the second new-finding alert naming B" delivered "$finding_form" "$port_b" 2 "$port_a" ||
  die "second new-finding alert naming B" "no second alert after B returned"
expect_delivered "new finding B after it returned" "$finding_form" "$port_b" 2 "$port_a"

# 5. A later restart with C added runs a fresh evaluation, which C's alert proves. B is not alerted again.
stop_agent
start_marker c "$port_c" || die "start marker C" "the marker could not be started and identified"
start_agent || die "restart the agent with marker C" "agent did not answer"
wait_for "the new-finding alert naming C" delivered "$finding_form" "$port_c" 1 "$port_b" ||
  die "new-finding alert naming C" "no alert for C"
expect_delivered "new finding C without A or B" "$finding_form" "$port_c" 1 "$port_b"
expect_delivered "new finding naming A" "$finding_form" "$port_a" 0
expect_delivered "new finding B after the later evaluation" "$finding_form" "$port_b" 2
expect_delivered "full warning for the same incident" "$full_form" "" 1
if wait_for "the stored delivery keys for A, B and C" stored "$port_a" "$port_b" "$port_c"; then
  pass "the stored delivery keys still include A, B and C"
else
  fail "the stored delivery keys still include A, B and C" "$(public_row 2>&1)"
fi

for letter in c b a; do
  if remove_marker "$letter"; then
    pass "removed public port marker $letter"
  else
    fail "remove public port marker $letter" "ownership could not be verified or docker rm failed"
  fi
done
finish
