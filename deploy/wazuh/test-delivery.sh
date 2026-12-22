#!/usr/bin/env bash
# Does the forward feed reach Wazuh 5.0 whole, decoded and as findings?
#
# Starts a throwaway Wazuh indexer, manager and agent on a Docker network with
# no way out, gives the agent the <localfile> block of docs/limitations.md,
# loads the decoders and the rule beside this script, and compares what the
# daemon's own sink wrote with what the manager received. Every password and
# certificate is made up for the run. Nothing is left but the images, also
# after a failure.
#
# usage: nix develop -c deploy/wazuh/test-delivery.sh
# Needs docker, jq, 3.3 GB of images on the first run, 2 GB of disk, 5 GB of
# memory and about 20 minutes, so CI does not run it. Written on rootless Docker.
#   FORWARD_FEED=<path>  a built examples/forward_feed, in place of cargo
#   KEEP=1               leave the containers and the work directory
set -euo pipefail

# 5.0.0, by digest.
INDEXER=wazuh/wazuh-indexer@sha256:1be5e14fe24ad87935f8f7fd1b8a801ccb3829dac61ad7d2299ca508fd34d61e
MANAGER=wazuh/wazuh-manager@sha256:ae653083a01e0cd7c442e21e903e1f55184a331ef9269ecbbafee8866ad4c171
AGENT=wazuh/wazuh-agent@sha256:d87b12ff626ac3719fa6a6d3b5773fa7120788b24f76b1c3c862a9eeab1d5ef6

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
N=trueroot-wazuh-$$
T=$(mktemp -d)
CM=/_plugins/_content_manager
fails=0

cleanup() {
	if [ -n "${KEEP:-}" ]; then
		echo "kept: containers and network $N*, $T"
		return
	fi
	docker rm -fv "$N-agent" "$N-manager" "$N-indexer" >/dev/null 2>&1 || true
	docker network rm "$N" >/dev/null 2>&1 || true
	rm -rf "$T"
}
trap cleanup EXIT

pass() { echo "PASS $1"; }
fail() {
	echo "FAIL $1"
	fails=$((fails + 1))
}

# wait_for <seconds> <what> <command...>: runs the command until it succeeds.
wait_for() {
	local end=$((SECONDS + $1)) what=$2
	shift 2
	until "$@" >/dev/null 2>&1; do
		if [ "$SECONDS" -ge "$end" ]; then
			echo "no $what in time" >&2
			return 1
		fi
		sleep 5
	done
}

# os <method> <path> [content type]: a request to the indexer, body on stdin.
os() {
	docker exec -i "$N-indexer" bash -c '
		. /run/secrets/wazuh-credentials
		curl -sSk --fail-with-body -X "$0" -H "Content-Type: application/$2" --data-binary @- \
			-K <(printf "user = \"admin:%s\"\n" "$WAZUH_INDEXER_ADMIN_PASSWORD") \
			"https://localhost:9200$1"' "$1" "$2" "${3:-json}"
}
get() { os GET "$1" </dev/null; }

# search <index>: its documents. Fails if the request does or if the answer is
# incomplete (it holds 10000 at most), so a failure never looks like "none".
search() {
	get "/$1/_search?size=10000" >"$T/search" || return
	jq -nc 'input | if (.timed_out | not) and ._shards.failed == 0
			and .hits.total == {value: (.hits.hits | length), relation: "eq"}
		then .hits.hits[]._source else error("the search left events out") end' "$T/search"
}

# enrollment_token: one from the manager's API.
enrollment_token() {
	docker exec "$N-manager" bash -c '
		. /run/secrets/wazuh-credentials
		api=https://localhost:55000
		t=$(curl -sSkf -X POST "$api/security/user/authenticate?raw=true" \
			-K <(printf "user = \"wazuh:%s\"\n" "$WAZUH_MANAGER_API_PASSWORD"))
		curl -sSkf -X POST "$api/agents/enrollment-tokens" -H "Content-Type: application/json" \
			-K <(printf "header = \"Authorization: Bearer %s\"\n" "$t") \
			--data "{\"address\": \"wazuh.manager\", \"embed_ca\": true}"' | jq -er .data.token
}

# feed <name> [options]: writes events, their ids to $T/<name>.
feed() {
	local name=$1
	shift
	"$FORWARD_FEED" "$T/feed" "$@" >"$T/$name"
}

# sent, arrived <name>: those events as lines, on disk and in the manager's raw
# copies, which it takes before any decoder runs.
sent() { grep -hFf "$T/$1" "$T"/feed/events-*.jsonl | sort; }
arrived() {
	search wazuh-events-raw-v5 |
		jq -r '.event.original // empty
			| select(contains("\"type\":\"trueroot\"")) | sub("^[^{]*"; "")' |
		sort >"$T/arrived" || return
	grep -Ff "$T/$1" "$T/arrived" || [ $? -eq 1 ] # 1: no such line
}
all_arrived() { cmp -s <(sent "$1") <(arrived "$1"); }
count() { "$1" "$2" | wc -l; }

# expect_all <what> <name>: each line arrives once, byte for byte.
expect_all() {
	if wait_for 300 "full delivery" all_arrived "$2"; then
		pass "$1 ($(count sent "$2") lines)"
	else
		fail "$1: sent $(count sent "$2"), arrived $(count arrived "$2")"
	fi
}
# expect_none <what> <name>: call it once later lines are known to be through.
# A failed search ends the script here.
expect_none() {
	local n
	n=$(count arrived "$2")
	if [ "$n" -eq 0 ]; then pass "$1"; else fail "$1: $n lines arrived"; fi
}

# decoded <index> <name>: the events with those ids in a wazuh-*-v5-security index.
decoded() {
	search "wazuh-$1-v5-security" |
		jq -c --rawfile ids "$T/$2" '($ids | split("\n")) as $ids
			| select(.event.id as $i | $ids | index($i))'
}
have() { [ "$(decoded "$1" "$2" | wc -l)" -ge "$3" ]; }

agent_conf() { docker exec "$N-agent" sed -n '/trueroot/p' /var/ossec/etc/ossec.conf; }

# --- the feed's writer, certificates, credentials

if [ -z "${FORWARD_FEED:-}" ]; then
	(cd "$REPO" && cargo build -p trueroot --example forward_feed)
	FORWARD_FEED=$(cd "$REPO" && cargo metadata --format-version 1 --no-deps |
		jq -r .target_directory)/debug/examples/forward_feed
fi
mkdir -p "$T/feed" "$T/certs/manager"

# The manager wants its keys in group 101 and leaf certificates marked CA:FALSE.
docker run --rm --network none --user 0 --entrypoint bash -v "$T/certs:/c" "$INDEXER" -ec '
	cd /c
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ca.key -out root-ca.pem -subj "/CN=test-ca"
	mk() {
		openssl req -newkey rsa:2048 -nodes -keyout "$1-key.pem" -out "$1.csr" \
			-subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=$2"
		printf "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:%s\n" "$2" >ext
		openssl x509 -req -in "$1.csr" -CA root-ca.pem -CAkey ca.key -CAcreateserial \
			-days 2 -out "$1.pem" -extfile ext
	}
	mk indexer wazuh.indexer
	mk admin admin
	mk remoted wazuh.manager
	mk apid wazuh.manager
	chmod 644 ./*.pem
	cp root-ca.pem remoted*.pem apid*.pem manager/
	chgrp 101 manager/*
	chmod 640 manager/*' 2>"$T/openssl.log"

pw() { printf 'Aa1.%s' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"; }
manager_pw=$(pw)
cat >"$T/indexer.env" <<EOF
WAZUH_INDEXER_ADMIN_PASSWORD=$(pw)
WAZUH_INDEXER_KIBANASERVER_PASSWORD=$(pw)
WAZUH_INDEXER_MANAGER_PASSWORD=$manager_pw
EOF
cat >"$T/manager.env" <<EOF
WAZUH_INDEXER_MANAGER_PASSWORD=$manager_pw
WAZUH_MANAGER_API_PASSWORD=$(pw)
WAZUH_MANAGER_WUI_PASSWORD=$(pw)
EOF
chmod 644 "$T"/*.env

# --- indexer, manager, agent

docker network create --internal "$N" >/dev/null
c=/usr/share/wazuh-indexer/config/certs
docker run -d --name "$N-indexer" --network "$N" --hostname wazuh.indexer --network-alias wazuh.indexer \
	--memory 4g -e OPENSEARCH_JAVA_OPTS='-Xms2g -Xmx2g' -e bootstrap.memory_lock=false \
	-e network.host=0.0.0.0 -e node.name=wazuh.indexer -e discovery.seed_hosts=wazuh.indexer \
	-e cluster.initial_cluster_manager_nodes=wazuh.indexer -e node.max_local_storage_nodes=1 \
	-e plugins.security.allow_default_init_securityindex=true \
	-e NODES_DN='CN=wazuh.indexer,OU=Wazuh,O=Wazuh,L=California,C=US' \
	-v "$T/indexer.env:/run/secrets/wazuh-credentials:ro" \
	-v "$T/certs/root-ca.pem:$c/root-ca.pem" \
	-v "$T/certs/indexer.pem:$c/indexer.pem" -v "$T/certs/indexer-key.pem:$c/indexer-key.pem" \
	-v "$T/certs/admin.pem:$c/admin.pem" -v "$T/certs/admin-key.pem:$c/admin-key.pem" \
	"$INDEXER" >/dev/null
# Vulnerability detection is off: its feed, which the indexer image carries,
# would take 8 GB in the manager.
m=/etc/wazuh-manager
s=$T/certs/manager
docker run -d --name "$N-manager" --network "$N" --hostname wazuh.manager --network-alias wazuh.manager \
	-e WAZUH_INDEXER_HOSTS=wazuh.indexer:9200 -e WAZUH_NODE_NAME=manager \
	-e WAZUH_CLUSTER_NODES=wazuh.manager -e WAZUH_CLUSTER_BIND_ADDR=wazuh.manager \
	-v "$T/manager.env:/run/secrets/wazuh-credentials:ro" \
	-v "$s/root-ca.pem:$m/ca/root-ca.pem" -v "$s/root-ca.pem:$m/certs/root-ca.pem" \
	-v "$s/root-ca.pem:$m/certs/indexer-ca.pem" \
	-v "$s/remoted.pem:$m/certs/remoted.pem" -v "$s/remoted-key.pem:$m/certs/remoted-key.pem" \
	-v "$s/apid.pem:$m/certs/apid.pem" -v "$s/apid-key.pem:$m/certs/apid-key.pem" \
	--entrypoint bash "$MANAGER" -c '
		sed -i "/<vulnerability-detection>/,/<.vulnerability-detection>/s/<enabled>yes/<enabled>no/" \
			/etc/wazuh-manager/wazuh-manager.conf
		exec tini -- /entrypoint.sh' >/dev/null

manager_log() { docker logs "$N-manager" 2>&1 | grep -F "$1"; }
echo "waiting for the manager, some minutes"
wait_for 1200 "manager ready" manager_log 'Event processing is now active'
# The manager says so once at its start, and again when it has the change.
settings_read() { manager_log 'Remote settings synchronized: changes detected' | wc -l; }
settings_newer() { [ "$(settings_read)" -gt "$1" ]; }
old=$(settings_read || true)
os PUT /_plugins/_setup/settings <<<'{"engine":{"index_raw_events":true}}' >/dev/null
wait_for 300 "raw event copies" settings_newer "$old"

printf 'WAZUH_ENROLLMENT_TOKEN=%s\nWAZUH_AGENT_NAME=feed-host\n' "$(enrollment_token)" >"$T/agent.env"
docker run -d --name "$N-agent" --network "$N" --hostname feed-host --env-file "$T/agent.env" \
	-v "$T/feed:/var/log/trueroot/forward:ro" "$AGENT" >/dev/null

# --- without the block, then with it

feed no_block
sleep 90 # the agent looks for new files every 64 s
# A line in a log the packaged agent does read shows that the way is open.
docker exec "$N-agent" sh -c 'echo feed-test-marker >>/var/ossec/logs/active-responses.log'
marker() { search wazuh-events-raw-v5 | grep -F feed-test-marker; }
wait_for 300 "event from the agent" marker
expect_none "without the <localfile> block nothing arrives" no_block

{
	echo '<ossec_config>'
	sed -n '/^<localfile>$/,/^<\/localfile>$/p' "$REPO/docs/limitations.md"
	echo '</ossec_config>'
} | docker exec -i "$N-agent" bash -c '
	cat >>/var/ossec/etc/ossec.conf
	/var/ossec/bin/wazuh-control restart' >/dev/null
[ -n "$(agent_conf)" ] || {
	echo "no <localfile> block in docs/limitations.md" >&2
	exit 1
}
sleep 20

feed plain
expect_all "with the block each line arrives once, unchanged" plain
feed_events() {
	search 'wazuh-events-v5-*' >"$T/feed_events" || return
	grep -F '\"type\":\"trueroot\"' "$T/feed_events" || [ $? -eq 1 ]
}
sleep 10 # an event shows in its index some seconds after the raw copy
n=$(feed_events | wc -l) # a failed search ends the script here
if [ "$n" -eq 0 ]; then
	pass "without our decoder no line becomes an event"
else
	fail "Wazuh decodes the feed by itself: the decoder may no longer be needed"
fi

# --- decoders, rule, detector

new_id() { jq -er .message; }
integration() {
	jq -n --arg t "$1" --arg c "$2" \
		'{resource: {metadata: {title: $t, author: "trueroot"}, category: $c, enabled: true}}' |
		os POST "$CM/integrations" | new_id
}
decoder() {
	{
		printf 'integration: %s\nresource:\n' "$1"
		sed 's/^/  /' "$HERE/$2"
	} | os POST "$CM/decoders" yaml | new_id
}
# promote <space>: everything in that space, not only what this script made.
promote() {
	get "$CM/promote?space=$1" |
		jq --arg s "$1" '{space: $s, changes: (.changes | map_values(map({id, operation})))}' |
		os POST "$CM/promote" >/dev/null
}
root=$(integration trueroot-root unclassified)
ours=$(integration trueroot security)
root_decoder=$(decoder "$root" decoder-root.yml)
decoder "$ours" decoder-trueroot.yml >/dev/null
rule=$(jq --arg i "$ours" '{integration: $i, resource: .}' "$HERE/rule-trueroot.json" |
	os POST "$CM/rules" | new_id)
# Only for a custom space with nothing else in it: this replaces the root
# decoder, title, author and description of the policy that is there.
get /wazuh-threatintel-policies-a/_search |
	jq --arg r "$root_decoder" '.hits.hits[]._source | select(.space.name == "draft").document
		| {resource: {root_decoder: $r, integrations, filters, enrichments, enabled,
			index_unclassified_events, index_discarded_events,
			metadata: {title: .metadata.title, author: "trueroot", description: "Custom space",
				documentation: "", references: []}}}' |
	os PUT "$CM/policy/draft" >/dev/null
promote draft
promote test
jq --arg r "$rule" '.inputs[0].detector_input.custom_rules = [{id: $r}]' "$HERE/detector-trueroot.json" |
	os POST /_plugins/_security_analytics/detectors >/dev/null
wait_for 600 "custom space on the manager" manager_log "Successfully synchronized space 'custom'"

feed decoded
expect_all "the feed still arrives with our decoder" decoded
wait_for 180 "decoded events" have events decoded 12 || true
decoded events decoded >"$T/events"
if [ "$(feed_events | wc -l)" -gt 0 ] && [ "$(jq -r .event.id "$T/events" | sort)" = "$(sort "$T/decoded")" ]; then
	pass "every line decodes, once"
else
	fail "sent 12 lines, decoded $(wc -l <"$T/events")"
fi
# Each event names its host twice: the agent's name, and trueroot's own fields.
if jq -es --arg h "$(uname -n)" 'all(.wazuh.agent.name == "feed-host"
	and .host.name == $h and (.host.id | length) == 32)' "$T/events" >/dev/null; then
	pass "each event names its host"
else
	fail "an event without its host"
fi
alerts=$(jq -r 'select(.event.kind == "alert").event.id' "$T/events" | sort)
wait_for 240 "findings" have findings decoded 9 || true
if [ "$(decoded findings decoded | jq -r .event.id | sort)" = "$alerts" ] && [ -n "$alerts" ]; then
	pass "every alert raises one finding, coverage reports none"
else
	fail "findings: $(decoded findings decoded | jq -r .event.action | sort | tr '\n' ' ')"
fi

# --- rotation, restarts, an unreachable manager

feed rotated --count 325 --max-bytes 524288 --interval-ms 100
expect_all "nothing is lost or doubled over $(find "$T/feed" -name 'events-*' | wc -l) chunks" rotated
feed next_day --at "$(date -u -d tomorrow +%F)T00:00:01Z"
expect_all "nor at the change of day" next_day

sleep 70 # the agent saves its place every 60 s
docker stop -t 60 "$N-agent" >/dev/null
before=$(find "$T/feed" -name 'events-*' | wc -l)
feed while_down --count 1 --max-bytes 524288
feed new_chunk --count 65 --max-bytes 524288
[ "$(find "$T/feed" -name 'events-*' | wc -l)" -gt "$before" ]
newest=$(find "$T/feed" -name "events-$(date -u +%F).*" | sort -V | tail -n 1)
jq -r .event.id "$newest" >"$T/in_newest"
docker start "$N-agent" >/dev/null
sleep 45
feed after_start
expect_all "after an agent restart new lines arrive" after_start
expect_all "a line written to a known chunk while the agent was down arrives" while_down
grep -Fxf "$T/in_newest" "$T/new_chunk" >"$T/skipped"
expect_none "known gap: a chunk begun while the agent was down is skipped" skipped

docker stop -t 60 "$N-manager" >/dev/null
feed manager_down --count 325 --interval-ms 200
docker start "$N-manager" >/dev/null
expect_all "lines written while the manager was down arrive later" manager_down

# --- long lines

feed fits --count 1 --line-bytes 65279
feed too_long --count 1 --line-bytes 65280
feed after_long
expect_all "a line of 65279 bytes arrives" fits
expect_all "the lines after an overlong one arrive" after_long
expect_none "known gap: a longer line is dropped" too_long

echo "$fails failed"
[ "$fails" -eq 0 ]
