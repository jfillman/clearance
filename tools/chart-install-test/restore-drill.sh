#!/usr/bin/env bash
# The restore drill, docs/backup.md drill 1b, on the kind cluster kubectl points at (.github/workflows/restore-drill.yaml
# makes one): a core whose database was restored to an older copy, without `clearance restore verify`, writes nothing and
# signs nothing. It drops the database of the install it makes, so it runs only against a kind cluster.
#
#   1. a plain Postgres, one clearance-witness, and clearance with the ledger on
#   2. records, until the witness has cosigned them
#   3. a database dump: the old point
#   4. more records, cosigned too
#   5. the core and clearance-api stopped, a second dump (for the control), the ledger volume's claim deleted
#   6. the old dump restored into an empty database
#   7. `helm upgrade` with the same values
#   8. the core must be in chain-suspect: nothing changed but one marker, the witness did not move, a write is refused
#   9. the control, so that step 8 can fail: the second dump restored, on which the core starts and writes, and the witness
#      cosigns
#  10. a dump taken after the last records and before their checkpoint was stored: `clearance restore verify` cannot confirm
#      it, confirms it with `--checkpoint` (the newer checkpoint, from an evidence packet), and the core starts on it
#
# Keys, and their order. The witness is told the log's public key (chart value logs) and the core the witness's (in
# ledger.witnessPolicy), so each side needs the other's before it is installed. Both pairs are therefore made first, with
# `clearance ledger keygen` from the image, and the ledger's key source is `file`. (With `minted` the log's public key
# exists only after the core has started, which needs the witness's.) Secret keys go from a file into a Secret and are
# never printed.
#
# The witness's state and the ledger volume are read on the kind node (`docker exec`): neither image has a shell.
#
#   IMAGE_REPO, IMAGE_TAG                   the clearance image, already loaded into kind (pullPolicy Never)
#   WITNESS_IMAGE_REPO, WITNESS_IMAGE_TAG   the clearance-witness image, likewise
#
# Needs kubectl, helm, docker, openssl, curl and jq. Prints PASS/FAIL lines and a RESULT block; writes them to
# $GITHUB_STEP_SUMMARY when set. Exits non-zero on a failure.
# Functions here are called through until_ok and the EXIT trap, which shellcheck does not follow.
# shellcheck disable=SC2329
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
: "${IMAGE_REPO:?}" "${IMAGE_TAG:?}" "${WITNESS_IMAGE_REPO:?}" "${WITNESS_IMAGE_TAG:?}"
context=$(kubectl config current-context)
case $context in
  kind-*) ;;
  *) echo "FAIL restore-drill runs only against a kind cluster, not the context '$context'"; exit 1 ;;
esac

ns=clearance
origin=drill-log
witness=drill
core_url=http://127.0.0.1:18080
api_url=http://127.0.0.1:18081
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
work=$(mktemp -d)
fail=0
started=$SECONDS
pf_core=""
pf_api=""
pf_db=""
pf_witness=""

say() { echo "$*"; echo "- $*" >> "$summary"; }
pass() { say "PASS $*"; }
bad() { say "FAIL $*"; fail=1; }
step() { echo "== [$((SECONDS - started))s] $*"; }
die() { say "FAIL $*"; exit 1; }
# check WHAT GOT WANT
check() { if [ "$2" = "$3" ]; then pass "$1: $2"; else bad "$1: got '$2', want '$3'"; fi; }

# Pod status, events and logs. Never a Secret, a key or a DSN.
dump() {
  echo "::group::diagnostics"
  kubectl -n "$ns" get pods,pvc,svc -o wide || true
  kubectl -n "$ns" get events --sort-by=.lastTimestamp | tail -40 || true
  echo "--- core"; kubectl -n "$ns" logs deploy/clearance-core --tail=80 || true
  echo "--- core, previous container"; kubectl -n "$ns" logs deploy/clearance-core --previous --tail=40 || true
  echo "--- api"; kubectl -n "$ns" logs deploy/clearance-api --tail=30 || true
  echo "--- witness"; kubectl -n "$ns" logs deploy/clearance-witness --tail=40 || true
  echo "::endgroup::"
}
pf_stop() { # PID
  if [ -n "$1" ]; then kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; fi
}
# shellcheck disable=SC2154 # rc is set in the trap itself
trap 'rc=$?; if [ $rc -ne 0 ]; then dump; fi; pf_stop "$pf_core"; pf_stop "$pf_api"; pf_stop "$pf_db"; pf_stop "$pf_witness"; find "$work" -depth -delete' EXIT

# until_ok SECONDS WHAT CMD...: retry CMD until it succeeds; ends the test when it does not.
until_ok() {
  local limit=$1 what=$2 t=$SECONDS; shift 2
  until "$@" >/dev/null 2>&1; do
    [ $((SECONDS - t)) -lt "$limit" ] || die "$what: not within ${limit}s"
    sleep 2
  done
}

# The port-forwards end with their pod, so each is started again when it is found dead. A core that is not ready has no
# Service endpoint: the forward goes to the Deployment's pod.
forward() {
  if [ -z "$pf_core" ] || ! kill -0 "$pf_core" 2>/dev/null; then
    kubectl -n "$ns" port-forward deploy/clearance-core 18080:8080 >"$work/pf-core.log" 2>&1 &
    pf_core=$!
  fi
  if [ -z "$pf_api" ] || ! kill -0 "$pf_api" 2>/dev/null; then
    kubectl -n "$ns" port-forward deploy/clearance-api 18081:8080 >"$work/pf-api.log" 2>&1 &
    pf_api=$!
  fi
  sleep 1
}

# http METHOD URL [curl arguments]: prints the status (000: no answer) and leaves the body in $work/body.
http() {
  local method=$1 url=$2 code; shift 2
  : > "$work/body"
  code=$(curl -sS -m 15 -o "$work/body" -w '%{http_code}' -X "$method" "$@" "$url" 2>"$work/curl.err") || true
  echo "${code:-000}"
}

# --- the database. SQL goes in on stdin, so that no shell quotes it twice.
sql() {
  kubectl -n "$ns" exec -i deploy/postgres -- psql -U clearance -d clearance -At -v ON_ERROR_STOP=1 <<<"$1"
}
pg() { kubectl -n "$ns" exec deploy/postgres -- "$@"; }
chain_count() { sql 'SELECT count(*) FROM clearance_evidence'; }
chain_head() { sql 'SELECT hash FROM clearance_evidence ORDER BY seq DESC LIMIT 1'; }
# Every table of the database: "name rows:hash of the rows".
snapshot() {
  sql "SELECT c.table_name || ' ' || (xpath('/row/v/text()', query_to_xml(format(
         'SELECT count(*) || chr(58) || md5(coalesce(string_agg(zz_row::text, chr(10) ORDER BY zz_row::text), chr(45))) AS v FROM %I AS zz_row',
         c.table_name), false, true, '')))[1]::text
       FROM information_schema.tables c WHERE c.table_schema = 'public' AND c.table_type = 'BASE TABLE' ORDER BY c.table_name"
}
rows_of() { sed -n "s/^$1 \([0-9]*\):.*/\1/p" "$2"; } # TABLE SNAPSHOT_FILE
restore() { # DUMP: into an empty database
  pg dropdb -U clearance clearance
  pg createdb -U clearance clearance
  pg pg_restore -U clearance -d clearance --exit-on-error "$1"
}

# --- the kind node: the files of a claim's volume.
node=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
volume_dir() { # CLAIM
  local pv dir
  pv=$(kubectl -n "$ns" get pvc "$1" -o jsonpath='{.spec.volumeName}')
  [ -n "$pv" ] || return 1
  dir=$(kubectl get pv "$pv" -o jsonpath='{.spec.hostPath.path}{.spec.local.path}')
  [ -n "$dir" ] || return 1
  echo "$dir"
}
witness_state() { docker exec "$node" cat "$(volume_dir clearance-witness-state)/state.json"; }
witness_size() { witness_state | jq -er --arg o "$origin" '.[$o].size'; }
ledger_files() { # prints "unreadable" rather than 0 when the volume cannot be listed
  local dir files
  if dir=$(volume_dir clearance-core-ledger) && files=$(docker exec "$node" find "$dir" -type f); then
    if [ -n "$files" ]; then wc -l <<<"$files" | tr -d ' '; else echo 0; fi
  else
    echo unreadable
  fi
}

# --- records, as a registered provider: POST /v1/records with its service account's token.
write_one() { # TARGET: prints the status
  http POST "$core_url/v1/records" -H "@$work/auth" -H 'Content-Type: application/json' \
    --data "{\"provider\":\"drill\",\"kind\":\"human.answer\",\"record\":{\"principal\":\"user:drill\",\"target\":\"$1\",\"result\":\"ok\"}}"
}
write() { # PREFIX N
  local i code
  for ((i = 1; i <= $2; i++)); do
    code=$(write_one "$1-$i")
    [ "$code" = 200 ] || die "write $1-$i: HTTP $code $(head -c 300 "$work/body")"
  done
}

# --- readiness and the ledger.
# settled: /readyz answered something other than "not started yet".
settled() {
  forward
  code=$(http GET "$core_url/readyz")
  [ "$code" != 000 ] && jq -e '.state != "starting" and .state != "verifying"' "$work/body" >/dev/null
}
ready() { forward; [ "$(http GET "$core_url/readyz")" = 200 ]; }
# cosigned ABOVE: every record of the chain, more than ABOVE of them, is under a checkpoint the witness holds.
cosigned() {
  local n
  ready || return 1
  n=$(chain_count) || return 1
  [ "$n" -gt "$1" ] || return 1
  jq -e --argjson n "$n" '.ledger.state == "current" and .ledger.chain == $n and .ledger.witnessed == $n' "$work/body" >/dev/null || return 1
  [ "$(witness_size)" = "$n" ]
}

# --- stop and start.
no_pods() { local o; o=$(kubectl -n "$ns" get pods -l 'app.kubernetes.io/instance=clearance,app.kubernetes.io/component in (core,api)' -o name) && [ -z "$o" ]; }
stop_clearance() {
  kubectl -n "$ns" scale deploy clearance-core clearance-api --replicas=0 >/dev/null
  until_ok 120 "the core's and the api's pods are gone" no_pods
  pf_stop "$pf_core"; pf_stop "$pf_api"; pf_core=""; pf_api=""
}
delete_ledger_claim() { kubectl -n "$ns" delete pvc clearance-core-ledger --timeout=120s >/dev/null; }
upgrade() { helm upgrade clearance "$root/charts/clearance" -n "$ns" -f "$work/clearance.yaml" >/dev/null; }

step "1. keys, Postgres, the witness, clearance with the ledger on"
keygen() { # NAME FILE [--witness]: prints the public key
  local name=$1 file=$2; shift 2
  docker run --rm --user "$(id -u):$(id -g)" -v "$work:/keys" "$IMAGE_REPO:$IMAGE_TAG" \
    ledger keygen --name "$name" --out "/keys/$file" "$@"
}
log_vkey=$(keygen "$origin" ledger-key)
witness_vkey=$(keygen drill-witness witness-key --witness)
[ -n "$log_vkey" ] && [ -n "$witness_vkey" ] || die "keygen printed no public key"
openssl ecparam -name prime256v1 -genkey -noout -out "$work/signing-key.pem" 2>/dev/null

kubectl create namespace "$ns" >/dev/null
pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
kubectl -n "$ns" create secret generic clearance-db-password --from-literal=password="$pw" >/dev/null
kubectl -n "$ns" create secret generic clearance-db \
  --from-literal=uri="postgres://clearance:${pw}@postgres.${ns}.svc:5432/clearance?sslmode=disable" >/dev/null
unset pw
kubectl -n "$ns" create secret generic drill-ledger-key --from-file=ledger-key="$work/ledger-key" >/dev/null
kubectl -n "$ns" create secret generic drill-witness-key --from-file=witness-key="$work/witness-key" >/dev/null
kubectl -n "$ns" create secret generic drill-signing-key --from-file=signing-key.pem="$work/signing-key.pem" >/dev/null
kubectl -n "$ns" apply -f "$here/postgres.yaml" >/dev/null
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s

cat > "$work/witness.yaml" <<Y
fullnameOverride: clearance-witness
image: {repository: "$WITNESS_IMAGE_REPO", tag: "$WITNESS_IMAGE_TAG", pullPolicy: Never}
existingSecret: drill-witness-key
logs: |
  $log_vkey
Y
helm install witness "$root/charts/clearance-witness" -n "$ns" -f "$work/witness.yaml" --wait --timeout 3m >/dev/null

cat > "$work/clearance.yaml" <<Y
productDomain: clearancehq.dev
image: {repository: "$IMAGE_REPO", tag: "$IMAGE_TAG", pullPolicy: Never}
database: {existingSecret: clearance-db}
token: {signingKey: {existingSecret: drill-signing-key}}
providers:
  - {name: drill, version: "0.1.0", principals: ["clearance-test/drill"]}
api:
  replicas: 1
  pdb: {enabled: false}
  auditors: ["clearance-test/drill"]
ledger:
  enabled: true
  checkpointInterval: 10s
  key: {source: file, existingSecret: drill-ledger-key, item: ledger-key}
  witnessPolicy: |
    witness $witness $witness_vkey http://clearance-witness.$ns.svc:8080
    quorum $witness
  egress:
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: clearance-witness}}}]
      ports: [{protocol: TCP, port: 8080}]
networkPolicy:
  postgres:
    to:
      - podSelector: {matchLabels: {app: postgres}}
Y
helm install clearance "$root/charts/clearance" -n "$ns" -f "$work/clearance.yaml" --wait --timeout 5m >/dev/null

kubectl create namespace clearance-test >/dev/null
kubectl -n clearance-test create serviceaccount drill >/dev/null
# The token goes to curl from a file, so that it is in no argument list and no output.
token=$(kubectl -n clearance-test create token drill --audience=clearance --duration=1h)
printf 'Authorization: Bearer %s\n' "$token" > "$work/auth"
unset token

step "2. records, cosigned"
until_ok 180 "the core is ready" ready
write first 10
until_ok 120 "the witness cosigns the first records" cosigned 0
jq -c '.ledger | {state, chain, witnessed, comparison}' "$work/body"

step "3. the old point: a database dump"
pg pg_dump -U clearance -d clearance --format=custom --file=/tmp/old.dump
dumped_count=$(chain_count)
dumped_head=$(chain_head)
say "the old dump: $dumped_count records, head $dumped_head"

step "4. more records, cosigned"
write second 15
until_ok 120 "the witness cosigns the later records" cosigned "$dumped_count"
witnessed=$(jq -er '.ledger.witnessed' "$work/body")
witness_before=$(witness_state | jq -cS .)
say "witnessed $witnessed; the witness's state: $witness_before"

step "5. stop, a second dump for the control, delete the ledger volume's claim"
stop_clearance
pg pg_dump -U clearance -d clearance --format=custom --file=/tmp/full.dump
full_count=$(chain_count)
full_head=$(chain_head)
delete_ledger_claim

step "6. restore the old dump into an empty database"
restore /tmp/old.dump
snapshot > "$work/restored"
cat "$work/restored"
restored_count=$(chain_count)
restored_head=$(chain_head)
check "the restored chain's length is the old dump's" "$restored_count" "$dumped_count"
check "the restored chain's head is the old dump's" "$restored_head" "$dumped_head"
[ "$restored_count" -lt "$witnessed" ] || die "the old dump holds $restored_count records, the witness $witnessed: nothing is missing"
[ "$(rows_of clearance_ledger_checkpoints "$work/restored")" -ge 1 ] || die "the old dump holds no witnessed checkpoint: the core would have nothing to ask about"
check "chain-suspect markers in the restored database" "$(rows_of clearance_chain_suspect "$work/restored")" 0

step "7. helm upgrade with the same values, without clearance restore verify"
upgrade
until_ok 300 "the core's /readyz answers" settled

step "8. the core writes nothing and signs nothing"
sleep 30 # three checkpoint intervals: whatever the core would write or send on its own, it has had the time to
forward
code=$(http GET "$core_url/readyz")
cat "$work/body"; echo
check "/readyz status" "$code" 503
check "/readyz state" "$(jq -r '.state // "none"' "$work/body")" chain-suspect
reason=$(jq -r '.reason // ""' "$work/body")
want="core start: witness $witness cosigned $witnessed records and the chain held $restored_count "
case $reason in
  "$want"*) pass "the reason names the witness and both sizes: $reason" ;;
  *) bad "the reason is '$reason', want it to begin '$want'" ;;
esac
snapshot > "$work/after"
if diff <(grep -v '^clearance_chain_suspect ' "$work/restored") <(grep -v '^clearance_chain_suspect ' "$work/after"); then
  pass "no table changed but clearance_chain_suspect ($(wc -l < "$work/after" | tr -d ' ') tables compared)"
else
  bad "the core changed the restored database (the lines above: < restored, > after the start)"
fi
check "chain-suspect markers after the start" "$(rows_of clearance_chain_suspect "$work/after")" 1
check "the marker is not cleared and is this finding" \
  "$(sql "SELECT count(*) FROM clearance_chain_suspect WHERE cleared_at IS NULL AND starts_with(reason, '$want')")" 1
check "the witness's state is step 4's" "$(witness_state | jq -cS .)" "$witness_before"
check "files in the new ledger volume (the log was not opened)" "$(ledger_files)" 0
check "the core's restarts" "$(kubectl -n "$ns" get pods -l app.kubernetes.io/instance=clearance,app.kubernetes.io/component=core -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')" 0
kubectl -n "$ns" logs deploy/clearance-core > "$work/core.log"
if grep -F 'does not continue from what a witness cosigned' "$work/core.log" >/dev/null; then
  pass "the core's log has the finding"
else
  bad "the core's log has no finding"
fi
if grep -F 'ledger: checkpoint witnessed' "$work/core.log" >/dev/null; then bad "the restored core had a checkpoint witnessed"; fi

code=$(write_one refused-1)
cat "$work/body"; echo
check "a write through POST /v1/records: status" "$code" 503
case $(jq -r '.error // ""' "$work/body") in
  *chain-suspect*) pass "the answer names chain-suspect" ;;
  *) bad "the answer does not name chain-suspect" ;;
esac
kubectl -n "$ns" logs deploy/clearance-core > "$work/core.log"
if grep -F 'records: recording failed' "$work/core.log" | grep -F 'the evidence chain failed a full verification' >/dev/null; then
  pass "the core's log says the write was refused for chain-suspect"
else
  bad "the core's log does not say that the write was refused for chain-suspect"
fi
check "records after the refused write" "$(chain_count)" "$restored_count"
code=$(http GET "$api_url/v1/evidence/$((restored_count - 1))" -H "@$work/auth")
check "a read of the newest restored record through clearance-api: status" "$code" 200
check "its hash" "$(jq -r '.hash // .record.hash // "none"' "$work/body" 2>/dev/null || echo none)" "$restored_head"
check "a read on the core (GET /v1/keys)" "$(http GET "$core_url/v1/keys")" 200
suspect_count=$(chain_count)

step "9. control: the full database, on which the core starts, writes and is cosigned"
stop_clearance
delete_ledger_claim
restore /tmp/full.dump
if [ "$(sql 'SELECT count(*) FROM clearance_chain_suspect WHERE cleared_at IS NULL')" != 0 ]; then
  bad "the full dump holds a chain-suspect marker; clearing it to run the control"
  sql "UPDATE clearance_chain_suspect SET cleared_at = now(), cleared_by = 'drill', cleared_reason = 'control' WHERE cleared_at IS NULL" >/dev/null
fi
check "the control's chain length is the full dump's" "$(chain_count)" "$full_count"
check "the control's head is the full dump's" "$(chain_head)" "$full_head"
upgrade
until_ok 300 "control: /readyz is 200" ready
check "control: ledger.comparison" "$(jq -r '.ledger.comparison.state // "none"' "$work/body")" confirmed
write control 1
until_ok 120 "control: the witness cosigns the new record" cosigned "$witnessed"
control_witnessed=$(witness_size)
pass "control: a new record is written and cosigned (the witness holds $control_witnessed)"
files=$(ledger_files)
case $files in
  0|unreadable) bad "control: the ledger volume's files are $files, so step 8's count of 0 showed nothing" ;;
  *) pass "control: the ledger volume of a core that opens its log has $files files" ;;
esac

step "10. a dump from before the last checkpoint was stored, and restore verify --checkpoint"
# The witness is away while the records are written, so their checkpoint cannot be stored before the dump.
witness_scale() { kubectl -n "$ns" scale deploy clearance-witness --replicas="$1" >/dev/null; }
witness_gone() { local o; o=$(kubectl -n "$ns" get pods -l app.kubernetes.io/instance=witness -o name) && [ -z "$o" ]; }
[ -n "$(kubectl -n "$ns" get pods -l app.kubernetes.io/instance=witness -o name)" ] || die "no pod has the witness's label"
witness_scale 0
until_ok 120 "the witness's pod is gone" witness_gone
write late 3
late_count=$(chain_count)
late_head=$(chain_head)
stored=$(sql 'SELECT max(size) FROM clearance_ledger_checkpoints')
[ "$late_count" -gt "$stored" ] || die "the newest checkpoint ($stored) covers every record ($late_count): nothing to show"
pg pg_dump -U clearance -d clearance --format=custom --file=/tmp/late.dump
witness_scale 1
kubectl -n "$ns" rollout status deploy/clearance-witness --timeout=120s >/dev/null
until_ok 180 "the witness cosigns the late records" cosigned "$control_witnessed"
check "the witness holds the late records" "$(witness_size)" "$late_count"

# The CLI runs from the image on this machine: the database and the witness are port-forwarded. The DSN goes to it in a
# file, so that it is in no argument list and no output.
cli_forward() {
  if [ -z "$pf_db" ] || ! kill -0 "$pf_db" 2>/dev/null; then
    kubectl -n "$ns" port-forward svc/postgres 15432:5432 >"$work/pf-db.log" 2>&1 &
    pf_db=$!
  fi
  if [ -z "$pf_witness" ] || ! kill -0 "$pf_witness" 2>/dev/null; then
    kubectl -n "$ns" port-forward svc/clearance-witness 18082:8080 >"$work/pf-witness.log" 2>&1 &
    pf_witness=$!
  fi
  sleep 1
  (exec 3<>/dev/tcp/127.0.0.1/15432) && (exec 3<>/dev/tcp/127.0.0.1/18082)
}
(
  umask 077
  printf 'CLEARANCE_DSN=postgres://clearance:%s@127.0.0.1:15432/clearance?sslmode=disable\n' \
    "$(kubectl -n "$ns" get secret clearance-db-password -o jsonpath='{.data.password}' | base64 -d)" > "$work/cli.env"
)
cli() {
  docker run --rm --network host --user "$(id -u):$(id -g)" --env-file "$work/cli.env" -v "$work:/work" "$IMAGE_REPO:$IMAGE_TAG" "$@"
}
printf 'witness %s %s http://127.0.0.1:18082\nquorum %s\n' "$witness" "$witness_vkey" "$witness" > "$work/policy"
printf '%s\n' "$log_vkey" > "$work/log-keys"
until_ok 60 "the database and the witness answer on this machine" cli_forward
cli packet --out /work/packet >"$work/packet.log" 2>&1 || { cat "$work/packet.log"; die "clearance packet failed"; }
[ -s "$work/packet/ledger/checkpoint.txt" ] || die "the packet has no ledger/checkpoint.txt"

stop_clearance
delete_ledger_claim
restore /tmp/late.dump
check "the late dump's chain length" "$(chain_count)" "$late_count"
check "the late dump's head" "$(chain_head)" "$late_head"
check "the late dump's newest checkpoint" "$(sql 'SELECT max(size) FROM clearance_ledger_checkpoints')" "$stored"
until_ok 60 "the database and the witness answer on this machine" cli_forward
# verify WANT_EXIT WHAT TEXT [flags]: one run of restore verify, its exit code and a text of its output.
verify() {
  local want=$1 what=$2 text=$3 rc=0; shift 3
  cli restore verify --witness-policy /work/policy "$@" >"$work/verify.log" 2>&1 || rc=$?
  cat "$work/verify.log"
  check "$what: exit code" "$rc" "$want"
  if grep -F -- "$text" "$work/verify.log" >/dev/null; then pass "$what: says '$text'"; else bad "$what: does not say '$text'"; fi
}
verify 1 "restore verify without the newer checkpoint" "it needs the log's checkpoint of that size"
verify 2 "restore verify with it and no log key (key source file)" "REFUSED: " --checkpoint /work/packet/ledger/checkpoint.txt
verify 0 "restore verify with it and the log's key" "PASS: " --checkpoint /work/packet/ledger/checkpoint.txt --log-keys /work/log-keys
check "chain-suspect markers after the three runs" "$(sql 'SELECT count(*) FROM clearance_chain_suspect WHERE cleared_at IS NULL')" 0
upgrade
until_ok 300 "the core starts on the late dump" ready
check "the late dump: ledger.comparison" "$(jq -r '.ledger.comparison.state // "none"' "$work/body")" confirmed
write after-late 1
until_ok 120 "the witness cosigns the record after the late dump" cosigned "$late_count"
pass "the core on the late dump writes, and the witness cosigns (it holds $(witness_size))"

{
  echo "RESULT"
  echo "  old dump:                 $dumped_count records"
  echo "  witnessed before restore: $witnessed"
  echo "  full dump:                $full_count records"
  echo "  restored core:            chain-suspect, $suspect_count records"
  for t in clearance_ledger_keys clearance_ledger_checkpoints clearance_verified_checkpoints clearance_chain_suspect; do
    echo "  restored core, $t: $(rows_of "$t" "$work/restored") rows before the start, $(rows_of "$t" "$work/after") after"
  done
  echo "  control:                  witness at $control_witnessed"
  echo "  late dump:                $late_count records, its newest checkpoint $stored; the witness then at $(witness_size)"
  echo "  time: $((SECONDS - started))s, fail=$fail"
} | tee "$work/result"
{ echo; echo '```'; cat "$work/result"; echo '```'; } >> "$summary"
exit "$fail"
