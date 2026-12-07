#!/usr/bin/env bash
# Measures the core's start on a generated evidence chain of N records, per core (GOMAXPROCS=1):
# verifyStream throughput (records/s), a full pg.Open (seconds) and each run's peak RSS.
#
#   CLEARANCE_TEST_DSN=postgres://user:pw@localhost:5432/postgres tools/startbench.sh 100000
#
# The chain is generated once into the database clr_startbench_<N> on that server and reused by later runs (set
# STARTBENCH_FRESH=1 to drop and regenerate it). STARTBENCH_KEEP=0 drops it afterwards. See docs/install.md, Sizing.
set -euo pipefail

n=${1:?usage: tools/startbench.sh N}
admin=${CLEARANCE_TEST_DSN:?CLEARANCE_TEST_DSN must name a local PostgreSQL (a role that may create databases)}
case $n in '' | *[!0-9]*) echo "N must be a number" >&2; exit 2 ;; esac
root=$(cd "$(dirname "$0")/.." && pwd)
db=clr_startbench_$n
# The benchmark database's DSN is the admin DSN with its database replaced (a DSN with no path gets one). Any other form
# is refused before a database is touched, so the admin database is never written to.
if [[ $admin =~ ^(postgres(ql)?://[^/?]*)(/[^?]*)?(\?.*)?$ ]]; then
	dsn=${BASH_REMATCH[1]}/$db${BASH_REMATCH[4]}
else
	echo "CLEARANCE_TEST_DSN must be a postgres:// or postgresql:// URI" >&2
	exit 2
fi
if [ "$dsn" = "$admin" ]; then
	echo "refusing: the benchmark DSN equals the admin DSN" >&2
	exit 2
fi
# A query parameter can name the database too (dbname=, also percent-encoded), and it wins over the path: refuse it.
query=${BASH_REMATCH[4]#\?}
for kv in ${query//&/ }; do
	key=$(printf '%b' "${kv%%=*}" | sed 's/%\([0-9A-Fa-f][0-9A-Fa-f]\)/\\x\1/g')
	key=$(printf '%b' "$key" | tr '[:upper:]' '[:lower:]')
	if [ "$key" = dbname ]; then
		echo "refusing: CLEARANCE_TEST_DSN selects its database with a dbname query parameter; put it in the path" >&2
		exit 2
	fi
done

case $(uname -s) in
Darwin) timecmd=(/usr/bin/time -l); rss() { awk '/maximum resident set size/ {printf "%.0f", $1/1048576}' "$1"; } ;;
*) timecmd=(/usr/bin/time -v); rss() { awk -F: '/Maximum resident set size/ {printf "%.0f", $2/1024}' "$1"; } ;;
esac

drop() { psql "$admin" -qc "DROP DATABASE IF EXISTS $db WITH (FORCE)"; }
if [ "${STARTBENCH_FRESH:-}" = 1 ]; then drop; fi
if ! psql "$admin" -Atqc "SELECT 1 FROM pg_database WHERE datname = '$db'" | grep -q 1; then
	psql "$admin" -qc "CREATE DATABASE $db"
fi
# The check that matters: the server itself says which database the benchmark DSN reaches.
if [ "$(psql "$dsn" -Atqc 'SELECT current_database()')" != "$db" ]; then
	echo "refusing: the benchmark DSN does not reach $db" >&2
	exit 2
fi

tmp=$(mktemp -d)
cleanup() {
	rm -rf "$tmp"
	if [ "${STARTBENCH_KEEP:-1}" = 0 ]; then drop; fi
}
trap cleanup EXIT
(cd "$root" && go test -c -o "$tmp/pg.test" ./internal/store/pg)

export CLEARANCE_BENCH_DSN=$dsn CLEARANCE_BENCH_N=$n
echo "generating up to $n records (a chain already that long is left as it is)..."
CLEARANCE_BENCH_FILL=1 "$tmp/pg.test" -test.run '^TestFillChain$' -test.timeout 0 >/dev/null

echo "PostgreSQL $(psql "$admin" -Atqc 'SHOW server_version'); N=$n; $(uname -sm); GOMAXPROCS=1"
printf '%-14s %14s %10s %10s\n' benchmark records/s seconds peak-RSS-MB
for b in VerifyStream Open; do
	GOMAXPROCS=1 "${timecmd[@]}" -o "$tmp/time.$b" "$tmp/pg.test" -test.run '^$' -test.bench "^Benchmark$b\$" \
		-test.benchtime 1x -test.timeout 0 >"$tmp/out.$b"
	# "BenchmarkX-1  1  <ns> ns/op  <rate> records/s [<s> s/open]"
	line=$(grep -E "^Benchmark$b" "$tmp/out.$b")
	rate=$(awk '{for (i = 1; i < NF; i++) if ($(i + 1) == "records/s") print $i}' <<<"$line")
	secs=$(awk '{printf "%.1f", $3 / 1e9}' <<<"$line")
	printf '%-14s %14.0f %10s %10s\n' "$b" "$rate" "$secs" "$(rss "$tmp/time.$b")"
done
