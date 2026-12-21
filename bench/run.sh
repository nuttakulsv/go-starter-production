#!/bin/sh
# Builds the release binary, runs it against PostgreSQL and drives it with bench/main.go.
#
#   sh bench/run.sh [driver flags, e.g. -duration 10s -c 32 -overload 2]
#
# DATABASE_URL (with DATABASE_USERNAME and DATABASE_PASSWORD) uses a server of
# your own; without it an embedded PostgreSQL starts in .data/bench-postgres.
# PGO=off|auto|FILE picks the profile the build uses (default auto, which reads
# cmd/starter/default.pgo when present). PGO_CAPTURE=FILE saves a CPU profile
# taken under load, for profile-guided optimisation.
set -eu
ulimit -n 8192 2>/dev/null || true # the overload run opens thousands of connections
cd "$(dirname "$0")/.."
out=.data/bench
mkdir -p "$out"
pids=""
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -pgo="${PGO:-auto}" -o "$out/starter" ./cmd/starter
go build -o "$out/load" ./bench
[ -f "$out/jwt.pem" ] || openssl genpkey -algorithm ed25519 -out "$out/jwt.pem"

if [ -z "${DATABASE_URL:-}" ]; then
  go build -o "$out/dev" ./cmd/dev
  : > "$out/db.url"
  "$out/dev" -db-only .data/bench-postgres > "$out/db.url" 2> "$out/db.log" &
  db=$!
  pids=$db
  until [ -s "$out/db.url" ]; do
    kill -0 "$db" 2>/dev/null || { cat "$out/db.log" >&2; exit 1; }
    sleep 0.5
  done
  DATABASE_URL=$(cat "$out/db.url")
  export DATABASE_URL
fi

pprof=false
[ -n "${PGO_CAPTURE:-}" ] && pprof=true
APP_ENV=prod JWT_PRIVATE_KEY_FILE="$out/jwt.pem" PPROF_ENABLED=$pprof MANAGEMENT_BIND_ADDRESS=127.0.0.1 \
  RATE_LIMIT_MAX=1000000000 AUTH_RATE_LIMIT_MAX=1000000000 \
  "$out/starter" > "$out/server.log" 2>&1 &
server=$!
pids="$pids $server"
curl -fs --retry 60 --retry-delay 1 --retry-all-errors -o /dev/null http://127.0.0.1:8080/health/ready

capture=""
if [ -n "${PGO_CAPTURE:-}" ]; then
  curl -fsS -o "$PGO_CAPTURE" "http://127.0.0.1:8081/debug/pprof/profile?seconds=${PGO_SECONDS:-60}" &
  capture=$!
fi

{
  echo "$(go version | cut -d' ' -f3-), $(getconf _NPROCESSORS_ONLN) CPUs, PGO=${PGO:-auto}, commit $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo
} > "$out/report.md"
"$out/load" "$@" | tee -a "$out/report.md"
[ -z "$capture" ] || { wait "$capture"; echo "CPU profile written to $PGO_CAPTURE"; }
echo "Server RSS after the run: $(( $(ps -o rss= -p "$server") / 1024 )) MiB" | tee -a "$out/report.md"
