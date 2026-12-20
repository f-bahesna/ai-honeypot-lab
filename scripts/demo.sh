#!/usr/bin/env bash
# One-command tour of the whole lab, on this machine only (127.0.0.1).
# Starts the API, the honeypot agent and the fake old server, runs the
# simulated attacks, file changes and the probe, then prints the agent
# status and the incident report. Everything keeps running until Ctrl-C,
# so you can open the dashboard. Logs: lab-data/demo/*.log
set -euo pipefail
cd "$(dirname "$0")/.."

DATA=${LAB_DATA_DIR:-lab-data}
API_PORT=${API_HOST_PORT:-8080}
API="http://127.0.0.1:$API_PORT"
BIN="$DATA/bin"
LOGS="$DATA/demo"
: "${API_ADMIN_TOKEN:?run through make demo, which loads .env}"

for port in "$API_PORT" 2222 8081 9022 9080; do
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "Port $port is already in use. Stop the other lab terminals first (Ctrl-C), then run make demo again." >&2
    exit 1
  fi
done

say() { printf '\n\033[1m== %s\033[0m\n' "$1"; }

pids=()
stop_all() {
  trap - EXIT INT TERM
  if [ ${#pids[@]} -gt 0 ]; then
    say "Stopping"
    kill -INT "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
  echo "Stopped. The data stays in $DATA/ (make clean deletes it)."
}
trap stop_all EXIT
trap 'exit 0' INT TERM # Ctrl-C is the normal way to end the demo

wait_for() { # wait_for <what> <command...>
  local what=$1; shift
  for _ in $(seq 1 100); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 0.2
  done
  echo "$what did not start; see $LOGS/" >&2
  exit 1
}

say "1/6 Building the programs"
mkdir -p "$BIN" "$LOGS"
go build -o "$BIN/" ./cmd/...

say "2/6 Saving a trusted baseline of lab-data/watched"
./scripts/seed-watched.sh

say "3/6 Starting the API, the honeypot agent and the fake old server"
"$BIN/api" >"$LOGS/api.log" 2>&1 & pids+=($!)
wait_for "API" curl -fsS "$API/healthz"
API_URL=$API HEARTBEAT_INTERVAL=${HEARTBEAT_INTERVAL:-10s} "$BIN/honeypot-agent" >"$LOGS/honeypot.log" 2>&1 & pids+=($!)
"$BIN/mock-target" >"$LOGS/mock-target.log" 2>&1 & pids+=($!)
wait_for "honeypot" curl -s -o /dev/null http://127.0.0.1:8081/
wait_for "mock target" curl -s -o /dev/null -I http://127.0.0.1:9080/
echo "running: API $API, honeypot :2222 :8081, mock target :9022 :9080"

say "4/6 Attacking the honeypot"
./scripts/simulate-attacks.sh

say "5/6 Changing watched files like an intruder (about 40 s)"
./scripts/simulate-file-changes.sh

say "6/6 Checking your own servers for known weaknesses"
API_URL=$API "$BIN/security-probe" 2>>"$LOGS/probe.log" | jq -r '[.severity, (.attributes.cve // "-"), .summary] | @tsv'
sleep 3 # one ship interval, so the last events reach the API

say "Agents"
curl -fsS -H "Authorization: Bearer $API_ADMIN_TOKEN" "$API/v1/agents" \
  | jq -r '.agents[] | [.id, .status, .status_reason, "\(.event_count) events"] | @tsv' | column -t -s $'\t'

say "Incidents"
curl -fsS -H "Authorization: Bearer $API_ADMIN_TOKEN" "$API/v1/report" \
  | jq -r '"\(.incidents | length) incident(s) from \(.events_analyzed) events, explained by \(.provider)", (.incidents[] | "[\(.severity | ascii_upcase)] \(.title)")'

say "Done"
echo "Dashboard: $API/dashboard/  (paste API_ADMIN_TOKEN from .env)"
echo "Try: stop the honeypot with 'kill -INT ${pids[1]}' in another terminal and watch it turn offline after 3 missed heartbeats."
echo "Press Ctrl-C to stop everything."
wait
