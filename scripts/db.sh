#!/usr/bin/env bash
# Runs a private PostgreSQL for this lab, separate from any other Postgres on
# the machine.
#
#   data:    lab-data/postgres   (deleted by `make clean`)
#   listen:  127.0.0.1:$LAB_PG_PORT only (default 55432), no Unix socket
#   auth:    password (scram-sha-256), user and password from .env
#
# Usage: scripts/db.sh start|stop|status
set -euo pipefail
cd "$(dirname "$0")/.."

[[ -f .env ]] || { echo "missing .env: run 'make .env' first" >&2; exit 1; }
set -a; source .env; set +a

: "${POSTGRES_USER:?set in .env}" "${POSTGRES_PASSWORD:?set in .env}" "${POSTGRES_DB:?set in .env}"
PORT="${LAB_PG_PORT:-55432}"
DATA="$PWD/lab-data/postgres"
LOG="$PWD/lab-data/postgres.log"

# Prefer Homebrew postgresql@17, else whatever is on PATH.
if [[ -z "${PG_BIN:-}" ]] && command -v brew >/dev/null && [[ -d "$(brew --prefix postgresql@17 2>/dev/null)/bin" ]]; then
  PG_BIN="$(brew --prefix postgresql@17)/bin"
fi
PG_BIN="${PG_BIN:-$(dirname "$(command -v pg_ctl || echo /usr/bin/pg_ctl)")}"
[[ -x "$PG_BIN/pg_ctl" ]] || { echo "pg_ctl not found; install with: brew install postgresql@17" >&2; exit 1; }

psql_admin() { PGPASSWORD="$POSTGRES_PASSWORD" "$PG_BIN/psql" -h 127.0.0.1 -p "$PORT" -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -qtA "$@"; }

init() {
  mkdir -p lab-data && chmod 700 lab-data
  local pw; pw="$(mktemp)"
  trap 'rm -f "$pw"' RETURN
  printf '%s\n' "$POSTGRES_PASSWORD" > "$pw"
  "$PG_BIN/initdb" -D "$DATA" -U "$POSTGRES_USER" --pwfile="$pw" \
    --auth-host=scram-sha-256 --auth-local=reject -E UTF8 --no-locale >/dev/null
  echo "initialized $DATA"
}

create_db() {
  if [[ -z "$(psql_admin -c "SELECT 1 FROM pg_database WHERE datname = '$1'")" ]]; then
    psql_admin -c "CREATE DATABASE \"$1\""
    echo "created database $1"
  fi
}

case "${1:-}" in
  start)
    [[ -f "$DATA/PG_VERSION" ]] || init
    if "$PG_BIN/pg_ctl" -D "$DATA" status >/dev/null 2>&1; then
      echo "already running on 127.0.0.1:$PORT"
    else
      "$PG_BIN/pg_ctl" -D "$DATA" -l "$LOG" -w \
        -o "-c listen_addresses=127.0.0.1 -p $PORT -c unix_socket_directories=''" start >/dev/null
      echo "started on 127.0.0.1:$PORT (log: lab-data/postgres.log)"
    fi
    create_db "$POSTGRES_DB"
    create_db "${POSTGRES_DB}_test"
    ;;
  stop)
    if [[ -f "$DATA/PG_VERSION" ]] && "$PG_BIN/pg_ctl" -D "$DATA" status >/dev/null 2>&1; then
      "$PG_BIN/pg_ctl" -D "$DATA" -m fast stop >/dev/null
      echo "stopped"
    else
      echo "not running"
    fi
    ;;
  status)
    "$PG_BIN/pg_isready" -h 127.0.0.1 -p "$PORT"
    ;;
  *)
    echo "usage: $0 start|stop|status" >&2; exit 2
    ;;
esac
