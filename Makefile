# Run `make` to list targets.
SHELL := /bin/bash
COMPOSE ?= docker compose

# Settings from .env (if present) become environment variables for every target.
-include .env
export

.DEFAULT_GOAL := help
.PHONY: help test test-db cover lint build db-start db-stop db-psql run-api run-honeypot run-honeypot-online baseline simulate simulate-advanced simulate-files events api-events agents agent-rotate run-mock-target probe probe-online intel-update report incidents resolve reopen dashboard demo up down logs psql health clean

help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-20s %s\n", $$1, $$2}'

test: ## Run tests that need no database (race detector on)
	TEST_DATABASE_URL= go test -race -count=1 ./...

test-db: .env db-start ## Run ALL tests, including the Postgres ones
	go test -race -count=1 -p 1 ./...

cover: .env db-start ## All tests with coverage summary (needs the local database)
	go test -count=1 -p 1 -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint: ## gofmt check + go vet
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run: gofmt -w ." && exit 1)
	go vet ./...

.PHONY: vuln
vuln: ## Check the code and its libraries for known vulnerabilities (reads vuln.go.dev)
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

build: ## Build binaries into ./bin
	go build -o bin/ ./cmd/...

db-start: .env ## Start the lab's own Postgres (127.0.0.1:55432, data in lab-data/postgres)
	@./scripts/db.sh start

db-stop: ## Stop the lab's Postgres
	@./scripts/db.sh stop

db-psql: .env ## Open psql on the lab database
	PGPASSWORD="$(POSTGRES_PASSWORD)" psql -h 127.0.0.1 -p $(LAB_PG_PORT) -U $(POSTGRES_USER) $(POSTGRES_DB)

run-api: .env db-start ## Run the API on the host (127.0.0.1:8080)
	go run ./cmd/api

baseline: ## Seed lab-data/watched with 2 files and save them as the trusted baseline
	./scripts/seed-watched.sh

run-honeypot: .env ## Run honeypot + file monitor on the host (SSH :2222, HTTP :8081, lab-data/watched)
	go run ./cmd/honeypot-agent

run-honeypot-online: .env ## Same as run-honeypot, and send every event to the API (start make run-api first)
	API_URL=http://127.0.0.1:$${API_HOST_PORT:-8080} go run ./cmd/honeypot-agent

simulate: ## Send fake attacks to the local honeypot
	./scripts/simulate-attacks.sh

simulate-advanced: ## Send trickier attacks: payloads hidden in the login form, headers and a query
	./scripts/simulate-advanced.sh

simulate-files: ## Change files in lab-data/watched like an intruder (takes ~40 s)
	./scripts/simulate-file-changes.sh

events: ## Show recorded honeypot events as a table (from the local file)
	@jq -r '[.occurred_at[11:19], .type, .severity, (.attributes.indicator // .attributes.reason // "-"), .summary] | @tsv' lab-data/events.jsonl

api-events: ## Show events stored in the central database (via the API, admin token)
	@curl -fsS -H "Authorization: Bearer $${API_ADMIN_TOKEN}" "http://127.0.0.1:$${API_HOST_PORT:-8080}/v1/events?limit=$${LIMIT:-20}" \
	  | jq -r '.events[] | [.occurred_at[11:19], .agent_id, .type, .severity, .summary] | @tsv'

agents: ## List agents with their health: online, degraded, offline or unknown (admin token)
	@curl -fsS -H "Authorization: Bearer $${API_ADMIN_TOKEN}" "http://127.0.0.1:$${API_HOST_PORT:-8080}/v1/agents" \
	  | jq -r '.agents[] | [.id, .kind, .status, .status_reason, "\(.event_count) events"] | @tsv' | column -t -s "$$(printf '\t')"

dashboard: ## Print the dashboard address (open it in a browser while make run-api is running)
	@echo "http://127.0.0.1:$${API_HOST_PORT:-8080}/dashboard/   (sign in with API_ADMIN_TOKEN from .env)"

demo: .env db-start ## Run the whole lab in one terminal: start everything, attack, probe, report (Ctrl-C stops)
	./scripts/demo.sh

run-mock-target: ## Run a fake "old server" for the probe (OpenSSH 9.1 :9022, Apache 2.4.49 :9080)
	go run ./cmd/mock-target

probe: ## Check the mock target and the honeypot for known CVEs, show a table
	@set -o pipefail; go run ./cmd/security-probe | jq -r '[.severity, (.attributes.cve // "-"), (.attributes.cvss // "-"), (.attributes.kev // "-"), (.attributes.confidence // "-"), .summary] | @tsv'

probe-online: .env ## Same as probe, and send the findings to the API (start make run-api first)
	@set -o pipefail; API_URL=http://127.0.0.1:$${API_HOST_PORT:-8080} go run ./cmd/security-probe | jq -r '[.severity, (.attributes.cve // "-"), (.attributes.cvss // "-"), (.attributes.kev // "-"), (.attributes.confidence // "-"), .summary] | @tsv'

intel-update: ## Download the current CISA KEV list to lab-data/kev.json (public file, cisa.gov only)
	@./scripts/update-kev.sh

report: ## Incidents found by rules and explained by the AI helper (admin token; SINCE=6h to narrow)
	@curl -fsS -H "Authorization: Bearer $${API_ADMIN_TOKEN}" "http://127.0.0.1:$${API_HOST_PORT:-8080}/v1/report?since=$${SINCE:-24h}" \
	  | jq -r '"\(.incidents | length) incident(s) from \(.events_analyzed) events, explained by \(.provider)\n", (.incidents[] | "[\(.severity | ascii_upcase)] \(.title)\(if .status == "resolved" then " (resolved)" else "" end)\n  What: \(.ai.summary)\n  Why:  \(.ai.why_it_matters)\n\(if .attack_techniques then "  ATT&CK: " + (.attack_techniques | map("\(.id) \(.name // "")") | join(", ")) + "\n" else "" end)  Do:\n\(.recommended_actions | map("    - " + .) | join("\n"))\n  AI status: \(.ai.status)\(if .ai.note then " (" + .ai.note + ")" else "" end), evidence: \(.evidence_event_ids | length) event(s)\n"), .notice'

incidents: ## List stored incidents with their ID and status (STATUS=open or resolved to narrow)
	@curl -fsS -H "Authorization: Bearer $${API_ADMIN_TOKEN}" "http://127.0.0.1:$${API_HOST_PORT:-8080}/v1/incidents?status=$${STATUS:-}" \
	  | jq -r '.incidents[] | [.status, .severity, .id, .title, .resolution_note // ""] | @tsv' | column -t -s "$$(printf '\t')"

resolve: ## Mark incident ID as handled: make resolve ID=canary_used-... NOTE="my own test"
	@jq -n --arg note "$${NOTE:-}" '{note: $$note}' | curl -fsS -X POST -H "Authorization: Bearer $${API_ADMIN_TOKEN}" -d @- \
	  "http://127.0.0.1:$${API_HOST_PORT:-8080}/v1/incidents/$${ID:?set ID, see make incidents}/resolve" | jq -r '"\(.id): \(.status)"'

reopen: ## Undo make resolve: make reopen ID=canary_used-...
	@curl -fsS -X POST -H "Authorization: Bearer $${API_ADMIN_TOKEN}" \
	  "http://127.0.0.1:$${API_HOST_PORT:-8080}/v1/incidents/$${ID:?set ID, see make incidents}/reopen" | jq -r '"\(.id): \(.status)"'

agent-rotate: ## Give agent AGENT (default honeypot-01) a new token; the old one stops working
	@curl -fsS -X POST -H "Authorization: Bearer $${API_ADMIN_TOKEN}" \
	  -d "{\"agent_id\":\"$${AGENT:-honeypot-01}\",\"kind\":\"honeypot\"}" \
	  "http://127.0.0.1:$${API_HOST_PORT:-8080}/v1/agents/register" | jq -r .token > lab-data/agent-token.new
	@chmod 600 lab-data/agent-token.new && mv lab-data/agent-token.new lab-data/agent-token
	@echo "new token saved to lab-data/agent-token (the running agent picks it up on its next retry)"

up: .env ## Start the whole lab in Docker (Postgres, API, honeypot agent)
	$(COMPOSE) up -d --build

down: ## Stop the lab (keeps data)
	$(COMPOSE) down

logs: ## Follow container logs
	$(COMPOSE) logs -f

psql: ## Open a psql shell inside the Postgres container
	$(COMPOSE) exec postgres sh -c 'psql -U "$$POSTGRES_USER" "$$POSTGRES_DB"'

health: ## Call the API health endpoint
	curl -fsS http://127.0.0.1:$${API_HOST_PORT:-8080}/healthz; echo

clean: ## Delete lab-data/ (incl. the local database), build output and the Docker volumes
	-./scripts/db.sh stop 2>/dev/null
	-$(COMPOSE) down -v 2>/dev/null
	rm -rf bin coverage.out lab-data

# Copies .env.example and replaces both tokens with fresh random values.
.env:
	sed -e "s/^API_ADMIN_TOKEN=.*/API_ADMIN_TOKEN=$$(openssl rand -hex 24)/" \
	    -e "s/^AGENT_ENROLL_TOKEN=.*/AGENT_ENROLL_TOKEN=$$(openssl rand -hex 24)/" .env.example > .env
	chmod 600 .env
	@echo "created .env with random tokens"
