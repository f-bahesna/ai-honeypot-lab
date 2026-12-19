# Run `make` to list targets.
SHELL := /bin/bash
COMPOSE ?= docker compose

.DEFAULT_GOAL := help
.PHONY: help test cover lint build run-api run-honeypot baseline simulate simulate-files events up down logs psql health clean

help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

test: ## Run the full test suite (race detector on)
	go test -race -count=1 ./...

cover: ## Test with coverage summary
	go test -count=1 -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint: ## gofmt check + go vet
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run: gofmt -w ." && exit 1)
	go vet ./...

build: ## Build binaries into ./bin
	go build -o bin/ ./cmd/...

run-api: ## Run the API on the host (127.0.0.1:8080)
	go run ./cmd/api

baseline: ## Seed lab-data/watched with 2 files and save them as the trusted baseline
	./scripts/seed-watched.sh

run-honeypot: ## Run honeypot + file monitor on the host (SSH :2222, HTTP :8081, lab-data/watched)
	go run ./cmd/honeypot-agent

simulate: ## Send fake attacks to the local honeypot
	./scripts/simulate-attacks.sh

simulate-files: ## Change files in lab-data/watched like an intruder (takes ~40 s)
	./scripts/simulate-file-changes.sh

events: ## Show recorded honeypot events as a table
	@jq -r '[.occurred_at[11:19], .type, .severity, (.attributes.indicator // .attributes.reason // "-"), .summary] | @tsv' lab-data/events.jsonl

up: .env ## Start Postgres + API in Docker
	$(COMPOSE) up -d --build

down: ## Stop the lab (keeps data)
	$(COMPOSE) down

logs: ## Follow container logs
	$(COMPOSE) logs -f

psql: ## Open a psql shell inside the Postgres container
	$(COMPOSE) exec postgres sh -c 'psql -U "$$POSTGRES_USER" "$$POSTGRES_DB"'

health: ## Call the API health endpoint
	curl -fsS http://127.0.0.1:$${API_HOST_PORT:-8080}/healthz; echo

clean: ## Delete lab-data/, build output and the Docker data volume (if Docker runs)
	-$(COMPOSE) down -v 2>/dev/null
	rm -rf bin coverage.out lab-data

.env:
	cp .env.example .env
