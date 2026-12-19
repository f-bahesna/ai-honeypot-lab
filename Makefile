# Run `make` to list targets.
SHELL := /bin/bash
COMPOSE ?= docker compose

.DEFAULT_GOAL := help
.PHONY: help test cover lint build run-api run-honeypot simulate events up down logs psql health clean

help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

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

run-honeypot: ## Run the honeypot on the host (SSH 127.0.0.1:2222, HTTP 127.0.0.1:8081)
	go run ./cmd/honeypot-agent

simulate: ## Send fake attacks to the local honeypot
	./scripts/simulate-attacks.sh

events: ## Show recorded honeypot events as a table
	@jq -r '[.occurred_at, .type, .severity, (.attributes.indicator // "-"), .summary] | @tsv' lab-data/events.jsonl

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

clean: ## Stop the lab and delete its data volume
	$(COMPOSE) down -v
	rm -rf bin coverage.out lab-data

.env:
	cp .env.example .env
