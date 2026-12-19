# Run `make` to list targets.
SHELL := /bin/bash
COMPOSE ?= docker compose

.DEFAULT_GOAL := help
.PHONY: help test cover lint build run-api up down logs psql health clean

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
	rm -rf bin coverage.out

.env:
	cp .env.example .env
