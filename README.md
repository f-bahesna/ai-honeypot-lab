# ai-honeypot-lab

A small, runnable Go project that teaches how honeypots, file integrity monitoring, vulnerability intelligence and AI-assisted analysis fit together.
It is a learning lab, not a security product.

> **Status:** Phase 3 of 7 done (foundation, fake SSH/HTTP honeypot, file change detection).
> See [docs/learning-path.md](docs/learning-path.md) for what each phase adds.

## Architecture

```mermaid
flowchart LR
  A["honeypot-agent<br/>fake SSH/HTTP + file monitor"] -- "events (REST, token)" --> API["api<br/>validate, store, analyze"]
  P["security-probe<br/>local targets only"] -- findings --> API
  API --> DB[("PostgreSQL")]
  API -- "summaries only" --> L["LLM<br/>mock by default"]
```

Details, component list and trade-offs: [docs/architecture.md](docs/architecture.md).

## Prerequisites

- Go 1.26+ (older Go downloads 1.26 automatically)
- Docker with Compose v2 (or Podman with `COMPOSE="podman compose"`), only for `make up`
- `curl`, `jq`, `nc`, `ssh` (all preinstalled on macOS except `jq`: `brew install jq`)

## Quick start

```bash
make test        # run all tests
make run-api     # start the API on 127.0.0.1:8080 (Ctrl+C to stop)
make health      # in a second terminal
```

Expected output of `make health`:

```json
{"status":"ok","time":"2026-12-20T10:00:00Z","version":"dev"}
```

Try the honeypot (Module 1):

```bash
make run-honeypot   # terminal 1: fake SSH on 127.0.0.1:2222, fake HTTP on 127.0.0.1:8081
make simulate       # terminal 2: send 8 typical attacks
make events         # see what was recorded
```

Expected output of `make events` (shortened):

```text
honeypot.connection   medium  sensitive_path     sensitive_path: HTTP GET /.env
honeypot.auth_attempt medium  -                  HTTP login attempt user=admin
honeypot.command      high    command_injection  command_injection: HTTP GET /cgi-bin/ping
honeypot.command      high    jndi_lookup        jndi_lookup: HTTP GET /
```

Try file change detection (Module 2):

```bash
make baseline        # save 2 known-good files as the trusted state
make run-honeypot    # terminal 1 (runs the file monitor too)
make simulate-files  # terminal 2: change, add, chmod, delete files (~40 s)
make events
```

Expected: `file.created high high-risk file name file created: shell.php` among 5 file events.

With Docker (API + PostgreSQL + honeypot, all on 127.0.0.1):

```bash
make up          # creates .env from .env.example on first run
make health
make down
```

## Modules

| # | Module | Phase | Status |
|---|---|---|---|
| 0 | Foundation: event contract, safe defaults | 1 | Done |
| 1 | Honeypot fundamentals | 2 | Done |
| 2 | State change detection | 3 | Done |
| 3 | Security event pipeline | 4 | Planned |
| 4 | Vulnerability intelligence + safe probe | 5 | Planned |
| 5 | AI security analyzer | 6 | Planned |
| 6 | Centralized agent management | 4, 7 | Planned |

Theory: [docs/concepts.md](docs/concepts.md).
Security assumptions: [docs/security-model.md](docs/security-model.md).

## Commands

Run `make` to list them all.

| Command | What it does |
|---|---|
| `make test` | Full test suite with the race detector |
| `make cover` | Tests with a coverage total |
| `make lint` | `gofmt` check and `go vet` |
| `make baseline` | Seed `lab-data/watched` and save it as the trusted baseline |
| `make run-honeypot` | Run the honeypot and file monitor on the host |
| `make simulate-files` | Change watched files like an intruder |
| `make simulate` | Send fake attacks to the local honeypot |
| `make events` | Show recorded events as a table (needs `jq`) |
| `make up` / `make down` | Start / stop the Docker lab |
| `make psql` | SQL shell inside the Postgres container |
| `make clean` | Stop the lab and delete its data |

## Example event

```json
{
  "id": "0b6f6f1e-2d1a-4c3b-8e7f-1a2b3c4d5e02",
  "agent_id": "honeypot-01",
  "type": "honeypot.auth_attempt",
  "severity": "medium",
  "source": "honeypot:ssh",
  "occurred_at": "2026-12-20T08:00:03Z",
  "summary": "login attempt user=root",
  "attributes": { "remote_ip": "172.28.0.5", "username": "root" }
}
```

More in [examples/sample-events.json](examples/sample-events.json); a test checks that every sample stays valid.

## Security disclaimer

- Run this lab only on a machine you control. Every service binds to `127.0.0.1` and refuses anything else by default.
- Do not expose the honeypot to the internet. Doing that safely needs isolation this lab does not provide.
- The probe only checks targets you own inside this lab. Never point it at third-party systems.
- Nothing here exploits vulnerabilities, guesses credentials, or runs attacker commands.
- Neither the rules nor the AI analyzer guarantee detection. Treat every report as a lead for a human to check.
