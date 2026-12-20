# Architecture

## System diagram

```mermaid
flowchart LR
  subgraph host["Your machine (127.0.0.1 only)"]
    subgraph agentbox["honeypot-agent"]
      HP["Honeypot listeners<br/>fake SSH :2222, fake HTTP :8081"]
      FIM["File monitor<br/>lab-data/watched only"]
      Q["events.jsonl + shipper<br/>sends from the saved offset"]
      HP --> Q
      FIM --> Q
    end
    PROBE["security-probe<br/>allowlisted local targets only"]
    MOCK["mock-target<br/>(vulnerable-looking banners)"]
    subgraph central["api"]
      ING["Ingest + validate<br/>POST /v1/events"]
      REG["Agents<br/>register, tokens, last seen"]
      AN["Analyzer<br/>rules first, then LLM"]
      INTEL["Vuln intel<br/>KEV / NVD JSON files"]
    end
    DB[("PostgreSQL<br/>internal network")]
    LLM["LLM provider<br/>mock (default) or real API"]
  end
  Q -- "REST + agent token" --> ING
  Q -- "register once (enroll token)" --> REG
  PROBE -- "banner checks" --> MOCK
  PROBE -- "findings as events" --> ING
  INTEL --> PROBE
  ING --> DB
  REG --> DB
  DB --> AN
  AN -- "events summary only, no actions" --> LLM
  AN --> DB
```

## Components

| Component | Responsibility | Phase |
|---|---|---|
| `internal/events` | The event shape, validation, text cleaning, `Recorder` (the one path every producer uses), JSON Lines output. | 1 ✅ |
| `internal/config` | Env settings. Refuses non-loopback listen addresses unless opted in. | 1 ✅ |
| `cmd/api` + `internal/api` | Central server: health (✅), agent registration, event ingest and queries with 3 token types (✅), reports (Phase 6). | 1, 4 ✅, 6 |
| `internal/honeypot` | Low-interaction fake SSH and HTTP services. Record, never execute. | 2 ✅ |
| `internal/detection` | Baseline of SHA-256 hashes for `lab-data/watched`; diff on each scan. Opens files only through `os.Root`. | 3 ✅ |
| `cmd/honeypot-agent` | Runs honeypot + file monitor, writes `lab-data/events.jsonl`, and ships it when `API_URL` is set. | 2, 3, 4 ✅ |
| `internal/shipper` | Reads `events.jsonl` from the last confirmed offset, registers once, sends batches of 100, retries with a growing wait. | 4 ✅ |
| `internal/store` | PostgreSQL access and embedded migrations. Insert with `ON CONFLICT (agent_id, id) DO NOTHING`. | 4 ✅ |
| `internal/intelligence` | Load CISA KEV and NVD-style CVE JSON, match against an inventory file. | 5 |
| `internal/probe` + `cmd/security-probe` | Banner/version checks against allowlisted local targets only. | 5 |
| `internal/analyzer` | Rule-based correlation, then an `LLM` interface for explanation. Mock by default. | 6 |

## Minimum viable implementation

1. One agent binary that runs a fake SSH listener and a file monitor.
2. One API that validates and stores events in one `events` table.
3. One probe that reads a local inventory and a local CVE file, then checks one mock target.
4. One analyzer endpoint that groups events by source IP and returns a JSON report.

Everything else (dashboards, multiple agent types, streaming) is out of scope.

## Data flow of one event

1. The fake SSH listener sees `root` / `123456` from `172.28.0.5`.
2. The agent builds an `Event` with a fresh UUID, calls `Normalize()` and `Validate()`.
3. The agent appends it to `events.jsonl`. Within 2 seconds the shipper sends it in a batch to `POST /v1/events`.
4. The API finds the agent by the token's hash, runs `Normalize()` and `Validate()` again, checks `agent_id` matches the token, and inserts it.
5. The shipper moves its offset only after the 200 answer. A retry of the same batch inserts nothing new, because `(agent_id, id)` already exists.
6. The analyzer later reads recent events and returns a report with evidence event IDs.

## Trade-offs

| Decision | Chosen | Not chosen, and why |
|---|---|---|
| Transport | REST + JSON over HTTP | gRPC: faster, but harder to inspect with `curl` while learning. |
| Queue | The agent's own `events.jsonl` plus a saved byte offset (like a log shipper) | A second spool file: duplicates data already on disk. Redis: not needed at lab volume; adds a service to secure. |
| Duplicates | Agent-chosen UUID + unique key | Server-side content hashing: two real identical events would merge. |
| Delivery | At-least-once | Exactly-once: needs distributed transactions. Idempotent insert gives the same result. |
| Agent auth | Per-agent random token (256 bits), stored as SHA-256 hash; a separate enroll token only creates new agents | mTLS: stronger, but certificate setup hides the lesson. bcrypt: made for short human passwords, adds cost and no safety for a 256-bit random token. |
| Bad event in a batch | Reject that event, store the rest, report it back | Reject the whole batch: one broken line would block the agent's queue forever. |
| Migrations | Embedded `.sql` files, applied in order inside one transaction with an advisory lock | A migration tool: one more dependency for 1 file. |
| File monitoring | Periodic hash scan of one directory | fsnotify: faster, but misses changes while the agent is down and differs per OS. A scan always compares against the baseline. |
| Honeypot type | Low-interaction (fake banners and prompts) | High-interaction (real OS): realistic, but a compromise is real. Unsafe for a laptop lab. |
| Vuln data | Local JSON files, optional KEV download | Live NVD API on each run: rate-limited, and results change under the learner. |
| AI | Rules decide, LLM explains | LLM decides: not repeatable and can be steered by attacker text inside events (prompt injection). |
| Dependencies | Go standard library + one Postgres driver | Web framework / ORM: nothing in this lab needs them. |
