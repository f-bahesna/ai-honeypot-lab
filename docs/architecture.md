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
    INTEL["Vuln intel<br/>data/cve-feed.json + CISA KEV file"]
    PROBE["security-probe<br/>allowlisted local targets only"]
    MOCK["mock-target<br/>(vulnerable-looking banners)"]
    subgraph central["api"]
      ING["Ingest + validate<br/>POST /v1/events"]
      REG["Agents<br/>register, tokens, heartbeats, status"]
      UI["Dashboard<br/>/dashboard/ (admin token)"]
      AN["Analyzer<br/>rules first, then LLM"]
    end
    DB[("PostgreSQL<br/>internal network")]
    LLM["LLM provider<br/>mock (default) or real API"]
  end
  Q -- "REST + agent token" --> ING
  Q -- "register once (enroll token), heartbeat every 30 s" --> REG
  UI -- "GET /v1/agents, events, report" --> REG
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
| `cmd/api` + `internal/api` | Central server: health, agent registration, heartbeats, event ingest and queries with 3 token types, incident report, read-only dashboard. | 1, 4, 6, 7 ✅ |
| `internal/honeypot` | Low-interaction fake SSH and HTTP services. Record, never execute. The fake `/.env` holds a one-time canary password (`canary.go`). | 2 ✅ |
| `internal/detection` | Baseline of SHA-256 hashes for `lab-data/watched`; diff on each scan. Opens files only through `os.Root`. | 3 ✅ |
| `cmd/honeypot-agent` | Runs honeypot + file monitor, writes `lab-data/events.jsonl`, and ships it plus a heartbeat when `API_URL` is set. | 2, 3, 4, 7 ✅ |
| `internal/shipper` | Reads `events.jsonl` from the last confirmed offset, registers once, sends batches of 100, retries with a growing wait. | 4 ✅ |
| `internal/store` | PostgreSQL access and embedded migrations. Insert with `ON CONFLICT (agent_id, id) DO NOTHING`. | 4 ✅ |
| `internal/intel` | Load the curated CVE feed (`data/cve-feed.json`, from NVD) and the optional CISA KEV file; compare versions like `9.3p2`; match product + version to CVEs. | 5 ✅ |
| `internal/probe` + `cmd/security-probe` | Validate targets against the allowlist, read one banner per target, turn matches into `probe.finding` events, optionally ship them as agent `probe-01`. | 5 ✅ |
| `internal/mocktarget` + `cmd/mock-target` | A fake "old server": only announces OpenSSH 9.1 and Apache 2.4.49, serves nothing. | 5 ✅ |
| `internal/fleet` | Heartbeat contract and status rules: online, degraded, offline (3 missed), unknown (never sent one). Status is computed on read. | 7 ✅ |
| `internal/alert` | Every 30 s: runs the rules, stores incidents, posts new `critical` ones to a webhook. No LLM. | 12 ✅ |
| `internal/analyzer` | 6 fixed rules group events into incidents and set severity and actions. An `LLM` (mock by default, or Claude) only writes a summary; bad or failed answers fall back to rule text. Served as `GET /v1/report`. | 6 ✅ |

## Minimum viable implementation

1. One agent binary that runs a fake SSH listener and a file monitor.
2. One API that validates and stores events in one `events` table.
3. One probe that reads a local CVE file, then checks the banners of the mock target and the honeypot.
4. One analyzer endpoint that groups events into incidents with fixed rules and returns a JSON report.

Everything else (dashboards, multiple agent types, streaming) is out of scope.

## Data flow of one event

1. The fake SSH listener sees `root` / `123456` from `172.28.0.5`.
2. The agent builds an `Event` with a fresh UUID, calls `Normalize()` and `Validate()`.
3. The agent appends it to `events.jsonl`. Within 2 seconds the shipper sends it in a batch to `POST /v1/events`.
4. The API finds the agent by the token's hash, runs `Normalize()` and `Validate()` again, checks `agent_id` matches the token, and inserts it.
5. The shipper moves its offset only after the 200 answer. A retry of the same batch inserts nothing new, because `(agent_id, id)` already exists.
6. `GET /v1/report` reads the last 24 h of events, groups them into incidents with evidence event IDs, and adds a short AI explanation.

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
| Canary passwords | Signed ID (HMAC), nothing stored | A table of issued passwords: grows with every request an attacker sends, and is lost or must be synced on restart. |
| Probe method | Read the banner the service sends anyway (one connection per target) | Port scanning or exploit checks: noisy, can break services, and turns a lab tool into an attack tool. |
| Severity of a match | CVSS start, KEV raises to at least high, weak evidence lowers one level | CVSS alone: ignores "exploited in the wild" and treats a guess like a confirmed fact. |
| Agent liveness | Agent pushes a heartbeat; server computes status on read | Server polls agents: needs a way into every agent network, which is exactly what attackers want. A background "mark offline" job: one more moving part, and the stored status would go stale. |
| Dashboard | 3 static files served by the API, plain JS, same admin token | A frontend framework and build step: much more code to secure for 3 tables. |
| AI | Rules decide, LLM explains | LLM decides: not repeatable and can be steered by attacker text inside events (prompt injection). |
| Attack signatures | Own small YAML format, embedded, extended with `HONEYPOT_RULES` | Full Sigma support: made for log searches in a SIEM, needs field mappings and a condition language this lab does not use. |
| Incident status | Stored per incident; opens again when an event newer than the resolved ones arrives | Status only in the report: forgotten on the next run. Resolved forever: the same attacker coming back would be silent. |
| Alert delivery | At least once: send, then mark as sent | Mark first: a crash in between loses the alert. With two API instances the same alert can arrive twice. |
| Dependencies | Go standard library, a Postgres driver, a YAML parser, `x/crypto` for SSH, the Anthropic SDK | Web framework / ORM: nothing in this lab needs them. |
