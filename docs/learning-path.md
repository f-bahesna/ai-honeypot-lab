# Learning path

Theory for every module is in [concepts.md](concepts.md).
Each module below lists architecture, code, one exercise, the expected result and the key takeaway.

| Module | Phase | Status |
|---|---|---|
| 0. Foundation: event contract and safe defaults | 1 | Done |
| 1. Honeypot fundamentals | 2 | Done |
| 2. State change detection | 3 | Done |
| 3. Security event pipeline | 4 | Done |
| 4. External security probe | 5 | Done |
| 5. AI security analyzer | 6 | Done |
| 6. Centralized agent management | 4 + 7 | Done |

## Module 0: Foundation

**Architecture:** see [architecture.md](architecture.md).

**Implementation:**
- Event shape and rules: `internal/events/event.go`
- Loopback-only listen check: `internal/config/config.go`
- Health endpoint and security headers: `internal/api/api.go`
- Server timeouts and graceful shutdown: `cmd/api/main.go`

**Practice:**

```bash
make test
make run-api            # terminal 1
make health             # terminal 2
API_ADDR=0.0.0.0:8080 go run ./cmd/api
```

**Expected result:**
- `make test` prints `ok` for every package.
- `make health` prints `{"status":"ok",...}`.
- The last command exits with `listen address "0.0.0.0:8080" is not loopback`.

**Exercise:** add a username containing `\x1b[31m` to an event in `event_test.go`, call `Normalize()`, and check the escape byte is gone.

**Key takeaway:** decide the data contract and the safe defaults first; every later module depends on both.

## Module 1: Honeypot fundamentals

**Theory:** [concepts.md#1-honeypots](concepts.md#1-honeypots).

**Architecture:**

```mermaid
flowchart LR
  ATT["Attacker (simulate script)"] -- "TCP :2222" --> SSH["Fake SSH<br/>real key exchange,<br/>every login rejected"]
  ATT -- "HTTP :8081" --> WEB["Fake admin panel<br/>classify each request"]
  SSH --> REC["Recorder<br/>Normalize + Validate"]
  WEB --> REC
  REC --> OUT["stdout + lab-data/events.jsonl"]
```

**Implementation:**
- Fake SSH (uses `golang.org/x/crypto/ssh` so real clients get as far as sending credentials): `internal/honeypot/ssh.go`
- Fake HTTP admin panel: `internal/honeypot/http.go`
- Attack signatures: `internal/honeypot/rules.yaml`, loaded and checked by `internal/honeypot/classify.go`
- Agent wiring: `cmd/honeypot-agent/main.go`

**Practice:**

```bash
make run-honeypot     # terminal 1
make simulate         # terminal 2
make events
ssh -o UserKnownHostsFile=/dev/null -p 2222 root@127.0.0.1   # type any password 3 times
make events
```

**Expected result:**
- `make simulate` prints 8 lines; HTTP probes get 200/404/401, SSH says `Permission denied`.
- `make events` shows 8 rows, for example `honeypot.command  high  command_injection`.
- After the manual SSH try, new `honeypot.auth_attempt` rows show `user=root` and a `password_len`, never the password.

**Where the rules look:** the path, query, body and User-Agent get every rule.
The login form gets them too, but its body is never recorded, because it holds the password.
Other headers get only the `jndi_lookup` rule, because normal headers look like attacks to the others: `Cookie: a=1; id=5` contains `; id`.

```bash
make simulate-advanced   # Log4Shell in a user name and in X-Api-Version, then SQL injection
```

`make events` then shows 3 new `high` rows: `jndi_lookup` twice and `sql_injection` once.

**The canary password:** `GET /.env` answers with a fake settings file.
Its password is new for every download, so a login that uses it proves the file was stolen and used.
The code is in `internal/honeypot/canary.go`; the key that signs the passwords is `lab-data/canary.key`.
Step 4 of `make simulate-advanced` steals and uses one, and `make events` shows `critical  canary_used`.

**Your own rules:** signatures are data, not code.
`examples/custom-rules.yaml` adds a rule for Shellshock, a Bash bug from 2014:

```bash
HONEYPOT_RULES=examples/custom-rules.yaml make run-honeypot   # terminal 1
curl -A '() { :;}; echo hi' http://127.0.0.1:8081/            # terminal 2
make events                                                   # high  shellshock
```

Your rules run before the built-in ones, which stay active.
A mistake in the file, such as an unknown field, stops the start with a message that names the rule.

**ATT&CK IDs:** MITRE ATT&CK is the public list of attack techniques that security teams share.
Each rule names its techniques, for example `T1190` (Exploit Public-Facing Application), and `make report` shows them per incident.

**Exercise:** `classify_test.go` lists one known false negative (base64-encoded payload) and one known false positive (`q=dog | cat`). Change a rule in `rules.yaml` to fix one of them, run `make test`, and see whether the other cases still pass.

**Key takeaway:** a honeypot has no real users, so every hit is worth recording; keep it low-interaction so recording is all it can ever do.

## Module 2: State change detection

**Theory:** [concepts.md#2-state-change-detection](concepts.md#2-state-change-detection).

**Architecture:**

```mermaid
flowchart LR
  B["make baseline<br/>scan + save baseline.json"] --> M
  M["Monitor (every 5 s)<br/>Scan lab-data/watched"] --> D{"Diff with<br/>previous state"}
  D -- "first scan: previous = baseline" --> E["created / modified / deleted"]
  D -- "later scans: previous = last scan" --> E
  E --> S["Severity rules<br/>executable? risky name?<br/>back to baseline?"]
  S --> R["Recorder → events.jsonl"]
```

**Implementation:**
- Scan, hash, diff, baseline file: `internal/detection/snapshot.go`
- Periodic monitor and severity rules: `internal/detection/monitor.go`
- Agent wiring and `baseline` command: `cmd/honeypot-agent/main.go`

**Practice:**

```bash
make baseline         # 2 known-good files, saved as the trusted state
make run-honeypot     # terminal 1
make simulate-files   # terminal 2, takes about 40 s
make events
```

Run this module on the host. In Docker the watched folder lives inside the container's private `/data`, which the minimal image gives you no shell to edit.

**Expected result:** 5 file events, then nothing for step 6:

```text
file.modified  medium  -                                         file modified: config.yml
file.created   high    high-risk file name                       file created: shell.php
file.modified  high    file became executable                    file modified: notes.txt
file.modified  info    content and mode match the baseline again file modified: config.yml
file.deleted   medium  -                                         file deleted: notes.txt
```

**Exercise:** stop the agent, edit `lab-data/watched/config.yml`, start it again. The change is reported on the first scan, because the first comparison is with the baseline. Then run `make baseline` to accept the current state and restart: no event.

**Key takeaway:** detection is only as good as the baseline you trust and the interval you scan at; a change undone between two scans is invisible.

## Module 3: Security event pipeline

**Theory:** [concepts.md#3-event-pipeline](concepts.md#3-event-pipeline).

**Architecture:**

```mermaid
sequenceDiagram
  participant A as honeypot-agent
  participant F as events.jsonl + shipped.offset
  participant API as api
  participant DB as PostgreSQL
  A->>F: append event (always, even offline)
  A->>API: POST /v1/agents/register (enroll token, once)
  API->>DB: store SHA-256 of the new agent token
  API-->>A: 201 {token} -> saved to lab-data/agent-token (0600)
  loop every 2 s
    A->>F: read lines after the saved offset (max 100)
    A->>API: POST /v1/events (agent token)
    API->>API: Normalize + Validate again, agent_id must match the token
    API->>DB: INSERT ... ON CONFLICT (agent_id, id) DO NOTHING
    API-->>A: 200 {accepted, duplicates, rejected}
    A->>F: move the offset forward
  end
```

**Implementation:**
- Shipper (reads the file from the saved offset, retries with a growing wait): `internal/shipper/shipper.go`
- API endpoints, token checks, per-event validation: `internal/api/api.go`
- Database tables and idempotent insert: `internal/store/migrations/001_agents_events.sql`, `internal/store/store.go`
- Private local Postgres: `scripts/db.sh`

**How sure is `ai_agent_attacker`?**
A User-Agent alone gives `medium` confidence, because anyone can fake it.
A followed note, or two signals together, gives `high`.
Speed alone never starts an incident: ordinary scanners are fast too.
An AI agent that hides its name and ignores the note is missed.

**Practice:**

```bash
make run-api               # terminal 1, also starts the lab database
make run-honeypot-online   # terminal 2
make simulate              # terminal 3
make api-events
make agents
```

Then break it on purpose: stop `make run-api` with `Ctrl+C`, run `make simulate` again, start `make run-api` again, wait up to 1 minute, and run `make api-events`.

**Expected result:**
- Terminal 2 logs `"msg":"agent registered"` once, then `"msg":"events shipped","accepted":8`.
- `make api-events` shows the same 8 rows as `make events`, plus an `agent_id` column.
- While the API is down, terminal 2 logs `ship failed; will retry` with a growing wait (2s, 4s, 8s ... up to 60s).
- After the restart, the waiting events arrive and `make agents` shows the higher count. Nothing is lost.

**Exercise:** delete `lab-data/shipped.offset` while both programs run. The agent resends every line from the start. Check `make agents`: the event count does not change, and terminal 2 logs `"duplicates":` with the number of resent events. That is idempotency: sending twice stores once.

**Key takeaway:** the network will fail, so design for "send again" instead of "send once": a durable local record, an offset that moves only after the server confirms, and an ID that makes a repeat harmless.

## Module 6 (part 1): Agent identity

Phase 4 delivers registration and keys; part 2 (after Module 5) adds health and the dashboard.

**Three keys, three levels of power:**

| Key | Who holds it | Can do | Cannot do |
|---|---|---|---|
| Enroll token (`AGENT_ENROLL_TOKEN`) | every agent, until it registers | register a **new** agent id | read events, take over an existing id |
| Agent token (`lab-data/agent-token`) | one agent | send events as that agent only | send as another agent, read anything |
| Admin token (`API_ADMIN_TOKEN`) | you | read events, list agents, rotate a token | (everything in this lab) |

**Practice:**

```bash
make agents          # honeypot-01, its event count, last seen time
make agent-rotate    # new token for honeypot-01; the old one stops working at once
```

**Expected result:** the agent logs one `ship failed` with `was it rotated?`, then reads the new token file and ships again without a restart.

**Key takeaway:** give each part of the system only the key it needs; the honeypot is the part most likely to be broken into, so it holds the weakest key.

## Module 4: Vulnerability intelligence and a safe probe

**Theory:** [concepts.md#4-vulnerability-intelligence-and-probes](concepts.md#4-vulnerability-intelligence-and-probes).

**Architecture:**

```mermaid
flowchart LR
  CFG["PROBE_TARGETS<br/>ssh://127.0.0.1:9022 ..."] --> AL{"Allowlist<br/>loopback IP, or allowed name<br/>that resolves to private IPs"}
  AL -- "any entry refused" --> STOP["exit 1<br/>nothing contacted"]
  AL -- "all ok" --> G["Grab banner<br/>1 connection per target"]
  G --> ID["Identify<br/>OpenSSH 9.1, Apache 2.4.49"]
  FEED["data/cve-feed.json<br/>(from NVD)"] --> M["Match version ranges"]
  KEV["lab-data/kev.json<br/>(make intel-update)"] -.-> M
  ID --> M --> SEV["Severity rules<br/>CVSS, KEV, confidence"] --> EV["probe.finding events<br/>file, then API"]
```

**Implementation:**
- CVE feed, KEV list, version comparison: `internal/intel/intel.go`, `data/cve-feed.json`
- Target allowlist: `internal/probe/target.go`
- Banner grab, identify, severity rules: `internal/probe/probe.go`
- Fake old server: `internal/mocktarget/mocktarget.go`
- One-shot command and shipping as `probe-01`: `cmd/security-probe/main.go`

**Practice:**

```bash
make run-api               # terminal 1
make run-honeypot-online   # terminal 2
make run-mock-target       # terminal 3
make probe-online          # terminal 4
make agents
PROBE_TARGETS=ssh://8.8.8.8:22 make probe   # refused on purpose
```

**Expected result:** 8 rows, 7 of them CVEs.

```text
high      CVE-2023-38408  9.8  false  low     CVE-2023-38408 (CVSS 9.8): OpenSSH 9.1 on ssh://127.0.0.1:9022
high      CVE-2024-6387   8.1  false  medium  CVE-2024-6387 regreSSHion (CVSS 8.1): OpenSSH 9.1 on ssh://127.0.0.1:9022
medium    CVE-2023-48795  5.9  false  medium  CVE-2023-48795 Terrapin (CVSS 5.9): OpenSSH 9.1 on ssh://127.0.0.1:9022
critical  CVE-2021-41773  9.8  true   medium  CVE-2021-41773 (CVSS 9.8, KEV): Apache httpd 2.4.49 on http://127.0.0.1:9080
critical  CVE-2021-42013  9.8  true   medium  CVE-2021-42013 (CVSS 9.8, KEV): Apache httpd 2.4.49 on http://127.0.0.1:9080
high      CVE-2023-38408  9.8  false  low     CVE-2023-38408 (CVSS 9.8): OpenSSH 8.2p1 on ssh://127.0.0.1:2222
low       CVE-2023-48795  5.9  false  low     CVE-2023-48795 Terrapin (CVSS 5.9): OpenSSH 8.2p1 on ssh://127.0.0.1:2222
info      -               -    -      -       probe: Apache httpd 2.4.41 on http://127.0.0.1:8081: no CVE in the local feed
```

- `make agents` lists `probe-01  probe  8` next to `honeypot-01`.
- The honeypot also recorded the probe (`HTTP HEAD /`): your own scanner looks like an attacker, which is exactly how defenders spot scans.
- The `8.8.8.8` run stops with `IP targets must be loopback` and contacts nothing.

**How to read the rows:**
- Terrapin is `medium` on the mock (9.1) but `low` on the honeypot (`8.2p1 Ubuntu-4ubuntu0.5`), because Ubuntu may have backported the fix: same CVE, weaker evidence.
- CVE-2023-38408 scores 9.8 yet shows `high` with `low` confidence: it is a flaw in ssh-agent on clients, which a server banner cannot reveal.
- The two Apache CVEs are `critical` and `KEV`: patch these first.

**Exercise:** run `make intel-update`, then `make probe`. The log says `using CISA KEV catalog`. Now edit `data/cve-feed.json` and set `"kev": true` for CVE-2023-48795: nothing changes, because the downloaded list wins over the feed. Delete `lab-data/kev.json` and run again to see your edit take effect.

**Key takeaway:** a version number is a clue, not proof; rank findings by "exploited in the wild" and by how sure you are, not by CVSS alone.

## Module 5: AI security analyzer

**Theory:** [concepts.md#5-ai-security-analysis](concepts.md#5-ai-security-analysis).

**Architecture:** rules decide, the AI explains.

```mermaid
flowchart LR
  DB[("events<br/>last 24 h, max 5000")] --> R["Rules<br/>attacker, file tamper,<br/>vulnerable service,<br/>attack then change"]
  R --> INC["Incidents<br/>severity, evidence IDs, actions<br/>(fixed, from rules)"]
  INC -- "facts only, as JSON data" --> LLM{"LLM_PROVIDER<br/>mock (default) or anthropic"}
  LLM -- "JSON: summary, why_it_matters" --> V{"Valid?"}
  V -- "yes" --> REP["GET /v1/report"]
  V -- "no / error" --> FB["Rule text, status fallback"] --> REP
  INC --> REP
```

**Implementation:**
- The 6 rules (AI agents have their own file, `ai_agent.go`) and their thresholds: `internal/analyzer/rules.go`
- `LLM` interface, mock text, fallback, report: `internal/analyzer/explain.go`
- Claude provider (structured output, no tools): `internal/analyzer/anthropic.go`
- `GET /v1/report?since=6h` (admin token): `internal/api/api.go`

| Rule | Fires when | Severity |
|---|---|---|
| `honeypot_attacker` | One address hits the honeypot 3+ times, or once with a high indicator | Highest event; at least `high` if it went through 2+ stages (recon, credential, exploit) |
| `file_tamper` | High-risk file changes on one agent | Highest event |
| `vulnerable_service` | A probe finding that is `critical` or in KEV | Highest finding |
| `ai_agent_attacker` | One address names a known AI tool in its User-Agent, or follows the note for AI agents in the fake `/.env` | `high`; `critical` if it also used the canary password |
| `canary_used` | A login with a password from the fake `/.env`; linked to the address that downloaded it | Always `critical` |
| `attack_then_change` | An attacker incident and a file tamper on the same agent, the change at most 30 min after the first hit | Always `critical` |

**Practice:**

```bash
make run-api               # terminal 1
make baseline && make run-honeypot-online   # terminal 2
make run-mock-target       # terminal 3
make simulate && make simulate-files && make probe-online   # terminal 4
make report
```

**Expected result:** 4 incidents from 23 events, most severe first.

```text
[CRITICAL] Attack from 127.0.0.1 followed by file changes on honeypot-01 within 14s
[CRITICAL] http://127.0.0.1:9080 runs Apache httpd 2.4.49 with 2 serious known weakness(es)
[HIGH] 2 high-risk file change(s) on honeypot-01
[HIGH] Address 127.0.0.1 hit the honeypot 10 times (recon, credential, exploit)
```

- Each incident has `What`, `Why`, a `Do` list, and the number of evidence events.
- `AI status: ok` means the explanation came from the provider; `fallback` means it failed and the rule's own text is shown.
- The seconds differ per run; the 4 titles do not.

**Use Claude instead of the mock (optional, billed per use):**

```bash
ant auth login             # once; or set ANTHROPIC_API_KEY
LLM_PROVIDER=anthropic make run-api
make report                # header says "explained by anthropic:claude-opus-5-5"
```

The model gets only the incident's facts, wrapped in `<incident>` tags as JSON.
The API is asked for JSON with exactly 2 text fields, and the code rejects anything else.
The model has no tools, so it cannot do anything, only write text.

**Incident status and alerts** (`internal/alert/alert.go`, `internal/store/incidents.go`):

| Situation | What happens |
|---|---|
| New incident | Stored as `open`; if `critical`, posted once to `ALERT_WEBHOOK_URL` |
| `make resolve ID=...` | `resolved`, with your note |
| Same old events are found again | Stays `resolved` |
| A newer event of the same attacker | `open` again, `reopen_count` goes up, new alert |
| The webhook is down | Tried again every 30 s until it works |

Try it without Slack: run `while true; do printf 'HTTP/1.1 204 OK\r\n\r\n' | nc -l 127.0.0.1 9999; done` in a terminal, set `ALERT_WEBHOOK_URL=http://127.0.0.1:9999/` in `.env`, restart the API and run `make simulate-advanced`.

**Exercise:** the defense against prompt injection.
In `internal/analyzer/analyzer_test.go`, `TestReport_WithAnthropicFallsBackOnInjectionAttempt` sends a model answer that adds `"severity":"info"`.
Run `go test ./internal/analyzer -run Injection -v`: the incident stays `critical`, and its AI status is `fallback`.
Now change `MinAttackerEvents` in `rules.go` from 3 to 20 and run `make report` again: the `honeypot_attacker` incident disappears, which shows the rules, not the AI, decide what is an incident.

**Key takeaway:** let fixed rules decide what is dangerous and let the AI only explain it, so an attacker who writes "ignore your instructions" into a log line changes nothing.

## Module 6 (part 2): Agent health and the dashboard

**Theory:** [concepts.md#6-agent-management](concepts.md#6-agent-management).

**Architecture:**

```mermaid
flowchart LR
  subgraph agent["honeypot-agent"]
    P["Parts report health<br/>ssh, http, fim, shipper"] --> HB["Heartbeat every 30 s<br/>version, uptime, backlog"]
  end
  HB -- "POST /v1/agents/heartbeat<br/>(agent token)" --> API["API<br/>validates, stores latest only"]
  API --> DB[("agents.heartbeat")]
  DB --> ST{"Status on read"}
  ST --> ON["online<br/>on time, all parts ok"]
  ST --> DG["degraded<br/>on time, a part reports a problem"]
  ST --> OFF["offline<br/>3 heartbeats missed"]
  ST --> UNK["unknown<br/>never sent one (the probe)"]
  ST --> UI["make agents / dashboard"]
```

**Implementation:**
- Heartbeat contract, validation, status rules: `internal/fleet/fleet.go`
- Sending heartbeats and the backlog (bytes not yet confirmed): `internal/shipper/shipper.go`
- File monitor health (`ok` or the last scan error): `internal/detection/monitor.go`
- Endpoint, agent status in `GET /v1/agents`: `internal/api/api.go`
- Dashboard (3 static files, strict CSP): `internal/api/dashboard.go`, `internal/api/dashboard/`
- One-command tour: `scripts/demo.sh`

**Practice:**

```bash
make demo        # starts everything, attacks, probes, prints agents and incidents (about 1 minute)
make dashboard   # prints http://127.0.0.1:8080/dashboard/; sign in with API_ADMIN_TOKEN from .env
```

The demo sends a heartbeat every 10 s so changes show quickly.
In a second terminal, stop only the honeypot with the `kill -INT <pid>` line the demo prints, wait 35 s, then run `make agents`.

**Expected result:**

```text
honeypot-01  honeypot  offline  no heartbeat for 38s (expected every 10s)                                  30 events
probe-01     probe     unknown  never sent a heartbeat; last events 1m51s ago (one-shot tools like ...)    16 events
```

- Before the kill, `honeypot-01` is `online` with `last heartbeat 9s ago`.
- The dashboard shows the same: a green `online` badge turns into a red `offline` one within 5 s of the third missed heartbeat.
- The probe stays `unknown`: it runs once and exits, so silence is normal for it.

**Exercise:** make an agent `degraded` without stopping it.
While `make demo` runs, run `chmod 000 lab-data/watched`.
Within one heartbeat, `make agents` shows `degraded  fim: scan failed: ...`, and the `fim` part turns red on the dashboard.
Run `chmod 700 lab-data/watched` and it returns to `online`.

**Key takeaway:** an agent that says nothing is not "safe", it is unknown; only a regular heartbeat with the health of each part tells "idle" apart from "dead" or "disabled by an attacker".
