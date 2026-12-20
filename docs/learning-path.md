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
| 5. AI security analyzer | 6 | Planned |
| 6. Centralized agent management | 4 + 7 | Part done: register, tokens, agent list |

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
- Attack signatures (rule-based): `internal/honeypot/classify.go`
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
- `make simulate` prints 8 lines; HTTP probes get 404/401/200, SSH says `Permission denied`.
- `make events` shows 8 rows, for example `honeypot.command  high  command_injection`.
- After the manual SSH try, new `honeypot.auth_attempt` rows show `user=root` and a `password_len`, never the password.

**Exercise:** `classify_test.go` lists one known false negative (base64-encoded payload) and one known false positive (`q=dog | cat`). Change a rule to fix one of them, run `make test`, and see whether the other cases still pass.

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

Phase 4 delivers registration and keys.
Health monitoring and the agent dashboard come in Phase 7.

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

## Module 5 and the rest of 6

Filled in as each phase lands, in the same format.
