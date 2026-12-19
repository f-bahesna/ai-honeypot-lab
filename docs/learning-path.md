# Learning path

Theory for every module is in [concepts.md](concepts.md).
Each module below lists architecture, code, one exercise, the expected result and the key takeaway.

| Module | Phase | Status |
|---|---|---|
| 0. Foundation: event contract and safe defaults | 1 | Done |
| 1. Honeypot fundamentals | 2 | Done |
| 2. State change detection | 3 | Done |
| 3. Security event pipeline | 4 | Planned |
| 4. External security probe | 5 | Planned |
| 5. AI security analyzer | 6 | Planned |
| 6. Centralized agent management | 4 + 7 | Planned |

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

## Modules 3 to 6

Filled in as each phase lands, in the same format.
