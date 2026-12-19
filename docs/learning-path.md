# Learning path

Theory for every module is in [concepts.md](concepts.md).
Each module below lists architecture, code, one exercise, the expected result and the key takeaway.

| Module | Phase | Status |
|---|---|---|
| 0. Foundation: event contract and safe defaults | 1 | Done |
| 1. Honeypot fundamentals | 2 | Done |
| 2. State change detection | 3 | Planned |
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

## Modules 2 to 6

Filled in as each phase lands, in the same format.
