# Learning path

Theory for every module is in [concepts.md](concepts.md).
Each module below lists architecture, code, one exercise, the expected result and the key takeaway.

| Module | Phase | Status |
|---|---|---|
| 0. Foundation: event contract and safe defaults | 1 | Done |
| 1. Honeypot fundamentals | 2 | Planned |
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
- `make test` prints `ok` for 4 packages.
- `make health` prints `{"status":"ok",...}`.
- The last command exits with `listen address "0.0.0.0:8080" is not loopback`.

**Exercise:** add a username containing `\x1b[31m` to an event in `event_test.go`, call `Normalize()`, and check the escape byte is gone.

**Key takeaway:** decide the data contract and the safe defaults first; every later module depends on both.

## Modules 1 to 6

Filled in as each phase lands, in the same format.
