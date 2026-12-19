# Security model

## Assumptions

- The lab runs on one developer machine that you control.
- Nobody else on your network should be able to reach any lab service.
- Anything that reaches a honeypot is hostile, including its usernames, commands and HTTP headers.
- The LLM provider is outside the trust boundary: it sees event summaries, never secrets or tokens.
- Vulnerability data files may be wrong or out of date. Results are hints, not proof.

## Boundaries and how each is enforced

| Boundary | Enforcement | Where | Tested |
|---|---|---|---|
| Loopback only | Binaries refuse `0.0.0.0`, `::`, empty host or LAN IPs unless the matching `API_ALLOW_PUBLIC_BIND` or `HONEYPOT_ALLOW_PUBLIC_BIND` is `true`. Compose publishes on `127.0.0.1` only. | `internal/config`, `docker-compose.yml` | `config_test.go` |
| Database isolation | Postgres sits on an `internal: true` network and has no published port. | `docker-compose.yml` | Manual: `make up`, then `nc -z 127.0.0.1 5432` fails |
| Least privilege | Containers run as non-root, read-only root filesystem, all capabilities dropped, `no-new-privileges`. | `Dockerfile`, `docker-compose.yml` | Manual |
| Untrusted input | Control characters stripped, every text field length-capped, IDs validated by strict patterns and never auto-fixed. | `internal/events` | `event_test.go` |
| Slow clients | Read-header, read, write and idle timeouts, 16 KiB header cap. | `cmd/api` | Phase 4 adds body-size tests |
| No credential capture | Honeypots store the username and the password **length**, never the password. A real person who typed the wrong host would otherwise leak a real password. | `internal/honeypot` | `http_test.go`, `ssh_test.go` |
| Honeypot resource limits | SSH: max 64 connections, 30 s per connection, 6 auth tries. HTTP: 8 KiB body and header caps, timeouts. Excess connections are dropped without events. | `internal/honeypot` | `ssh_test.go` |
| No execution | The SSH honeypot rejects every login, so no session or shell ever exists. The HTTP honeypot only reads and records. | `internal/honeypot` | `ssh_test.go` |
| Private event files | `lab-data/` is created `0700`, `events.jsonl` `0600`, and both are git-ignored. | `cmd/honeypot-agent` | `main_test.go` |
| Filesystem scope | The agent writes and watches only `LAB_DATA_DIR` (default `lab-data`, `/` and `.` refused). The watched folder is fixed to `LAB_DATA_DIR/watched` and is not configurable. Files are opened through `os.Root`, and symlinks are skipped, so nothing outside the folder is read. A scan stops at 10,000 files. | `internal/config`, `internal/detection` | `snapshot_test.go` (symlink to an outside secret is not read), `config_test.go` |
| Agent identity | Per-agent token, hashed at rest, sent as `Authorization: Bearer`. | Phase 4 | Phase 4 |
| Probe scope | Target allowlist (loopback and the compose mock target). No exploit payloads, no credential guessing. | Phase 5 | Phase 5 |
| AI scope | The analyzer has no tools that change state. Event text is passed as quoted data, and output must parse as the report JSON schema. | Phase 6 | Phase 6 |

## Explicitly out of scope

- Internet-facing deployment of the honeypot.
- Scanning any system you do not own.
- Running exploits, brute-forcing credentials, or any destructive test.
- TLS between agent and API. The lab uses plain HTTP on loopback; production needs TLS or mTLS.
- Guaranteeing detection. Rules and AI both miss things and both raise false alarms.
