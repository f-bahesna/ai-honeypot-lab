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
| Database isolation | Docker: Postgres sits on an `internal: true` network with no published port, and the honeypot is not on that network. Host: `scripts/db.sh` listens on `127.0.0.1:55432` only, no Unix socket, password (scram-sha-256) required. | `docker-compose.yml`, `scripts/db.sh` | Manual: `lsof -iTCP:55432 -sTCP:LISTEN` shows only `127.0.0.1` |
| Least privilege | Containers run as non-root, read-only root filesystem, all capabilities dropped, `no-new-privileges`. | `Dockerfile`, `docker-compose.yml` | Manual |
| Untrusted input | Control characters stripped, every text field length-capped, IDs validated by strict patterns and never auto-fixed. | `internal/events` | `event_test.go` |
| Slow or large requests | Read-header, read, write and idle timeouts, 16 KiB header cap, 1 MiB body cap, 100 events per batch, 500 rows per query. | `cmd/api`, `internal/api` | `api_test.go` (413 and 400 cases) |
| No credential capture | Honeypots store the username and the password **length**, never the password. A real person who typed the wrong host would otherwise leak a real password. The login body is checked for attack patterns, but only the name of the matching rule is saved. | `internal/honeypot` | `http_test.go`, `ssh_test.go` |
| Canary passwords | The fake `/.env` is made up and its password opens nothing: every login is still rejected. Only the 8-character ID is logged. The signing key is `lab-data/canary.key` (`0600`). | `internal/honeypot/canary.go` | `canary_test.go`, `ssh_test.go`, `main_test.go` |
| Note for AI agents | The note in the fake `/.env` only asks for one request to the honeypot itself. It never tells a visitor to run a command, contact another host or change anything. | `internal/honeypot/canary.go` | `canary_test.go` |
| Rule files | At most 1 MiB and 500 rules, unknown fields and bad patterns stop the start. Patterns use RE2, whose match time grows linearly, so attacker text cannot stall a rule. | `internal/honeypot/classify.go` | `classify_test.go` |
| Honeypot resource limits | SSH: max 64 connections, 30 s per connection, 6 auth tries. HTTP: 8 KiB body and header caps, timeouts. Excess connections are dropped without events. | `internal/honeypot` | `ssh_test.go` |
| No execution | The SSH honeypot rejects every login, so no session or shell ever exists. The HTTP honeypot only reads and records. | `internal/honeypot` | `ssh_test.go` |
| Private event files | `lab-data/` is created `0700`, `events.jsonl` `0600`, and both are git-ignored. | `cmd/honeypot-agent` | `main_test.go` |
| Filesystem scope | The agent writes and watches only `LAB_DATA_DIR` (default `lab-data`, `/` and `.` refused). The watched folder is fixed to `LAB_DATA_DIR/watched` and is not configurable. Files are opened through `os.Root`, and symlinks are skipped, so nothing outside the folder is read. A scan stops at 10,000 files. | `internal/config`, `internal/detection` | `snapshot_test.go` (symlink to an outside secret is not read), `config_test.go` |
| Agent identity | Per-agent 256-bit random token, only its SHA-256 is stored, sent as `Authorization: Bearer`. Saved on the agent as `lab-data/agent-token` (`0600`). | `internal/api`, `internal/store`, `internal/shipper` | `api_test.go`, `store_test.go`, `main_test.go` |
| Least privilege keys | 3 keys: enroll (create a new agent only), agent (write own events only), admin (read, rotate). The honeypot never gets the admin key. The API refuses to start with a missing, short, placeholder, or shared admin/enroll token. Keys are compared in constant time. | `internal/config`, `internal/api` | `config_test.go`, `api_test.go` |
| No spoofing between agents | Each event's `agent_id` must equal the agent the token belongs to, and event IDs are unique per agent, so one agent cannot claim or block another agent's events. | `internal/api`, `internal/store` | `api_test.go` (spoofed agent_id rejected) |
| Server validates again | The API re-runs `Normalize()` and `Validate()` on every event, because a stolen agent token lets an attacker send anything. | `internal/api` | `api_test.go` (escape codes removed) |
| No secret leaks in errors | Database errors return `internal error` to the client and are logged on the server only. A bad `DATABASE_URL` is reported without echoing it, since it contains the password. | `internal/api`, `internal/store` | `api_test.go`, `store_test.go` |
| Probe scope | Targets are an explicit list of `ssh://` or `http://` host:port, at most 16, no ranges. IPs must be loopback (cloud metadata `169.254.169.254` and LAN IPs are refused). Host names must be in `PROBE_ALLOWED_HOSTS` and resolve only to loopback or private IPs; the checked IP is the one dialled, so DNS cannot swap it. One refused entry stops the whole run before any connection. | `internal/probe/target.go`, `cmd/security-probe` | `probe_test.go`, `main_test.go` (refused list makes zero connections) |
| Probe behaviour | One connection per target. SSH: read the banner, send nothing. HTTP: one `HEAD /` with a clear User-Agent. 3 s timeout, 256-byte banner cap. No logins, no payloads, no redirects followed. | `internal/probe/probe.go` | `probe_test.go` (request is exactly one HEAD) |
| Mock target | Only announces old versions; serves no files and speaks no SSH, so there is nothing to exploit. Loopback only. | `internal/mocktarget`, `internal/config` | `mocktarget_test.go` (`/etc/passwd` returns no file) |
| Intel files | Feed and KEV files are size-capped (32 MiB) and validated; a bad feed stops the probe. `make intel-update` downloads only from `https://www.cisa.gov` and refuses a file that is not the catalog. | `internal/intel`, `scripts/update-kev.sh` | `intel_test.go` |
| Heartbeats | Agent token only, so an agent can report health only for itself. Same validation as events: interval 5 s to 1 h, at most 16 parts with strict names, text cleaned and capped at 200 chars, unknown fields rejected. Only the latest heartbeat is kept. | `internal/fleet`, `internal/api` | `fleet_test.go`, `api_test.go` |
| Dashboard | Static page with no data; every request needs the admin token, which is kept in `sessionStorage` (this tab only, gone when it closes), never in the URL or `localStorage`. Strict CSP (`script-src 'self'`, no inline code, `frame-ancestors 'none'`), `Referrer-Policy: no-referrer`. All API values are inserted with `textContent`, never as HTML, because event text is attacker-controlled. Read-only: it calls GET endpoints only. The AI report runs only on click, so it never spends money by itself. | `internal/api/dashboard*` | `api_test.go` (headers, no inline script, no `innerHTML`) |
| Alert webhook | Off by default. https only, except on loopback; no redirects; 5 s timeout. The URL is a secret, so it never appears in logs or errors. The message holds the incident (title, addresses, times), never raw events, and `<`, `>`, `&` are escaped so attacker text cannot ping a Slack channel. | `internal/alert`, `internal/config` | `alert_test.go`, `config_test.go` |
| Incident status | Admin token only. Resolving changes one row; it touches no event and no machine. | `internal/api/incidents.go` | `incidents_test.go` |
| AI scope | Rules set severity, evidence and actions; the LLM only fills 2 text fields. It gets rule facts (not raw events) as JSON inside `<incident>` tags, has no tools, and must answer in a fixed JSON schema (unknown fields rejected, text cleaned and capped at 600 chars). Any failure falls back to rule text. Mock by default, so no data leaves the machine unless `LLM_PROVIDER=anthropic`. Report is admin-only. | `internal/analyzer`, `internal/api` | `analyzer_test.go` (injection attempt, no tools in request), `api_test.go` |

## Explicitly out of scope

- Internet-facing deployment of the honeypot.
- Scanning any system you do not own.
- Running exploits, brute-forcing credentials, or any destructive test.
- TLS between agent and API. The lab uses plain HTTP on loopback; production needs TLS or mTLS.
- Rate limiting and brute-force lockout on the API. Tokens are 256-bit random values, so guessing is not practical, but a production API still needs limits.
- Rotating or truncating `events.jsonl`. If the file shrinks, the shipper resends it from the start (harmless, but slow for large files).
- Proving a vulnerability. A banner match is a guess: distributions backport fixes without changing the version, and banners can lie. Findings carry a `confidence` field for this reason.
- Guaranteeing detection. Rules and AI both miss things and both raise false alarms.
