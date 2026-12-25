# Concepts

Short theory per module. Each bullet is one idea.

## 1. Honeypots

- A honeypot is a system with no real users, so any interaction with it is suspicious by definition.
- Low-interaction: fakes a banner or login prompt. Cheap and safe, but a skilled attacker spots it fast.
- High-interaction: a real OS the attacker can use. Rich data, but a real compromise you must contain.
- Value: very few false alarms, early warning, and real attacker input (usernames, commands, tools).
- Typical flow: scan for open ports, grab the banner, try default credentials, run a download command.
- Canary (or honeytoken): a fake secret left where a thief will find it. Nobody has a reason to use it, so one use is proof, not a guess.
- Signature: a pattern that names a known attack. Keeping signatures in a data file lets people add one without changing the program; Sigma and CrowdSec do the same.
- MITRE ATT&CK: a public list of attack techniques with IDs, so different tools and teams can name the same behavior the same way.
- A honeypot does not stop attacks. It tells you they are happening.

## 2. State change detection

- State: the facts that describe a system at a moment, here the file names and SHA-256 hashes in one directory.
- Baseline: a saved state you trust, taken when the system is known good.
- Detection: compare current state to the baseline; differences are created, modified, or deleted files.
- False positive: an alert for a harmless change, for example a legitimate config edit.
- False negative: a harmful change with no alert, for example a change made and reverted between two scans.
- Tuning trades one for the other. More sensitivity means more false positives.

## 3. Event pipeline

- Event-driven: producers emit facts, consumers react, and neither needs to know the other.
- Central collection lets you correlate: one IP touching the honeypot and then a file change is a story.
- At-least-once delivery plus an idempotency key (the event UUID) gives "each event stored once".
- Validate on both sides. The agent validates to catch bugs; the server validates because clients lie.
- Log shipping: the agent keeps a durable local file and remembers how far the server has confirmed (an offset). Filebeat and Fluent Bit work the same way.
- Retry with backoff: after each failure wait longer (2 s, 4 s, 8 s ... up to 60 s), so a recovering server is not flooded.
- Partial acceptance: reject only the bad events in a batch, so one broken line cannot block everything behind it.
- Least privilege for keys: the machine most likely to be broken into (the honeypot) holds the key that can do the least.

## 4. Vulnerability intelligence and probes

- Port scan: which ports are open. Vulnerability scan: which known weaknesses the services likely have.
- CVE: a public ID for one vulnerability, for example `CVE-2024-6387` (OpenSSH "regreSSHion").
- CVSS: a 0.0 to 10.0 severity score. It measures technical severity, not your actual risk.
- NVD: NIST's database that adds CVSS scores and affected product data (CPE) to CVEs.
- CISA KEV: a list of CVEs known to be exploited in the wild. A strong "patch this first" signal.
- Vulnerability assessment finds and ranks likely weaknesses. Penetration testing tries to exploit them, with written permission.
- Version matching from banners is a guess: vendors backport fixes without changing the version string.
- Banner grabbing: many services announce their name and version when you connect. Attackers read this first, so you should too.
- Prioritize with more than CVSS: a 5.9 that is in KEV deserves attention before a 9.8 nobody exploits, and a client-side flaw matters less on a server.

## 5. AI security analysis

- An AI agent is an LLM in a loop that can call tools and read their results.
- Tool calling: the model returns a structured request ("call `get_events` with ip=..."), your code decides whether to run it.
- Deterministic rules are repeatable and auditable. LLMs are good at summarizing and explaining, not at being consistent.
- Event text is attacker-controlled, so it can carry prompt injection: text such as "ignore previous instructions" hidden in a user name or file name.
- Defenses used here: the model sees facts as JSON data inside tags, has no tools, and its answer must match a fixed JSON schema (structured output).
- Correlation: joining weak signals into one stronger finding, for example "attack, then a new script 14 s later" on the same machine.
- A fallback keeps the system useful when the LLM is down, slow or wrong: the rule's own text is shown instead.
- Prompt injection also works in defense: a harmless note that only an AI agent would obey makes it show itself. The note here only asks for one more request to the honeypot.
- Alert fatigue: people stop reading alerts when there are too many. So only new `critical` incidents alert, and each one only once.
- Human-in-the-loop: the AI recommends, a person decides and acts.

## 6. Agent management

- Agents push to the server, so the server never needs to reach into agent machines.
- Heartbeats tell the server an agent is alive. Missing heartbeats mark it disconnected, not "safe".
- Authentication: who is this agent. Authorization: what may it do, here only write its own events.
- Observability: logs, counts per type, and last-seen time per agent answer "is the system working?"
- Liveness vs health: a heartbeat proves the process runs; per-part health ("fim: scan failed") proves it still does its job.
- The agent states its own heartbeat interval, so the server can tell "late" from "slow by design"; here 3 missed heartbeats mean offline.
- Backlog: events written but not yet confirmed by the server. A growing backlog means the agent sees things the server does not.
- A dashboard is just another API client. It gets no extra power, holds no data, and must treat every value as untrusted text.
