<p align="center">
  <img src="docs/assets/honeymind-banner.svg" alt="HoneyMind logo and evidence-focused honeypot banner" width="900">
</p>

<p align="center">
  <a href="https://github.com/Uzumaki-MK4/HoneyMind/actions/workflows/ci.yml"><img src="https://github.com/Uzumaki-MK4/HoneyMind/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white" alt="Python 3.11, 3.12 and 3.13">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-0D9488" alt="MIT license"></a>
</p>

HoneyMind is a local SSH and HTTP honeypot for investigating observations through evidence timelines, MITRE ATT&CK technique candidates and supported offline replay.

[Logo mark](docs/assets/honeymind-logo.png) · [Social preview](docs/assets/honeymind-social-preview.png)

## Why HoneyMind

A technique label is only useful when an analyst can inspect the observation behind it. HoneyMind connects simulated activity to evidence references, chronological timelines and uncertainty labels.

- Simulated Linux shell and web persona with optional local Ollama responses.
- Read-only SQLite investigation and synthetic evidence bundle review.
- SHA-256 integrity checks and optional HMAC authentication.
- Minimized persistence, sanitized exports and explicit replay limitations.

```mermaid
flowchart LR
  SSH[Loopback SSH] --> Shell[In-memory simulated shell]
  HTTP[Loopback HTTP] --> Web[Static web persona]
  Shell --> Rules[Technique candidates]
  Web --> Rules
  Rules --> DB[Minimized SQLite and JSONL]
  DB --> Timeline[Read-only timeline adapter]
  Demo[Synthetic incident] --> Bundle[Events and integrity manifest]
  Bundle --> Timeline
  Timeline --> Review[Evidence review and sanitized export]
  Bundle --> Replay[Offline SSH rule replay]
```

## Screenshots

These are actual localhost application captures using synthetic activity only.
Profile labels and risk scores are uncalibrated heuristics, not verified intent.

![Synthetic overview showing four sessions and five observations](docs/assets/01-honeymind-overview.png)
![SSH and HTTP timeline with technique candidates, evidence references, and a correlation hypothesis](docs/assets/02-honeymind-incident-timeline.png)
![Evidence review with sanitized export and supported offline replay output](docs/assets/03-honeymind-evidence-review.png)

The following is a custom implementation diagram, not an application screenshot.

![Architecture diagram showing local inputs, stored observations, and analyst review](docs/assets/04-honeymind-architecture.png)

## Install and demonstrate

Python 3.13 was tested locally. GitHub Actions also passed on Python 3.11, 3.12 and 3.13 for the initial release.

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m honeymind.demo synthetic-demo
.venv/bin/python -m honeymind.demo synthetic-demo --replay
.venv/bin/streamlit run timeline_dashboard.py --server.address 127.0.0.1
```

The demo refuses overwrite. It shows SSH/HTTP activity, a possible shared-path
relationship, an unrelated session, and insufficient evidence. Analyst choices
are session-local, not durable records. For live collection run
`.venv/bin/python main.py --no-llm` and select **Live SQLite (read-only)**.
`HONEYMIND_DATA_DIR` selects a dedicated data directory.
The separate overview dashboard is `.venv/bin/streamlit run dashboard.py
--server.address 127.0.0.1` and reads the same SQLite database. It displays an
empty state until data exists. The offline bundle demo does not populate SQLite.

Legacy rows lack classifier versions; exact replay is declined. HTTP replay
lacks structured inputs and is also explicitly unsupported. Source labels do
not authenticate provenance. No replay executes commands or issues requests.

## Security boundaries

Normal listeners bind to loopback. Non-loopback binding requires explicit
opt-in. Passwords are redacted; HTTP bodies/header values and command output
previews are omitted. Common secret fields are redacted, but arbitrary text
can still contain secrets. Review exports manually. Existing private databases
are not silently migrated. Forwarded addresses require an explicitly trusted
proxy. NAT/proxies may combine unrelated activity; an IP does not identify a
person. Technique matches are heuristics, not proof of intent.

SHA-256 needs a trusted manifest. Supplying an HMAC key requires authentication
without silent downgrade. Neither proves observations truthful. Keep keys out
of releases. Live SQLite is unauthenticated; local logs are not tamper-proof.
Ollama is optional and local; model text is untrusted and bounded. No model is
downloaded automatically. Real-model integration needs separate verification.

## Evaluation

Existing hand-labelled project corpora, not independent real-world traffic:

| Partition | Cases | Precision | Recall | F1 | FP / FN |
|---|---:|---:|---:|---:|---:|
| Development SSH | 79 | 100% | 100% | 100% | 0 / 0 |
| Development HTTP | 36 | 100% | 100% | 100% | 0 / 0 |
| Held-out SSH | 58 | 69.4% | 56.7% | 62.4% | 15 / 26 |

SSH counts are technique matches. Held-out exact-set match: 44.8%; benign
false alarms: 1/10. No detector tuning occurred in this pass. Run evaluations
in a disposable copy because scripts write results. The response benchmark
measures local CPU time, excluding network/model latency. The legacy Cowrie
comparison is not independently validated and should not be a portfolio claim.

## Deployment and operations

Compose configures non-root execution, a read-only application filesystem,
dedicated data volume, dropped capabilities, no-new-privileges, resource limits,
an internal network, and host-loopback mappings. Image context is allowlisted.
Monitor disk use, errors, resource use and listener health. Establish retention
before collection. Stop collectors before evidence maintenance; expired data
may exist in SQLite, JSONL, reports, exports and backups. Do not expose a public
honeypot without a separate operational security review.

## Limitations and roadmap

Durable review records, structured HTTP replay, independent licensed data,
calibrated confidence, broader resource-exhaustion tests, and stronger runtime
isolation testing remain future work. See NOTICE.md before redistribution.
No production-readiness or reliable attacker-identification claim is made.

## Tests and packaging

```sh
.venv/bin/python -m pip install ruff==0.17.8 build
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
.venv/bin/python -m build
.venv/bin/python tools/build_release.py ../HoneyMind-export
```

The release builder refuses an existing destination and includes only approved
source, tests, documentation and image paths. It writes a ZIP and SHA-256 file.
The `.gitignore` protects local runtime output; it does not sanitize files
already tracked by Git. Inspect staged content before committing.

## Local container demo

```sh
docker compose build
docker compose up -d
curl http://127.0.0.1:8080/
docker compose stop -t 10
```

The named evidence volume survives shutdown. Avoid running this alongside
another local service using ports 2222 or 8080. No firewall changes are needed.

## License and attribution

Original contributions are MIT licensed, copyright 2026 Kathiya Mayurdhvajsinh.
See LICENSE and NOTICE.md. Dependencies retain their own licenses. Synthetic
persona credentials are fake fixtures and must never be reused as real secrets.
Independent real-world detection validation remains unverified.
