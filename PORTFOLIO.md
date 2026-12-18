# HoneyMind portfolio candidate

HoneyMind explores how an analyst can trace a simulated SSH or HTTP observation
to a technique candidate, review its uncertainty, and replay supported rules
offline. The current milestone is a development candidate, not an approved
public release.

```mermaid
flowchart LR
  SSH[Local SSH listener] --> Emulator[In-memory shell emulator]
  HTTP[Local HTTP listener] --> Web[Static web persona]
  Emulator --> Rules[Rule-based technique candidates]
  Web --> Rules
  Rules --> Storage[Minimized SQLite and JSONL]
  Demo[Synthetic incident generator] --> Bundle[Events and SHA-256 manifest]
  Bundle --> Timeline[Streamlit evidence timeline]
  Bundle --> Replay[Offline SSH rule replay]
  Emulator --> AI[Optional local Ollama text]
```

## Local synthetic demonstration

Use Python 3.13 and a fresh environment:

```
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m honeymind.demo synthetic-demo
.venv/bin/python -m honeymind.demo synthetic-demo --replay
.venv/bin/streamlit run timeline_dashboard.py --server.address 127.0.0.1
```

The demo refuses to overwrite an existing destination. It contains two SSH
observations, a possibly related HTTP path, an unrelated benign session, and
an insufficient-evidence case. A shared path and close timing are explicitly
labelled a hypothesis. Analyst rejection is session-local and not persisted.

## Evidence and limitations

Bundle verification supports SHA-256 and optional HMAC-SHA256. Hashes need a
trusted manifest; HMAC needs a protected key. Neither proves observations true.
Only SSH rules-v1 observations currently support replay. HTTP requests require
structured inputs that this demo does not export; replay reports that limit.
The timeline is a separate Streamlit entry point with read-only SQLite access.
Free-text redaction is incomplete by nature; review exports manually.

Existing held-out SSH results: 58 cases, precision 69.4%, recall 56.7%, F1
62.4%, 15 false-positive technique matches, 26 false-negative matches, exact
set match 44.8%, benign false alarms 1/10. These are project-labelled synthetic
cases, not independent traffic. No detector rules were tuned in this pass.

The container configuration drops capabilities, uses a non-root identity,
read-only application files, a writable evidence volume, an internal network,
resource limits, and host-loopback mappings. Local HTTP startup and clean
container shutdown were verified. Monitor disk use and errors; stop collectors before reviewing or
deleting expired evidence. Establish a retention period before collecting
anything beyond synthetic fixtures. Back up authorized evidence separately;
deletion of SQLite alone does not remove JSONL or reports.

## Publication drafts — use only after remaining release gates pass

GitHub description: Local SSH/HTTP honeypot exploring evidence timelines,
privacy minimization, integrity verification, and offline rule replay.

LinkedIn draft: I've been working on HoneyMind, a local SSH and HTTP honeypot.
My focus is making its findings inspectable: what was observed, which rule
matched, and what remains uncertain. The synthetic demo includes a possible
cross-service link and examples where the evidence is insufficient. Testing
also showed a useful gap between development and held-out detection results.
I'm documenting that gap alongside the implementation and its limitations.

## Remaining release gates

Broader privacy and load testing and remote CI execution remain outstanding.
MIT licensing was authorized for original contributions. Four inspected images
are included in docs/assets: three genuine synthetic application captures and
one clearly labelled architecture diagram. See VALIDATION.md for measured results.

## LinkedIn introduction

```text
I've been building HoneyMind as part of my cybersecurity portfolio.

I wanted to go beyond collecting honeypot activity and make each finding easier to investigate: what happened, which rule matched, and what the evidence can actually support.

HoneyMind simulates SSH and HTTP services, maps observations to MITRE ATT&CK candidates, and brings them together in an incident timeline. It also includes privacy controls, evidence integrity checks, and offline replay for supported classifications.

The screenshots use synthetic data. The demo shows a possible cross-service relationship, an unrelated session, and a case where there isn't enough evidence to draw a conclusion.

One useful lesson was the gap between development and held-out results. The existing 58-case held-out SSH set scored 62.4% F1. That is a reminder to inspect false positives and missed techniques instead of treating a rule match as proof.

This is a local learning and portfolio project. HTTP replay, independent real-world validation, and production deployment need more work.

GitHub: [add the repository URL after publishing]

#Cybersecurity #Python #Honeypot #SecurityEngineering
```

Upload order: 01-honeymind-overview.png, 02-honeymind-incident-timeline.png,
03-honeymind-evidence-review.png, then optionally 04-honeymind-architecture.png.

## GitHub preparation

Suggested repository: HoneyMind. Description: An evidence-focused SSH and HTTP
honeypot with incident timelines, MITRE ATT&CK mapping, privacy controls and
offline replay.

Topics: cybersecurity, honeypot, ssh, http, threat-intelligence, mitre-attack,
python, streamlit, defensive-security, security-engineering.

Run inside this release directory only, after reviewing the files. A parent
repository exists on the development machine; do not commit from that parent.

```sh
git init -b main .
git add .
git status --short
git diff --cached --stat
git diff --cached --check
git diff --cached
# Only after reviewing the staged files:
git commit -m "Initial HoneyMind portfolio release"
git remote add origin https://github.com/YOUR_USERNAME/HoneyMind.git
# Verify the destination and visibility before pushing:
git remote -v
git push -u origin main
```

Create an empty GitHub repository without an automatically generated README
or license first. No remote URL or visibility was selected by this task.
