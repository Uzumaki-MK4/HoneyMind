# Local validation record

## GitHub release refresh

Fresh Python 3.13 environment: 227 tests passed; Ruff 0.17.8 passed. New tests
verify ignore rules using temporary synthetic files and git check-ignore,
and rebuild twice from the public repository (README.md fallback fixed).
MIT was authorized with copyright 2026 Kathiya Mayurdhvajsinh. Screenshots
were captured using installed Chromium against localhost synthetic services,
then visually inspected. The architecture image is a labelled custom diagram.
The older screenshot/license blockers recorded below are superseded here.

Container rebuild and local no-LLM startup passed: UID 10001, read-only root,
ALL capabilities dropped, 512 MiB RAM, 1 CPU, 64 PID limit, internal network,
loopback mappings, HTTP 200, shutdown exit 0 and OOMKilled=false.

Evaluation rerun reproduced the metrics below without changing rules. Latest
99-command local benchmark: mean 0.033 ms, p50 0.017 ms, p95 0.127 ms. These
are CPU timings, not network throughput. Gitleaks and TruffleHog were not
available; checks use the release allowlist and bounded patterns, not a
comprehensive secret-scanner certification.

Dependency metadata review: Paramiko LGPL; Ollama and Plotly MIT; GeoIP2 and
Streamlit Apache 2.0; pandas BSD 3-Clause; pytest MIT; Waitress ZPL 2.1.
Flask and Jinja2 did not declare a simple License field in the installed
metadata; consult their distributed license files before redistributing
dependency code. The source ZIP vendors no dependency implementations.

Executed with Python 3.13.18 and Ruff 0.17.8. No commits or publication.
Original and previous development copies were preserved; edits were made in
a new engineering copy. No historical evaluation results were overwritten.

## Commands and outcomes

```
python -m pytest -q
ruff check .
python eval/evaluate.py --skip-llm
python eval/heldout_eval.py
uv build --python <fresh-python> --out-dir <temporary-output>
python -m honeymind.demo <new-demo-directory>
python -m honeymind.demo <new-demo-directory> --replay
```

225 tests passed (0.17 seconds working copy; 0.24 seconds extracted ZIP).
Ruff passed in both. Source distribution and wheel built; wheel installation
in a fresh environment and installed-package demo/replay succeeded. HTML
template was present in the wheel. Evaluation ran in a disposable copy.

Privacy regressions check a synthetic secret across SQLite bytes, JSONL,
HTTP persistence, HTML reports, timeline JSON exports, and bundles. Existing
model-failure tests check exception log redaction. These are representative
checks, not proof that every arbitrary free-text secret is removable. A
separate standalone JSON report API is not implemented; timeline exports are
the available JSON evidence output. Console/file log coverage is not exhaustive.

Integrity tests cover modified events, signature removal with required
authentication, empty manifests, invalid digests, unsupported schema/algorithm,
traversal, missing evidence, symlink evidence and wrong keys. Event validation
checks timestamps, protocol, references and nonfinite confidence. Oversized
inputs are bounded in code; adversarial coverage remains incomplete.

## Reproduced evaluation

| Partition | Cases | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Development SSH | 79 | 81 | 0 | 0 | 100% | 100% | 100% |
| Development HTTP | 36 | 26 | 0 | 0 | 100% | 100% | 100% |
| Held-out SSH | 58 | 34 | 15 | 26 | 69.4% | 56.7% | 62.4% |

Held-out exact technique-set match: 44.8%; benign alarms 1/10; development
SSH exact match 100%. Technique-match counts can exceed case counts. Labels
are existing project-authored fixtures, not independently collected traffic.
No rules were tuned against held-out cases. Per-category reporting remains
limited to existing script outputs; no external validation is claimed.

99-command local response-tier benchmark: mean 0.044 ms, median 0.020 ms,
p95 0.172 ms. This measures emulation CPU work, excluding network, artificial
response pacing, and inference. It is not a throughput or resource-load test.

## Runtime and release checks

Container build succeeded with an allowlisted context. Docker inspection
confirmed user 10001:10001, read-only root filesystem, ALL capabilities dropped,
512 MiB memory limit and host bindings 127.0.0.1 only. Internal HTTP returned
200 and effective UID was 10001. Stop completed with exit 0, OOMKilled=false.
Internal networking and other limits are configured; outbound penetration
testing and sustained concurrent-load testing were not performed. The test
container is stopped; its synthetic evidence volume is retained.

No-LLM container startup was verified. Ollama endpoint connection failed;
real-model smoke testing remains unavailable. No models were downloaded.
Mock tests cover unavailable service, timeout, invalid/oversized output and
interrupted streaming.

Source ZIP uses a file allowlist and checks private-path/private-key markers;
runtime data, caches, virtual environments and host keys are excluded. This
is a bounded release check, not an exhaustive secret-scanner certification.
Fake persona credentials remain intentionally synthetic fixtures. A fresh
extracted ZIP passed tests and lint. No third-party datasets were added.

Screenshot capture failed: Chrome was unavailable and the in-app browser
reported that its tab did not belong to the browser session. No screenshot
or custom mockup is presented as an actual dashboard capture.

## Publication decision

The code is a tested portfolio release candidate. Public licensing and source
ownership/provenance need owner confirmation (NOTICE.md). CI is provided but
not remotely executed; Python versions other than 3.13 are not locally tested.
Broader concurrency, exception, privacy and resource-limit tests remain work
for a stronger release. This is not a production deployment endorsement.
