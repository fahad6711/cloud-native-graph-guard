# Testing Graph Guard

One command runs the whole process, locally and in CI (`.github/workflows/ci.yml`):

```bat
.venv\Scripts\python -m pip install -r requirements-dev.txt     :: once
.venv\Scripts\python tools\run_tests.py                         :: every stage
.venv\Scripts\python tools\run_tests.py --fast                  :: skip the network audit and live e2e
.venv\Scripts\python tools\run_tests.py --only lint,unit        :: some stages
```

Results land in `reports/tests/`: `summary.md`, JUnit XML per stage (for CI dashboards), `coverage.xml`
and an HTML coverage report in `htmlcov/`.

## Stages

Ordered cheapest first, so a broken build fails in seconds. *Gating* stages fail the build.

| Stage | Tool | Gate | What it catches |
|---|---|---|---|
| lint | ruff (pyflakes + pycodestyle errors + flake8-bugbear) | yes | undefined names, unused code, bug-prone patterns |
| security | bandit, medium+ severity | yes | injection, weak crypto, unsafe calls (SAST) |
| deps | pip-audit | advisory | known CVEs in installed packages (needs network) |
| types | mypy | advisory | type errors; the legacy code is untyped, so this reports, not blocks |
| unit | pytest + Hypothesis | yes | one module at a time, plus property-based tests of the parsers |
| integration | pytest `-m integration` | yes | modules through their real interfaces, in-process |
| e2e | pytest `-m e2e` | yes | real HTTP through the live crAPI + Envoy stack; skips itself if the stack is down |
| coverage | coverage.py, branch | **≥ 80 %** | untested code paths |

## The test pyramid

| Layer | Files | Tests | Runs in |
|---|---|---|---|
| Unit | `test_graphguard.py`, `test_phase2.py`, `test_realdata.py`, `test_shadow_ttl.py` | 52 | ~40 s |
| Property-based | `test_properties.py` (Hypothesis: 300 random inputs per property) | 8 | ~25 s |
| Integration | `test_integration.py` | 12 | ~45 s |
| End-to-end (live) | `test_e2e_crapi.py` | 2 | ~40 s |

**Unit** tests pin each component: policy, both GNNs, incidents, IP blocking, signed webhooks, Istio
export, storage, adapters, shadow mode, rule TTL, and the anomaly-scoring direction.

**Property-based** tests state invariants that must hold for *any* input: path templating is idempotent
and strips ids; the Envoy adapter and the collector never crash on malformed lines; JWT and cluster
parsing never raise; a signature verifies and any tamper fails; the gateway blocks exactly the listed IPs.

**Integration** tests run whole flows with no network:
- Real-log CLI: a crAPI-shaped Envoy log → `ingest` → `train --openapi` → `detect --labeled`. Asserts that
  every attack class is scored, the attacker is caught, **no legitimate user is given a rule** (on 3
  traffic seeds), and the shared IP is never blocked.
- Live loop: lateral movement is route-blocked with an expiry; in shadow mode nothing is applied.
- HTTP API endpoints; webhook over HTTP with signing, retry on 5xx, no retry on 4xx, async delivery,
  and the in-process fallback.
- `recalibrate` reproduces training's thresholds exactly.

**End-to-end** tests drive the real stack: a request through Envoy must produce a log line the adapter
turns into the right caller (from the JWT), endpoint template, status and label (a **telemetry
contract**). A real BOLA burst through the proxy must get the attacker's token blocked while two real
customers using the app at the same time get no rule. Run with the stack up:

```bat
docker compose -f deploy/crapi/docker-compose.yml up -d
.venv\Scripts\python tools\run_tests.py --only e2e
```

## Changing the detection model

A change to how anomalies are scored changes every number in WORKLOG.md, so it follows a protocol:

1. **A/B on held-out data.** `python -m graphguard.evaluate --only anomaly` (60 QuickCart windows never
   used in training) before and after, on the same trained weights, both recalibrated.
2. **Look below the headline.** Break recall down by node type; the stolen token itself matters more
   than a victim endpoint.
3. **Recalibrate every saved model** on its own calibration windows, without retraining:
   `python -m graphguard.analyze_logs recalibrate --db <db> --model <dir>` (robust `--trim` models must
   be retrained instead; the command refuses them).
4. **Re-run the real-data benchmarks** (crAPI, flaws.cloud) and update WORKLOG.md.
5. **Check the regression test fails on the old code** (mutation check), so it guards something real.

## Bugs this process found

| # | Found by | Bug | Fix |
|---|---|---|---|
| 1 | review of the crAPI run | the IP shared by idle legitimate users was blocked | spare known devices of other identities |
| 2 | integration test | customers who log off mid-window were blocked (a *drop* in activity scored as anomalous) | one-sided anomaly scoring |
| 3 | integration test | the reason shown for a block could be a harmless drop ("requests sent: 15, normal ≈ 31") | explanations rank only risk-raising deviations |
| 4 | live e2e test | customers with a short session were blocked ("different partners: 2, normal ≈ 7") | fewer partners counts only while at least as busy as expected (narrow + busy = enumeration) |
| 5 | property test | one malformed access-log line aborted the whole ingest | bad lines are skipped and counted as `dropped_malformed` |
| 6 | property test | the collector crashed on wrong-typed fields | type check, drop as malformed |
| 7 | mypy | `train` on an empty database died with an obscure `TypeError` | clear error message |
| 8 | applying fix 2 | recalibrating a robust (`--trim`) model silently produced bad thresholds | `recalibrate` refuses those models |
| 9 | bandit / ruff | SHA-1 flagged as security use; `raise` without `from`; dead code | `usedforsecurity=False`, chained exceptions, cleanup |

## Known gaps

- pip-audit cannot check `torch`: it is the CPU wheel from PyTorch's own index, not PyPI. (Its first
  run found `setuptools 78.1.0` with PYSEC-2025-49 and PYSEC-2026-3447; upgraded to 84.0.0 and pinned
  `>=83.0.0` in requirements-dev.txt. The audit is now clean.)
- mypy reports 73 errors in legacy untyped code (mostly missing annotations and dicts typed from their
  first value); triaged, only #7 was a real bug. It stays advisory until the code is annotated.
- `realattacks.py` (the Stratus replay evaluation) and the benchmark/demo scripts are exercised by
  their own CLI runs, not by unit tests (excluded from the coverage figure).
- The CloudTrail and generic adapters are not yet property-tested like the Envoy one.
- The crAPI model calibrates on a single baseline window (6 one-minute windows × ¼); a longer
  baseline run would make its thresholds steadier.
