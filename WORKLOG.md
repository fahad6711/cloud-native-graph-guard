# Graph Guard: 10-Day Work Log

Goal: finish the Phase 2 objectives from the presentation (`final .pptx`, slide 22) and test them.
Each day below has a **plan** and a **log**. The log records what was actually done, how it was
tested, and the results. Dates are the real dates the work was done.

| Day | Plan | Status |
|-----|------|--------|
| 1  | Gap analysis vs PPTX, work log, pluggable API inventory and policy (needed for real data) | ✅ done and tested |
| 2  | GNN attack-path model (SPGNN-API style): training data with multi-hop lateral chains | ✅ done and tested |
| 3  | Attack-path search driven by GNN probabilities, prediction of next hops, path evaluation | ✅ done and tested |
| 4  | Threat path analysis: compromised identities ↔ services ↔ permissions ↔ endpoints | ✅ done and tested |
| 5  | Webhook: dynamic IP blocking, token revocation, signed and retried delivery, Istio policy export | ✅ done and tested |
| 6  | Real-data adapters (AWS CloudTrail, Envoy/Istio access logs, CSV/JSONL) and `analyze_logs` CLI | ✅ done and tested |
| 7  | Database: SQLite telemetry store, Neo4j graph export | ✅ done and tested |
| 8  | Benchmark on a real cloud dataset (flaws.cloud CloudTrail, 1.23M unique events) | ✅ done and tested |
| 9  | Performance and scalability testing (latency, throughput, memory vs graph size) | ✅ done and tested |
| 10 | End-to-end validation, dashboard update, docs, full test run | ✅ done and tested |
| 11 | Real microservice app (OWASP crAPI + Envoy) with real attacks; shadow mode; self-healing rule TTL | ✅ done and tested |
| 12 | Industry-standard test process: static analysis, coverage gate, property-based, integration and live end-to-end tests, CI | ✅ done and tested |

---

## Gap analysis (start of Day 1)

| PPTX Phase 2 objective | Before | Issue |
|---|---|---|
| Attack-path calculation | Plain graph search (`networkx.all_simple_paths`) with a hand-made score | The GNN only gave node risks. It did not decide *which hops* an attacker takes, so it could not predict a path before it is used (the abstract and the base paper SPGNN-API say it should) |
| Threat path analysis | Paths only | No link between compromised identity, its permissions, the services and the endpoints it touched |
| Webhook integration | Token block, route block, endpoint block | No dynamic IP blocking; no delivery guarantees or signing; no output a real gateway can use |
| Automated mitigation | Rate limit, re-auth, block | OK |
| Real-time detection | Live loop on simulated traffic | Could not read real logs |
| Performance testing | None | |
| Scalability testing | None | |
| End-to-end validation | Demo and 14 tests on simulated data | |

---

## Day 1: 2026-10-17. Gap analysis, work log, pluggable policy

**Done**
- Wrote the gap analysis above and this log.
- Downloaded the benchmark dataset: flaws.cloud AWS CloudTrail logs (Summit Route), 252 MB,
  20 files × 100k records, Feb 2017 to 2020. It contains real attacker traffic using publicly leaked
  keys. Sample file: 58% IAMUser, 19% AssumedRole, 15% AWSService, 8% Root; 7.3% `AccessDenied`.
- New `graphguard/policy.py` (`SecurityPolicy`). The API inventory and least-privilege rules are no
  longer hardcoded to QuickCart. They can come from:
  - `SecurityPolicy.quickcart()`: the example app.
  - `from_file()`: a JSON/YAML file written by a team.
  - `from_openapi()`: documented endpoints read from an OpenAPI spec.
  - `infer(events)`: learned from a benign baseline (each identity may do what it did).
- `graph_builder`, `threats` and `pipeline` take a policy. `allowed` (permission) edges now exist for
  every identity, tokens included, not only services; Day 3's path search needs these.
- The collector now accepts pre-templated records from adapters (`template`, `object_id`) and keeps
  `known_ips` per identity, from IAM login records or a trusted baseline. Day 5's IP blocking needs these.

**Tested**: the existing 14 tests pass after the refactor.

---

## Day 2: 2026-10-17. GNN attack-path model

**The issue with the old attack paths:** they came from `networkx.all_simple_paths` plus a hand-made
score (0.6 × max edge risk + 0.4 × mean node risk). The GNN only supplied node risks; it never decided
which hop an attacker takes next. So the system could list paths that already happened, but could not
*predict* a path before it is exploited, which the abstract and SPGNN-API promise.

**Done**
- Simulator: new attack **D, multi-hop lateral movement** (5 chains). Stage 1: the entry service
  exploits an endpoint of a pivot service. Stage 2: the pivot (now compromised) calls things it may
  not call, and abuses things it may call. Stage-1-only windows carry the *future* pivot as ground
  truth (`sim.truth`), so the model can learn to predict.
- `graphguard/scenarios.py`: labelled window generator with a weighted attack mix (benign, A, B, C,
  D stage 1, D stage 2, combinations).
- `graphguard/attack_paths.py`: **AttackPathNet**, a 2-layer GraphSAGE over *all* edge types
  (calls, allowed permissions, served_by, owns) plus an edge MLP giving P(edge on the attacker's path).
  Inputs are z-scored behaviour, node type, anomaly risk and structural flags. It uses no service
  names, so it transfers to other environments (as SPGNN-API argues; tested on CloudTrail on Day 8).
  Labels: attack calls; `served_by` pivots (the attacker takes over that service); permissions of
  identities the attacker controls now or next.
- Trained on 300 labelled windows (5.7 min on CPU). The first run's loss rose late (0.03 → 0.12),
  so I added cosine LR decay and gradient clipping. The final loss is 0.001.

## Day 3: 2026-10-17. GNN-driven path search and evaluation

**Done**
- `find_paths`: every candidate hop costs −log p (GNN probability). Dijkstra runs from each
  high-risk identity to every sensitive endpoint and to every *predicted service takeover*.
  Path probability = risk(source) × Π hop probabilities. Each hop is marked *observed*,
  *predicted* (p ≥ 0.5, not seen yet) or *possible*.
- `predicted_next_hops`: hops the model expects next ("attacker likely takes over order service").
- Fixed a bug found while editing: an early version dropped endpoint paths whenever the owning
  service was also a takeover target.
- `python -m graphguard.evaluate --only paths`: held-out windows (different seed).

**Tested** (120 fresh windows, 11,200 candidate hops, 295 on attacker paths)

| | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| Old heuristic (follow edges of risky nodes) | 0.940 | 0.268 | 0.736 | 0.393 | 0.849 |
| **Attack-path GNN** | **0.999** | **0.990** | **0.966** | **0.978** | **1.000** |

- Predicting hops **not yet taken** (75 true future hops): GNN precision 0.985, recall 0.893.
  Heuristic: precision 0.082, recall 0.613.
- Stage-1 lateral chains where the GNN puts the future pivot in its top paths: **86%** (24 of 28).
  Before the takeover-target fix it was 39%.
- Caveat: these are simulated attacks. Real-data transfer is tested on Day 8.

---

## Day 4: 2026-10-17. Threat path analysis (PPTX: identities ↔ services ↔ permissions ↔ endpoints)

**Done**
- `graphguard/incidents.py`: each suspicious identity that *acts* (makes calls) becomes an
  **incident** joining:
  - owner (IAM)
  - permissions (policy)
  - endpoints actually used, with call counts, authorized or not, sensitive or not
  - services touched
  - **unused permissions** (over-privilege → least-privilege advice)
  - **blast radius** (sensitive targets reachable now or via GNN-predicted paths)
  - its GNN attack paths and predicted next hops
  - related alerts and mitigations taken
  - recommendations (revoke and re-verify, deny routes, rotate credentials, isolate a predicted pivot)
- The demo now prints incidents. On the 03:00 QuickCart scenario it shows 4 actors: Riya's stolen
  token (BOLA, 450 calls, 6 of 7 permissions unused), Mallory (3 unauthorized undocumented calls),
  Cart (exploited `POST /orders`; the model predicts *order service will be taken over*, p=0.97) and
  Product (`POST /pay`, `GET /orders/{id}` unauthorized).

**Issues found and fixed**
- Victim services that only *received* odd traffic were listed as incidents with "0 calls". Now only
  identities that make calls are incidents; victims stay alerts.
- A takeover predicted from Cart's exploit was attached to Mallory's incident (loose label matching).
  Next hops now carry node ids and are linked only to the identity that triggered them.
- Blast radius listed one endpoint twice under two labels; it now uses one label format.

## Day 5: 2026-10-17. Webhook integration: IP blocking, token revocation, signing, Istio

**Done**
- **Dynamic IP blocking** (`zero_trust._ip_blocks`): when a token is judged compromised, block the IPs
  it was used from that are *not* the owner's known devices (IAM login history) and that no healthy
  identity shares. The attacker's IP is blocked; Riya's home IP never is.
- Gateway: `block_ip` action; every check also looks at the source IP. Rules are indexed by what they
  match, so a check is O(1) instead of scanning every rule (measured on Day 9).
- **Hardened webhook**: HMAC-SHA256 signature over `timestamp.body`, a 5-minute replay window, a
  delivery id header, retries with exponential backoff on network errors or 5xx, an in-process
  fallback, and a delivery log with latency. The receiver (`POST /gateway/rules`) rejects unsigned or
  forged calls with 401.
- **Istio export** (`graphguard/istio.py`, `GET /gateway/istio`): rules become
  `AuthorizationPolicy` DENY manifests (IP blocks → `remoteIpBlocks`, revoked tokens →
  `request.auth.claims[jti]`, route blocks → source service account, endpoint blocks → path/method)
  that a real mesh can `kubectl apply`.
- Live server: attack **D** button (stage 1 exploit, then stage 2 pivot after 8 ticks), incidents
  and predicted next hops in `/api/state`, signed webhooks by default.

**Tested**: signature tests (good, wrong secret, tampered body, replayed timestamp); IP blocking;
in-process fallback when the gateway URL is down; Istio manifest shape.

## Day 6: 2026-10-17. Real-data adapters

**Done**
- `graphguard/adapters.py`:
  - **AWS CloudTrail** (`.json`/`.json.gz`): eventSource → service, eventName → `METHOD /Name`,
    request parameters → object id, accessKeyId → token, userIdentity → user / role / AWS service,
    errorCode → 403 / 404 / 429 / 400.
  - **Envoy/Istio JSON access logs**: mTLS SPIFFE identity → service principal, upstream cluster →
    service.
  - **Generic CSV/JSONL** with a column mapping.
- `python -m graphguard.analyze_logs ingest | train | detect`: real logs → SQLite → least privilege
  and known IPs learned from a baseline period (no labels) → anomaly GNN trained and calibrated on the
  baseline → every later window analysed (alerts, incidents, transferred path GNN, decisions,
  latency) → `summary.json` and `summary.md`. `--inject N` adds known attack patterns into real
  windows to measure precision and recall on real background traffic.
- `PolicyBuilder` learns the policy in a stream, for baselines too large for memory.

**Issue found and fixed**: the first ingest kept only 1.08M events. CloudTrail legitimately logs
identical-looking calls in the same second, and the collector's content-based dedupe dropped them.
Records now carry `event_id` (CloudTrail `eventID`, Envoy `request_id`), and dedupe uses it.
Re-ingest: **1,225,784 unique events**. The 1.94M raw records contain each event about twice (verified:
one file has 100,000 records and 50,006 distinct eventIDs).

## Day 7: 2026-10-17. Database

**Done**
- `graphguard/storage.py`, **SQLite `TelemetryStore`** (no server needed): `events`, `identities`,
  `known_ips`, `decisions`, `reports` tables; indexed on time and principal; WAL mode; streams
  fixed-size windows over millions of rows in one ordered scan.
- Live server persists telemetry and decisions when `GG_DB_PATH` is set.
- **Neo4j**: `export_cypher` (script for `cypher-shell` / Browser), `export_neo4j_csv` (bulk
  `neo4j-admin import`), `push_neo4j` (straight into a running server with the `neo4j` driver).
- **Ghost nodes**: a service's permitted endpoints are now in the graph even when idle in the window,
  so the path GNN can predict "compromised Order → `POST /pay`" when nobody happened to pay in that
  window. The anomaly GNN ignores them (no traffic to judge). The path model was retrained for this.

**Issues found and fixed**: `iter_windows` dropped the very last event (+1 µs end bound against
millisecond timestamps). Permission ghosts were first added only for services that had *made* calls,
missing the pivot, which so far had only *received* the exploit.

**Path model retrained with ghost nodes** (more candidate hops, harder task), on held-out windows:
hop F1 **0.968** (old heuristic 0.396); hops not yet taken precision 0.959, recall 0.833; pivot
in the top paths for 79% of stage-1 chains (86% before ghosts, measured on a smaller candidate set).

**Tested**: 15 new tests (`tests/test_phase2.py`) covering policy (file, OpenAPI, inferred),
attack D truth, path GNN scoring and save/load, incidents, IP blocking, gateway index, webhook
signing and fallback, Istio, storage windows and identities, Neo4j exports, and all three adapters.
**29/29 tests pass.**

---

## Day 8: 2026-10-17. Benchmark on a real cloud dataset (flaws.cloud AWS CloudTrail)

**Setup**: 1,225,784 unique CloudTrail events, Feb 2017 to Oct 2020, 6-hour windows. The first 30% of
the timeline (until 2018-03-19, 1,565 windows) is the baseline: least privilege learned per identity
(21 identities, 317 API endpoints), known IPs per identity, and the anomaly GNN trained on 150
windows and calibrated on 50 (4 min). The attack-path GNN is the one trained on QuickCart,
**transferred without retraining**. The remaining **3,681 windows (1,133,968 events)** were analysed.
No labels exist for this data, so `--inject 60` adds known attacks to real windows for measurement:
I1 a user key harvesting objects from a new IP, I2 a workload role creating keys and attaching
policies, I3 a never-seen API (`secretsmanager:GetSecretValue`) answering successfully.

**Results** (`reports/flaws/summary.md`)

| Detector | Accuracy | Precision | Recall | F1 | ROC-AUC | Attacker identity caught |
|---|---|---|---|---|---|---|
| z-score baseline | 0.646 | 0.947 | 0.065 | 0.121 | 0.635 | 0.07 |
| GNN only | 0.644 | 0.788 | 0.074 | 0.135 | 0.761 | 0.09 |
| **Graph Guard** | **0.764** | 0.866 | **0.441** | **0.584** | **0.832** | **0.97** |

- **97% of the 118 injected attacker identities were caught.** Overall node recall is lower (0.44)
  because the labelling counts every *victim* endpoint and service whose traffic the injection
  dominates; in sparse 6-hour windows (median about 25 events) that is hundreds of nodes. By node
  type: tokens 0.89, services 0.44, endpoints 0.39.
- Performance: **3,317 events/s**; analysis per window p50 55 ms, p95 197 ms, p99 532 ms.
- **Real findings, not injected**: the most-flagged identities are exactly the credentials that
  flaws.cloud leaks to its players:
  - the `flaws` EC2 instance role, whose keys players steal from the metadata service; it got 747
    unique route blocks for account-wide enumeration such as `DescribeSecurityGroups`,
    `DescribeVpcs`, `GetAccountPasswordPolicy`;
  - the `backup` user key (104 rules; for example a first-ever `GetPasswordData`);
  - the `Level6` user key (72 rules);
  - root creating and deleting virtual MFA devices at night.
  The only clear false positive is `SummitRouteAudit` (65 rules), the dataset author's own audit tool.

**Issues found and fixed**
1. Novelty was judged against the 150 *sampled* training windows, so endpoints an identity *had*
   used in the baseline were reported as "never seen". With a learned policy, novelty now means
   "this identity never made this call during the whole baseline".
2. Too many automatic blocks (5,440 route blocks, 4,164 endpoint blocks) in the first run. A
   *learned* policy is evidence, not a rule written by the team, and some callers are AWS's own
   services. Declared policies (QuickCart) still enforce at once. With a learned policy, routes are
   blocked only at GNN risk ≥ 0.75, and new APIs are alerted for review instead of switched off.
   Endpoint blocks went to 0. Route blocks stayed high (5,361 per window, **812 unique**) because 99%
   are the stolen `flaws` role, a true attacker, re-decided every window.
3. Added unique-rule counts and attacker-identity recall to the summary.

**Honest limitation**: on this data the anomaly GNN *alone* is weak (recall 0.07). The "benign"
baseline year is itself full of CTF attackers, which inflates the calibration thresholds (token
p99 error 2.27 here vs 0.64 on QuickCart). The structural evidence (learned least privilege, novel
edges, known IPs) carries the detection. A cleaner baseline would help the GNN; flaws.cloud has none.

---

## Day 9: 2026-10-17. Performance and scalability testing

`python -m graphguard.benchmark` → `reports/benchmark.md`. Machine: Intel 16-core laptop CPU,
15.6 GB RAM, CPU only, Python 3.14.

**Scaling with users** (QuickCart, one 10-minute window, attacks A + C + D active)

| Users | Events | Nodes | Edges | Full analysis | Peak memory |
|---|---|---|---|---|---|
| 40 | 601 | 51 | 160 | 69 ms | 0.4 MB |
| 200 | 1,546 | 209 | 797 | 119 ms | 1.5 MB |
| 1,000 | 6,277 | 963 | 3,815 | 721 ms | 7.4 MB |
| 3,000 | 18,583 | 2,943 | 11,734 | 1,545 ms | 19.5 MB |

**Scaling with services** (synthetic meshes: random service dependency graphs, 400 users)

| Services | Events | Nodes | Edges | Full analysis | Peak memory |
|---|---|---|---|---|---|
| 10 | 8,316 | 810 | 2,010 | 568 ms | 5.7 MB |
| 50 | 23,559 | 895 | 8,527 | 1,493 ms | 13.6 MB |
| 200 | 23,359 | 1,198 | 32,917 | 2,410 ms | 36.1 MB |
| 500 | 21,471 | 1,680 | 81,547 | 3,822 ms | 68.8 MB |

Cost grows roughly linearly with edges. Even the largest case analyses a 10-minute window in under 4 s,
about 150 times faster than real time. The stage split is in `reports/benchmark.md`. At 500 services
the path GNN (1.1 s) and the path search (0.7 s) dominate, because the policy adds about 80k
permission edges.

**Gateway**: about **278,000 checks/s (3.6 µs each), flat from 10 to 10,000 active rules**, thanks to
the Day 5 indexing; the old linear scan would grow with every rule.

**Signed webhook over real HTTP**: 200 deliveries, p50 2.4 ms, p95 3.1 ms, about 330/s, all
applied; a forged signature is refused with **HTTP 401**.

**End-to-end detection delay on the live loop** (3 runs each, all blocked):

| Attack | Blocked | Median delay (traffic time) | Compute |
|---|---|---|---|
| A stolen token (BOLA) | 3/3 | 120 s | 194 ms |
| B shadow API | 3/3 | 80 s | 116 ms |
| C lateral movement | 3/3 | 40 s | 71 ms |
| D multi-hop | 3/3 | 40 s | 67 ms |

The delay is set by policy, not compute. Analysis runs every 40 s of traffic. Least-privilege
violations (C, D) are blocked at the first analysis. Behavioural verdicts (A) must repeat 3 times in a
row to avoid false blocks. Compute per attack is under 0.2 s.

**Issues found and fixed in the benchmark itself**
1. The first webhook run reported HTTP 422 for every delivery. The test receiver's `Request` type
   could not be resolved (`from __future__ import annotations` with a function-local import), so
   FastAPI treated it as a query parameter. The imports moved to module level, and the benchmark now
   fails loudly if not all deliveries are applied.
2. "Full analysis" was first timed under `tracemalloc`, which inflated it 2–4× (5.2 s vs 1.5 s at
   3,000 users; confirmed with cProfile). Memory is now measured in a separate, untimed pass.
3. `--only` overwrote earlier suites in the report; it now merges.

---

## Day 10: 2026-10-17. End-to-end validation, dashboard, docs

**Done**
- Dashboard:
  - attack **D** button;
  - **Incidents** panel (identity · permissions · endpoints · services, blast radius, recommendations);
  - attack paths with GNN probabilities and a **PREDICTED** tag;
  - predicted hops drawn as dashed cyan edges on the graph;
  - idle permission targets dimmed;
  - analysis and webhook latency in the header.
- README rewritten for Phase 2: commands, the four attacks, an architecture → code table, both GNNs,
  and the server endpoints.

**End-to-end validation on the live server (signed webhooks over HTTP)**
- Normal traffic only: 0 alerts, 0 rules.
- Attack A: stolen token blocked, owner re-authenticated, **attacker IP blocked**.
- Attack D at stage 1, before the Order service has acted: the dashboard shows the predicted path
  "product service → GET /orders/{id} → **order service**" (p=0.90) and the incident advice
  "isolate order service now; the model expects the attacker to take it over (p=0.95)". The
  `block_route` rule was already applied by webhook.
- An unsigned call to `POST /gateway/rules` is refused with **401**.
- Terminal demo: attacker by stolen token → 403 (IP blocked); attacker IP with another token → 403;
  shadow export API → 403; hacked Product → `/pay` → 403; legitimate Order → `/pay` → **200**;
  Riya re-authenticated with a fresh token → 200.

**Tests: 29/29 pass.**

---

## Extra round: 2026-10-17. Better training data for the GNNs (real attack techniques)

**Why**: the attack-path GNN had been trained only on simulated QuickCart attacks, and on flaws.cloud
the anomaly GNN alone was weak because its baseline year is full of attackers.

**Downloaded** (approved; public, about 4.3 MB):
- **Stratus Red Team detonation logs** (DataDog, Apache-2.0): real CloudTrail logs recorded while
  running each AWS attack technique. 46 technique pages; **35 contain logs**, covering 10 MITRE tactics
  (persistence 10, defense-evasion 6, credential-access 5, execution 4, exfiltration 4,
  lateral-movement 2, discovery, impact, initial-access, privilege-escalation). Many are single-call
  stealth moves (`CreateAccessKey`, `StopLogging`, `UpdateAssumeRolePolicy`), which are hard cases.
- **Invictus IR Sigma-AWS CloudTrail**: 55 files, 2,900 events from one lab account in 55 minutes;
  1,146 carry the `stratus-red-team` user agent (a natural label). Downloaded and parsed; **not yet
  used** in an evaluation (it has no clean baseline period, see open items).

**Done**
- `adapters.stratus_techniques()` parses the logs. `cloudtrail_convert()` converts in-memory records.
- `graphguard/realattacks.py` replays a real technique into a real flaws.cloud window, keeping its
  exact API sequence, error codes and relative timing. Two modes: **stolen** (credentials of an
  identity active in that window) and **new** (a never-seen identity). Techniques are split by name
  into a TRAIN half (18) and a TEST half (17). Fine-tuning uses TRAIN techniques in baseline-period
  windows; evaluation uses TEST techniques in later windows. **Every number below is on unseen
  techniques, unseen time and unseen traffic.**
- **Attack-path GNN fine-tuned on real attacks**: starts from the QuickCart weights, then trains on
  300 real windows with replayed TRAIN techniques plus 150 QuickCart windows, so the simulated
  multi-hop knowledge is kept.
- **Robust (self-cleaning) training** for polluted baselines (`analyze_logs train --trim 0.1`):
  round 1 trains normally; the 10% least-explainable baseline nodes per type (293 nodes) are marked as
  suspects; round 2 excludes them from feature statistics, loss and calibration.
- **Provider-managed identities**: learned from the data (CloudTrail sources `*.amazonaws.com` /
  `AWS Internal`; found `ec2`, `lambda`, `config`, `config-role-us-west-2`, `Cloudsploit`,
  `SecurityMonkey`). Still scored and shown, but never alerted on, blocked, or treated as path
  sources, because a customer cannot block the cloud provider's own services.
- **First-seen identities**: with a learned policy, an identity absent from the whole baseline makes
  "new" calls (structural evidence).
- Path targets now also include every call the path GNN attributes to the attacker (p ≥ 0.5), not
  only keyword-matched "sensitive" APIs.

**Results** (240 real windows, 17 unseen TEST techniques, half stolen and half new identities,
`reports/real_attacks/`)

| | Plain model | Robust model (trim 0.1) |
|---|---|---|
| Attackers caught, Graph Guard | **97.6%** (stolen 94.6%, new 100%) | 97.2% |
| Attackers caught, GNN alone | 8.0% | **15.6%** |
| Attackers caught, z-score baseline | 1.4% | 1.9% |
| Windows where an identity *not known to be compromised* also alarms | **14.6%** | 18.4% |

| Attack-path GNN on unseen real techniques | F1 | ROC-AUC | Top path starts at the attacker |
|---|---|---|---|
| Trained on QuickCart only (transfer) | 0.217 | 0.833 | 39% |
| **Fine-tuned on real TRAIN techniques** | **0.880** | **0.993** | **54%** |

- Fine-tuning on real attack data is the clear win: hop F1 **0.22 → 0.88** on techniques it never saw.
- Robust training doubles what the GNN catches *by itself* (8% → 16%) but does not improve the full
  system and raises false alarms slightly, so the plain model stays the default.
- The QuickCart path benchmark is unchanged after these changes (hop F1 0.968), so there is no
  regression.
- Full flaws.cloud run with the fine-tuned path model: 97% of injected attackers caught, 2,558
  events/s; "abnormal service behaviour" alerts went from 340 to 155 once AWS's own services are
  recognised. "Lateral movement" alerts rose from 68 to 385, because roles first seen after the
  baseline are now treated as new identities. That is a deliberate Zero-Trust trade-off.

**Issues found and fixed**
1. 29% of evaluation windows had an alarm on another identity. Diagnosis: 41% of those alarms were
   flaws.cloud's *real* attackers (`Level6`, `backup`, the `flaws` role, which the challenge leaks on
   purpose) and about 60 were AWS's own services. Fixed with provider-managed identities. Real
   attackers are now reported separately: "not known compromised" alarms are at 14.6%.
2. "Top path starts at the attacker" was 30%: managed services were path sources, and paths only
   targeted keyword-matched sensitive APIs. Both fixed (54%).
3. A training window with no traffic at all crashed training (empty graph); empty windows are now
   skipped.
4. `detect` always used the QuickCart path model; it now uses the model directory's fine-tuned one.

**Tested**: 6 new tests (`tests/test_realdata.py`): Stratus parsing and the disjoint split, replay in
both modes, managed identities never blocked, robust training cleans up its suspect flags, fine-tune
starts from the given weights, real path labels. **35/35 tests pass.**

**Open items**
- The remaining 46% of real attacks where the top path is not the attacker are mostly single-call
  techniques (one `CreateAccessKey`), which give the path GNN little to go on.
- Invictus logs: one lab account with no benign period, so a fair baseline cannot be learned from
  them. Next step: use them as a cross-account test with a policy learned from another account.

---

## Day 11: 2026-10-17. Real microservice app with real attacks (OWASP crAPI behind Envoy)

**Why**: every result so far was on the QuickCart *simulator* or on AWS CloudTrail (IAM control-plane
logs). The missing real-world piece was an actual microservice app with real HTTP traffic through a
service-mesh proxy — the north-star use case in the report. This day runs Graph Guard end to end on
[OWASP crAPI](https://github.com/OWASP/crAPI) (a deliberately vulnerable car-dealership app, Apache-2.0)
fronted by **Envoy**, with real attacks, no simulator.

**Setup** (`deploy/crapi/`, one compose command)
- `docker compose -f deploy/crapi/docker-compose.yml up -d` runs crAPI (identity + community + workshop
  + web, with Postgres / Mongo / MailHog) behind an **Envoy** proxy on `:8080`. The chatbot, chromadb
  and the standalone gateway from upstream crAPI are left out (need an OpenAI key, large images; no
  challenge here uses them). Envoy writes one JSON access-log line per request to
  `deploy/crapi/logs/access.log` (start_time, method, path, response_code, duration, upstream_cluster,
  downstream_remote_address, x_forwarded_for, request_id, the Authorization header, and an `x_attack`
  label header).
- `adapters.envoy_records` now (a) is robust to Envoy's `-`/`null` for absent headers, (b) decodes the
  JWT **without verifying it** to use its `sub` (the user's email) as the principal — so each crAPI user
  is its own identity instead of everything collapsing to one — and (c) carries the `x_attack` header
  through as the event's ground-truth label.
- `deploy/crapi/traffic.py` signs up 5 users, onboards each one's car by reading the VIN + pincode crAPI
  emails them (parsed out of MailHog's API — the mail is HTML with quoted-printable soft breaks), then
  loops through real customer activity (dashboard, own vehicle location, community posts, shop). No
  attack header: clean baseline ground truth.
- `deploy/crapi/attack.py` reproduces crAPI's documented challenges as real HTTP, every request tagged
  `X-GG-Attack`:
  - **exposure** (API3 Excessive Data Exposure): `GET /community/.../posts/recent` returns every
    poster's email **and vehicle id** — the attacker harvests that PII.
  - **bola** (API1 Broken Object Level Authorization): with the leaked vehicle ids, the attacker reads
    *other users'* vehicle locations (`GET /identity/.../vehicle/{id}/location`, 40/40) and walks
    mechanic-report ids that aren't his.
  - **undocumented**: admin / mass endpoints a customer should never call
    (`/workshop/api/management/users/all`, `/workshop/api/shop/orders/all`, `return_qr_code`) that crAPI
    answers 2xx for any logged-in user and that never appear in normal traffic.

**Pipeline** (`analyze_logs`, new flags)
- `train --openapi deploy/crapi/crapi-openapi-spec.json --openapi-service crapi_web` overlays crAPI's
  own OpenAPI spec as the authoritative *documented* set via `SecurityPolicy.from_openapi`, on top of
  the per-identity least privilege learned from the baseline. crAPI paths template automatically
  (`/vehicle/<uuid>/location` → `/vehicle/{id}/location`, matching the spec's `{vehicleId}`).
- `detect --labeled` scores the real `X-GG-Attack` labels already in the logs (dynamic attack names),
  instead of injecting synthetic ones as on CloudTrail.

**Run**: 12,086 events, 2026-10-17 07:33–07:42. Baseline = first 55 % of the timeline (6 one-minute
windows of pure normal traffic: 5 users by email + the shared `anonymous` pre-auth bucket, 44
documented endpoints). Anomaly GNN trained + calibrated on it. The attack period = the later 4 windows.

**Results** (`reports/crapi/summary.md`, OpenAPI-overlay policy)

| Detector | Accuracy | Precision | Recall | F1 | ROC-AUC | Attacker identity caught |
|---|---|---|---|---|---|---|
| z-score baseline | 0.512 | 0.462 | 0.667 | 0.545 | 0.543 | 1.00 |
| GNN only | 0.439 | 0.439 | 1.000 | 0.610 | 0.377 | 1.00 |
| **Graph Guard** | 0.439 | 0.439 | **1.000** | 0.610 | 0.377 | **1.00** |

- **Every attack caught**: recall per class **bola 1.00, exposure 1.00, undocumented 1.00**; by node
  type token 1.00, service 1.00, endpoint 1.00. The attacker identity (`attacker@evil.example.com`,
  resolved from its JWT across the 5 login sessions it used) is flagged in every window it acts, with
  `block_token` + `reauthenticate` rules.
- **False alarms: 0 legitimate users.** The only non-attack identity flagged is the shared `anonymous`
  pre-auth bucket, which in the attack period is dominated by the attacker's own logins. No `gguser*`
  customer was ever blocked.
- Alerts raised: BOLA / object enumeration, Shadow API, "access to unexpected API", "probing of
  undocumented paths", endpoint under unusual load.
- **Latency**: per-window analysis p50 68 ms, p95 102 ms; 342 events/s (small real windows, CPU).

**`from_openapi` earns its place.** Training *without* the overlay (learned inventory only,
`reports/crapi_learned/`) raises **9** "Shadow API" alerts — crAPI's admin endpoints are 2xx and never
seen in the baseline, so they look undocumented. With the OpenAPI overlay those drop to **1**, and the
admin-endpoint abuse is reclassified as "access to unexpected API" (a *documented* endpoint this caller
has no business using — exactly BFLA). Both configurations catch the attacker at recall 1.00; the
overlay just tells "endpoint not in the contract" apart from "endpoint the caller shouldn't touch".

**Honest limitations**
- The anomaly GNN *alone* is weak here (ROC-AUC 0.38) and overall precision is 0.44: the test windows
  are tiny (9–105 events, a handful of nodes) and the attacker's single busy window makes many of the
  endpoints it hammers look anomalous too. As on flaws.cloud, the **structural** evidence (learned
  least privilege, novel edges, the OpenAPI inventory) carries the detection, not the GNN's behavioural
  score. A longer baseline would help the GNN.
- All traffic leaves the single Docker host from one source IP (`172.18.0.1`), so IP-based mitigation
  carries no signal here; token / endpoint / route blocks are the levers that fire. **Bug found and
  fixed by this**: the first run *did* block `172.18.0.1`, which would have locked out every customer.
  `zero_trust._ip_blocks` spared an IP only if a healthy identity used it *in the same window*; the
  five customers were idle in the attack window, so their shared IP looked like the attacker's own.
  It now also spares any IP that is a known device of another identity (a shared NAT / office IP).
  Re-run: `block_ip` 0, detection unchanged (regression test `test_ip_block_spares_known_device_of_idle_identity`).
- The `anonymous` alarm traced to the test harness, not to Graph Guard: `wait_until_up()` probed with
  `GET /identity/api/auth/signup`, a route that does not exist (405), and Graph Guard correctly flagged
  it as an unexpected call. The probe now uses Envoy's admin port, which is not proxied or logged.
- One crAPI finding of its own: this build exposes **no endpoint outside its published OpenAPI spec**
  that returns 2xx — the spec is comprehensive — so the "undocumented" challenge here is really
  *undocumented usage* of in-spec admin endpoints (BFLA), not an off-contract route.

**Tested**: `deploy/crapi` adds no unit tests of its own (it needs the live stack), but the adapter and
policy changes it relies on are covered — `.venv\Scripts\python -m pytest` **48/48 passing**,
including the Day-11 shadow-mode / rule-TTL suite below.

---

## Day 11 (same day): shadow mode and self-healing gateway rules

Two safety features the report's "ACT" stage needs before Graph Guard can touch a real app's traffic.

**Shadow mode** (`GG_SHADOW=1`, `config.SHADOW_MODE`): every Zero-Trust decision is logged, counted and
shown on the dashboard (as "would block"), but **nothing is applied** — no rule reaches real traffic.
`WebhookDispatcher` records each decision as a `shadow` delivery and, optionally, in a parallel
`shadow_gateway` (what *would* be enforced). The live server and `POST /gateway/rules` honour it too.
This is how you measure false blocks on a new system (like the crAPI precision above) before switching
enforcement on.

**Rule TTL** (`config.RULE_TTL_SECONDS`, `GG_RULE_TTL`, default 1 h): every gateway rule now carries an
`expires_at` and is dropped on the next check once it passes (a cheap heap peek; no background job). A
wrong automatic block therefore heals itself, and if the threat is still there the next analysis
re-decides and the webhook re-sends the rule (the dispatcher re-sends after the same TTL). Rules can
set their own `ttl_seconds`, and a sender cannot forge `expires_at`.

**Tested**: `tests/test_shadow_ttl.py`, 12 new tests — TTL expiry on check, renewal on re-decision,
per-rule TTL and never-expire, shared-index rebuild after expiry, webhook resend after TTL, the shadow
dispatcher logging-not-applying, `LiveSystem` counting "would block", and the `/gateway/*` endpoints in
shadow mode. **35 → 48 tests, all passing** (incl. the IP-blocking regression test).

---

## Day 12: 2026-10-17. Industry-standard test process (and the bugs it found)

**Goal**: replace "the tests pass" with a layered, repeatable test process like a production team's,
and act on what it finds. Full description in [TESTING.md](TESTING.md).

**Done**
- `tools/run_tests.py`: one command, eight stages, cheapest first: **lint** (ruff with bug-finding
  rules) → **security** (bandit SAST) → **deps** (pip-audit, CVEs) → **types** (mypy, advisory) →
  **unit + property-based** → **integration** → **live end-to-end** → **coverage gate (≥ 80 % branch)**.
  Writes JUnit XML, coverage XML/HTML and `reports/tests/summary.md`. Same stages in
  `.github/workflows/ci.yml` (the live e2e job is manual, since it pulls ~1.5 GB of images).
- Tool config in `pyproject.toml`; dev tools in `requirements-dev.txt`; markers `integration` / `e2e`.
- New tests: **property-based** (Hypothesis, 300 random inputs per property) for path templating, the
  Envoy adapter, the collector, JWT parsing, webhook signing and the gateway; **integration** tests for
  the whole real-log CLI, the live loop, the HTTP API and webhook delivery over HTTP (signing, retry,
  async, fallback); **live end-to-end** tests that send real requests through Envoy and check the
  telemetry contract and that a real BOLA burst is blocked while real customers are not.
- `analyze_logs recalibrate`: re-derives a trained model's alert thresholds on its exact calibration
  windows (proved by a test: with unchanged scoring it reproduces training's thresholds).

**Results**: tests **48 → 74** (60 unit/property, 12 integration, 2 live e2e), branch coverage
**74 % → 87 %** (`analyze_logs.py` was at 0 %, `server.py` 43 %, `webhook.py` 62 %). Lint and
security clean. All gating stages pass.

**Bugs found and fixed** (each now has a regression test)

| Found by | Bug | Fix |
|---|---|---|
| integration test | customers who log off mid-window were **blocked**: the anomaly score treated a *drop* in activity as just as suspicious as a burst | one-sided anomaly scoring |
| integration test | the reason shown for a block could be a harmless drop ("requests sent: 15, normal ≈ 31") | explanations rank only deviations that raise risk |
| live e2e test | customers with a **short session** were blocked ("different partners: 2, normal ≈ 7") | "fewer partners" counts only while at least as busy as expected: narrow + busy = enumeration, narrow + quiet = a short visit |
| property test | **one malformed access-log line aborted the whole ingest** (missing `start_time`, wrong types, truncated JSON) | bad lines are skipped and counted as `dropped_malformed` |
| property test | the collector crashed on wrong-typed fields | type check, drop as malformed |
| mypy | `train` on an empty database died with `TypeError: unsupported operand ... NoneType` | clear error |
| applying the fix | recalibrating a robust (`--trim`) model silently produced 4–6× thresholds | `recalibrate` refuses; `flaws_robust` retrained |
| bandit / ruff | SHA-1 flagged as security use (it is an identifier); `raise` without `from`; dead code | fixed |

**The scoring change was decided by measurement, not intuition.** Six variants, each recalibrated from
the same trained weights, on 60 held-out QuickCart windows plus 10 crAPI-style traffic seeds:

| Scoring | F1 | Stolen tokens caught | crAPI seeds with a customer blocked |
|---|---|---|---|
| symmetric (before) | 0.924 | 29/31 | 6/10 |
| one-sided, mean | 0.941 | 22/31 | 0/10 |
| one-sided, top-3 / top-2 / max | 0.941 / 0.937 / 0.894 | 22 / 22 / 19 of 31 | 0/10 |
| peers two-sided | 0.955 | 28/31 | 0/10, **but failed the live e2e** |
| **narrow + busy (chosen)** | **0.953** | **28/31** | **0/10, live e2e passes 3/3** |

My first idea (fully one-sided) lost 7 of 31 stolen tokens; looking at a missed one showed that
talking to *fewer* partners is part of the BOLA fingerprint, and the live e2e test then showed it is
only suspicious together with high activity. The regression test fails on the old code in 6 of 10
traffic seeds (the 3 it runs are among them).

**Every benchmark re-measured** after recalibrating every saved model:

| Benchmark | Before | After |
|---|---|---|
| QuickCart, Graph Guard precision / recall / F1 / ROC-AUC | 0.942 / 0.906 / 0.924 / 0.994 | **0.955 / 0.951 / 0.953 / 0.997** |
| QuickCart recall per attack A / B / C | 0.859 / 1.0 / 0.813 | 0.872 / 1.0 / **0.960** |
| crAPI (recorded), attacker caught / customers blocked | 1.00 / 0 | 1.00 / 0 (ROC-AUC 0.38 → 0.49) |
| flaws.cloud, precision / recall / F1 | 0.862 / 0.440 / 0.583 | 0.875 / 0.440 / 0.586 |
| flaws.cloud, ROC-AUC | 0.832 | **0.779** |
| flaws.cloud, injected attackers caught | 97.5 % | 96.6 % |
| Stratus unseen techniques, attackers caught (stolen) | 96.7 % (92.4 %) | **97.2 % (93.5 %)** |
| Stratus, windows alarming on an innocent identity | 14.6 % | **13.7 %** |

**Honest trade-off**: on flaws.cloud the threshold-free ROC-AUC fell (0.83 → 0.78). One-sided scoring
gives many benign nodes exactly zero error, so they tie and ranking across *all* thresholds suffers,
while decisions at the threshold actually used got slightly better (precision up, unique token blocks
165 → 129). On the GNN *alone* the Stratus catch rate fell (8.0 % → 4.2 %); it was already the weak
signal on that polluted baseline, and the full system improved.

**Open items**
- pip-audit found `setuptools 78.1.0` in the venv with 2 advisories (PYSEC-2025-49, PYSEC-2026-3447).
  **Fixed**: upgraded to 84.0.0, pinned `>=83.0.0` in requirements-dev.txt; the audit is now clean and the
  full pipeline passes. `torch` (CPU wheel from PyTorch's index) cannot be audited.
- mypy: 73 errors in legacy untyped code, triaged; one was a real bug (fixed). Advisory until annotated.
- The CloudTrail and generic adapters are not yet property-tested like the Envoy one.
- The crAPI model calibrates on a single window; a longer baseline run would steady its thresholds.

---

## Summary: PPTX Phase 2 objectives

| Objective (slide 22) | Status | Evidence |
|---|---|---|
| Attack-path calculation | ✅ GNN (SPGNN-API style), predicts hops not yet taken | hop F1 0.968 vs 0.396 heuristic; future-hop precision 0.96, recall 0.83 |
| Threat path analysis | ✅ incidents join identities, permissions, endpoints, services | Day 4, dashboard panel |
| Webhook integration (IP blocking, token revocation) | ✅ signed, retried, Istio export | Days 5, 9; forged → 401 |
| Automated mitigation (rate limit, restrict, re-auth) | ✅ | live loop, demo |
| Real-time detection | ✅ | 10-minute window of 3,000 users analysed in 1.5 s |
| Performance testing on benchmark cloud datasets | ✅ flaws.cloud CloudTrail, 1.13M events | 3,317 events/s; 97% of injected attackers caught |
| Scalability testing | ✅ users, services, rules, webhooks | Day 9 tables |
| End-to-end validation | ✅ | Day 10 |

**Open items / honest limits**
- The attack-path GNN is trained and evaluated on simulated QuickCart attacks. On CloudTrail it
  runs transferred, but there are no labelled multi-hop chains there to score it against.
- On flaws.cloud the anomaly GNN alone is weak, because that baseline is itself full of attackers.
- Kubernetes/Istio are integrated through exported AuthorizationPolicies, but not yet deployed on a
  real cluster.
- Neo4j export is tested (Cypher and CSV); the live push needs a running Neo4j server and
  `pip install neo4j`.

---
