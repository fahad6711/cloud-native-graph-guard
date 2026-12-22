"""Run Graph Guard on real logs (e.g. the flaws.cloud AWS CloudTrail benchmark).

    python -m graphguard.analyze_logs ingest --format cloudtrail --input "datasets/flaws/flaws_cloudtrail_logs/*.json.gz" --db data/flaws.db
    python -m graphguard.analyze_logs train  --db data/flaws.db --out models/flaws --window-hours 6 --baseline-fraction 0.3
    python -m graphguard.analyze_logs detect --db data/flaws.db --model models/flaws --out reports/flaws --inject 60

1. ingest   stream the logs through an adapter and the collector into SQLite.
2. train    the first part of the timeline is the baseline. From it, learn least privilege per identity
            (SecurityPolicy.infer), each identity's known IPs, and train + calibrate the anomaly GNN.
            No labels are needed.
3. detect   score every later window: alerts, incidents, GNN attack paths (the QuickCart-trained path
            model, transferred), Zero-Trust decisions. Records latency per window. With --inject N,
            known attack patterns are added to N test windows, which gives measurable precision / recall
            on top of real background traffic.
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from . import config
from .adapters import iter_records
from .attack_paths import AttackPathModel
from .collector import Collector, Event
from .evaluate import label_nodes, metrics
from .graph_builder import caller_id
from .zero_trust import decision_key
from .model import GraphGuardModel
from .pipeline import GuardEngine, events_to_graph
from .policy import PolicyBuilder, SecurityPolicy
from .storage import TelemetryStore


# ---------------------------------------------------------------- ingest

def ingest(fmt: str, inputs: list[str], db: str, batch: int = 50_000, mapping: dict | None = None) -> dict:
    store = TelemetryStore(db)
    if store.count():
        print(f"{db} already holds {store.count():,} events; delete it to re-ingest")
        return {"events": store.count()}
    col = Collector()
    t0 = time.perf_counter()
    buf, n = [], 0
    for rec in iter_records(fmt, inputs, mapping):
        buf.append(rec)
        if len(buf) >= batch:
            n += store.insert_events(col.ingest(buf))
            buf.clear()
            print(f"  {n:,} events  ({n / (time.perf_counter() - t0):,.0f}/s)", end="\r")
    n += store.insert_events(col.ingest(buf))
    store.save_identities(col.tokens, col.known_ips)
    dt = time.perf_counter() - t0
    lo, hi = store.time_range()
    stats = {"events": n, "identities": len(col.tokens), "seconds": round(dt, 1), "events_per_second": round(n / dt),
             "from": lo.isoformat() if lo else None, "to": hi.isoformat() if hi else None, **dict(col.stats)}
    print(f"\ningested {n:,} events from {lo} to {hi} in {dt:.0f}s ({stats['events_per_second']:,}/s)")
    store.close()
    return stats


# ---------------------------------------------------------------- train

def _split(store: TelemetryStore, fraction: float) -> datetime:
    lo, hi = store.time_range()
    if lo is None or hi is None:
        raise ValueError(f"{store.path} holds no events; run `analyze_logs ingest` first")
    return lo + (hi - lo) * fraction


def learn_baseline(store: TelemetryStore, size: timedelta, split: datetime, name: str):
    """Least privilege, known IPs and provider-managed identities from the baseline period."""
    builder = PolicyBuilder(per_principal=True)
    known: dict[str, set[str]] = defaultdict(set)
    starts = []
    for ws, _, evs in store.iter_windows(size, end=split, min_events=5):
        builder.update(evs)
        for e in evs:
            if e.ptype != "unknown":
                known[e.principal].add(e.src_ip)
        starts.append(ws)
    return builder.build(name=name), known, starts


def rebuild_policy(db: str, model_dir: str) -> SecurityPolicy:
    """Re-learn the policy for an existing model directory (no GNN retraining)."""
    store = TelemetryStore(db)
    mdir = Path(model_dir)
    meta = json.loads((mdir / "meta.json").read_text())
    policy, known, _ = learn_baseline(store, timedelta(hours=meta["window_hours"]),
                                      datetime.fromisoformat(meta["split"]), name=f"inferred:{Path(db).stem}")
    policy.save(mdir / "policy.json")
    (mdir / "known_ips.json").write_text(json.dumps({k: sorted(v) for k, v in known.items()}))
    print(f"{mdir}: {len(policy.allowed)} identities, {len(policy.managed)} provider-managed: {sorted(policy.managed)}")
    store.close()
    return policy


def _choose_windows(starts: list[datetime], max_windows: int, rnd: random.Random) -> tuple[set, set]:
    """Which baseline windows train the model and which calibrate it (deterministic for a seed)."""
    chosen = set(rnd.sample(starts, min(len(starts), max_windows)))
    return chosen, set(rnd.sample(sorted(chosen), max(1, len(chosen) // 4)))


def recalibrate(db: str, model_dir: str) -> dict:
    """Re-derive a trained model's alert thresholds on the exact calibration windows it was trained with,
    without retraining. Needed after any change to how anomaly errors are scored (model.scoring_error)."""
    store = TelemetryStore(db)
    mdir = Path(model_dir)
    meta = json.loads((mdir / "meta.json").read_text())
    if meta.get("trim"):   # its calibration excluded per-round suspects, which cannot be replayed here
        raise ValueError(f"{mdir} is a robust (--trim) model; retrain it with `train --trim {meta['trim']}` instead")
    size, split = timedelta(hours=meta["window_hours"]), datetime.fromisoformat(meta["split"])
    policy = SecurityPolicy.from_file(mdir / "policy.json")
    starts = [ws for ws, _, _ in store.iter_windows(size, end=split, min_events=5)]
    _, calib_set = _choose_windows(starts, meta.get("max_windows", 200), random.Random(meta.get("seed", 0)))
    calib_g = [events_to_graph(evs, policy) for ws, _, evs in store.iter_windows(size, end=split, min_events=5)
               if ws in calib_set]
    model = GraphGuardModel.load(mdir / "model.pt")
    before = model.thresholds
    model.calibrate(calib_g)
    model.save(mdir / "model.pt")
    meta["thresholds"] = model.thresholds
    (mdir / "meta.json").write_text(json.dumps(meta, indent=2))
    print(f"{mdir}: recalibrated on {len(calib_g)} windows; node thresholds "
          + ", ".join(f"{t} {before['node'][t]:.3g}->{model.thresholds['node'][t]:.3g}" for t in model.thresholds["node"]))
    store.close()
    return model.thresholds


def train(db: str, out: str, window_hours: float, baseline_fraction: float, max_windows: int = 200,
          epochs: int = 40, seed: int = 0, trim: float = 0.0, openapi: str | None = None,
          openapi_service: str = "crapi_web") -> dict:
    store = TelemetryStore(db)
    size = timedelta(hours=window_hours)
    split = _split(store, baseline_fraction)
    rnd = random.Random(seed)

    print(f"pass 1: learning least privilege and known IPs from the baseline (until {split}) ...")
    policy, known, starts = learn_baseline(store, size, split, name=f"inferred:{Path(db).stem}")
    if openapi:
        # Overlay the app's own OpenAPI spec as the authoritative documented set (so a served endpoint
        # the spec never mentions is a shadow API), keeping the learned per-identity least privilege.
        before = len(policy.documented)
        policy = SecurityPolicy.from_openapi(openapi, openapi_service, base=policy)
        print(f"  overlaid OpenAPI spec '{openapi}' (service {openapi_service}): "
              f"{before} observed + {len(policy.documented) - before} newly documented endpoints")
    print(f"  {len(starts)} baseline windows, {len(policy.allowed)} identities, {len(policy.documented)} endpoints, "
          f"{len(policy.managed)} provider-managed")

    chosen, calib_set = _choose_windows(starts, max_windows, rnd)
    print(f"pass 2: building {len(chosen)} baseline graphs ...")
    train_g, calib_g = [], []
    for ws, _, evs in store.iter_windows(size, end=split, min_events=5):
        if ws in chosen:
            (calib_g if ws in calib_set else train_g).append(events_to_graph(evs, policy))
    print(f"training the anomaly GNN on {len(train_g)} windows, calibrating on {len(calib_g)} ...")
    t0 = time.perf_counter()
    if trim > 0:
        model = GraphGuardModel.train_robust(train_g, calib_g, epochs=epochs, seed=seed, trim=trim)
    else:
        model = GraphGuardModel.train(train_g, calib_g, epochs=epochs, seed=seed)
    out_dir = Path(out)
    out_dir.mkdir(parents=True, exist_ok=True)
    model.save(out_dir / "model.pt")
    policy.save(out_dir / "policy.json")
    (out_dir / "known_ips.json").write_text(json.dumps({k: sorted(v) for k, v in known.items()}))
    meta = {"db": db, "window_hours": window_hours, "baseline_fraction": baseline_fraction,
            "split": split.isoformat(), "max_windows": max_windows, "seed": seed,
            "train_windows": len(train_g), "calibration_windows": len(calib_g),
            "trim": trim, "suspects_excluded": model.meta.get("suspects", 0),
            "train_seconds": round(time.perf_counter() - t0, 1), "thresholds": model.thresholds}
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2))
    print(f"saved model, policy and known IPs to {out_dir}")
    store.close()
    return meta


# ---------------------------------------------------------------- attack injection (measurable ground truth)

def _inject(evs: list[Event], policy: SecurityPolicy, rnd: random.Random) -> tuple[list[Event], str]:
    """Add one known attack pattern to a real window. Returns (events, attack name)."""
    users = sorted({(e.principal, e.token) for e in evs if e.ptype == "user" and e.principal != "anonymous"})
    roles = sorted({e.principal for e in evs if e.ptype == "service"})
    t0, t1 = evs[0].ts, evs[-1].ts
    span = max((t1 - t0).total_seconds(), 60)
    at = lambda: t0 + timedelta(seconds=rnd.uniform(0, span))  # noqa: E731
    ip = f"203.0.113.{rnd.randint(1, 254)}"   # TEST-NET-3, never seen in the data
    kind = rnd.choice(["credential_misuse", "privilege_escalation", "new_api"])
    if kind == "privilege_escalation" and not roles:
        kind = "credential_misuse"
    if kind in ("credential_misuse", "new_api") and not users:
        kind = "privilege_escalation" if roles else None
    if kind is None:
        return evs, ""
    extra = []
    if kind == "credential_misuse":
        # A user's key, from a new IP, enumerates many objects (BOLA-style data harvesting).
        principal, token = rnd.choice(users)
        targets = [ep for ep in policy.permissions("user", principal) if ep[1] == "GET"] or [("s3", "GET", "/GetObject")]
        svc, method, tmpl = rnd.choice(targets)
        for _ in range(rnd.randint(40, 300)):
            obj = f"obj-{rnd.randrange(10**6)}"
            extra.append(Event(at(), token, principal, "user", ip, svc, method, f"{tmpl}/{obj}", tmpl, obj,
                               rnd.choice([200, 200, 200, 403]), 0.0, attack="I1"))
    elif kind == "privilege_escalation":
        # A workload role starts creating keys / attaching policies it never used (lateral movement).
        principal = rnd.choice(roles)
        token = next(e.token for e in evs if e.principal == principal)
        for svc, method, tmpl in [("iam", "POST", "/CreateAccessKey"), ("iam", "PUT", "/PutUserPolicy"),
                                  ("iam", "POST", "/AttachUserPolicy"), ("sts", "POST", "/AssumeRole")]:
            for _ in range(rnd.randint(2, 10)):
                obj = rnd.choice(["admin", "backup", "ci-user"])
                extra.append(Event(at(), token, principal, "service", ip, svc, method, f"{tmpl}/{obj}", tmpl, obj,
                                   200, 0.0, attack="I2"))
    else:
        # A never-documented API answering successfully (shadow API use / secret theft).
        principal, token = rnd.choice(users)
        for _ in range(rnd.randint(2, 8)):
            extra.append(Event(at(), token, principal, "user", ip, "secretsmanager", "GET", "/GetSecretValue/prod-db",
                               "/GetSecretValue", "prod-db", 200, 0.0, attack="I3"))
    return sorted(evs + extra, key=lambda e: e.ts), kind


# ---------------------------------------------------------------- detect

def _pct(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 2) if xs else 0.0


def detect(db: str, model_dir: str, out: str, inject: int = 0, max_windows: int | None = None, seed: int = 0,
           labeled: bool = False) -> dict:
    store = TelemetryStore(db)
    mdir = Path(model_dir)
    meta = json.loads((mdir / "meta.json").read_text())
    policy = SecurityPolicy.from_file(mdir / "policy.json")
    engine = GuardEngine(GraphGuardModel.load(mdir / "model.pt"), policy=policy)
    if (mdir / "attack_path.pt").exists():      # fine-tuned on real attacks (realattacks finetune)
        engine.path_model = AttackPathModel.load(mdir / "attack_path.pt")
    elif config.PATH_MODEL_PATH.exists():       # trained on QuickCart, transferred as is
        engine.path_model = AttackPathModel.load(config.PATH_MODEL_PATH)
    engine.known_ips = {k: set(v) for k, v in json.loads((mdir / "known_ips.json").read_text()).items()}
    size = timedelta(hours=meta["window_hours"])
    split = datetime.fromisoformat(meta["split"])
    rnd = random.Random(seed)

    windows = 0
    latency, sizes = [], []
    categories, actions, identity_hits = Counter(), Counter(), Counter()
    identity_max: dict[str, float] = {}
    blocked_ips, shadow = Counter(), Counter()
    top_incidents, top_paths = [], []
    unique_keys, unique_actions, targets = set(), Counter(), Counter()
    rows = []   # injected-attack evaluation rows: (label, attack, zscore, gnn, system, ntype, is_actor)
    t_start = time.perf_counter()
    for ws, _we, evs in store.iter_windows(size, start=split, min_events=5):
        if max_windows and windows >= max_windows:
            break
        windows += 1
        t0 = time.perf_counter()
        report = engine.analyze(evs)
        latency.append((time.perf_counter() - t0) * 1000)
        sizes.append(len(evs))
        store.save_report(report)
        for a in report["alerts"]:
            categories[a["category"]] += 1
            if a["kind"] == "shadow_api":
                shadow[a["label"]] += 1
        for d in report["decisions"]:
            actions[d["action"]] += 1
            k = decision_key(d)
            if k not in unique_keys:
                unique_keys.add(k)
                unique_actions[d["action"]] += 1
                if d["action"] in ("block_route", "block_token", "reauthenticate", "rate_limit"):
                    targets[d.get("caller_service") or d.get("principal") or d.get("token")] += 1
            if d["action"] == "block_ip":
                blocked_ips[d["ip"]] += 1
        for inc in report["incidents"]:
            identity_hits[inc["identity"]] += 1
            identity_max[inc["identity"]] = max(identity_max.get(inc["identity"], 0), inc["risk"])
            top_incidents.append({"window": ws.isoformat(), **{k: inc[k] for k in
                                  ("identity", "risk", "severity", "categories", "summary", "evidence", "recommendations")}})
        top_paths += [{"window": ws.isoformat(), **p} for p in report["attack_paths"][:2]]

        if labeled and any(e.attack for e in evs):
            # Real attacks already labelled in the logs (e.g. crAPI's X-GG-Attack header): score as is.
            G = events_to_graph(evs, policy)
            engine.score_graph(G)
            actors = {caller_id(e) for e in evs if e.attack}
            for n, lab in label_nodes(G, evs).items():
                d = G.nodes[n]
                rows.append((lab is not None, lab, d["zscore_risk"], d["gnn_risk"], d["risk"], d["ntype"], n in actors))
        elif inject and windows <= inject * 4 and rnd.random() < 0.5 and sum(1 for r in rows if r[1]) < inject * 50:
            ievs, kind = _inject(evs, policy, rnd)
            if kind:
                G = events_to_graph(ievs, policy)
                engine.score_graph(G)
                actors = {caller_id(e) for e in ievs if e.attack}
                for n, lab in label_nodes(G, ievs).items():
                    d = G.nodes[n]
                    rows.append((lab is not None, lab, d["zscore_risk"], d["gnn_risk"], d["risk"], d["ntype"], n in actors))
        print(f"  window {windows}: {len(evs):5d} events  {latency[-1]:7.1f} ms  alerts {len(report['alerts'])}", end="\r")
    total_s = time.perf_counter() - t_start

    result = {
        "dataset": db, "windows": windows, "window_hours": meta["window_hours"], "events": sum(sizes),
        "latency_ms": {"p50": _pct(latency, 0.5), "p95": _pct(latency, 0.95), "p99": _pct(latency, 0.99),
                       "mean": round(statistics.mean(latency), 2) if latency else 0},
        "throughput_events_per_s": round(sum(sizes) / total_s) if total_s else 0,
        "window_events": {"median": _pct(sizes, 0.5), "max": max(sizes, default=0)},
        "alert_categories": dict(categories.most_common()), "decisions": dict(actions.most_common()),
        "unique_decisions": dict(unique_actions.most_common()), "decision_targets": dict(targets.most_common(10)),
        "top_identities": [{"identity": k, "windows_flagged": v, "max_risk": identity_max[k]}
                           for k, v in identity_hits.most_common(15)],
        "blocked_ips": dict(blocked_ips.most_common(15)), "shadow_apis": dict(shadow.most_common(15)),
        "top_incidents": sorted(top_incidents, key=lambda x: -x["risk"])[:10],
        "top_attack_paths": sorted(top_paths, key=lambda x: -x["probability"])[:10],
    }
    if rows:
        y = [r[0] for r in rows]
        thr = config.ALERT_THRESHOLD
        attack_names = sorted({r[1] for r in rows if r[1]})
        result["injected_attacks"] = {
            "labelled" if labeled else "injected": True,
            "nodes": len(rows), "positives": sum(y),
            "results": {name: metrics(y, [r[i] for r in rows], thr)
                        for name, i in (("z-score baseline", 2), ("GNN only", 3), ("Graph Guard", 4))},
            "recall_per_attack": {a: round(sum(r[4] >= thr for r in rows if r[1] == a) / max(1, sum(r[1] == a for r in rows)), 3)
                                  for a in attack_names},
            "attacker_identity_recall": {
                name: round(sum(r[i] >= thr for r in rows if r[6]) / max(1, sum(1 for r in rows if r[6])), 3)
                for name, i in (("z-score baseline", 2), ("GNN only", 3), ("Graph Guard", 4))},
            "attacker_identities": sum(1 for r in rows if r[6]),
            "recall_per_node_type": {t: {"attack_nodes": sum(1 for r in rows if r[0] and r[5] == t),
                                         "recall": round(sum(r[4] >= thr for r in rows if r[0] and r[5] == t)
                                                         / max(1, sum(1 for r in rows if r[0] and r[5] == t)), 3)}
                                     for t in ("token", "service", "endpoint")},
        }
    out_dir = Path(out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(json.dumps(result, indent=2, default=str))
    (out_dir / "summary.md").write_text(_markdown(result), encoding="utf-8")
    print(f"\nanalysed {windows} windows ({sum(sizes):,} events) in {total_s:.0f}s; wrote {out_dir / 'summary.md'}")
    store.close()
    return result


def _markdown(r: dict) -> str:
    L = [f"# Graph Guard on `{r['dataset']}`", "",
         f"{r['windows']} windows of {r['window_hours']} h, {r['events']:,} events. "
         f"Analysis latency per window p50 {r['latency_ms']['p50']} ms, p95 {r['latency_ms']['p95']} ms, "
         f"p99 {r['latency_ms']['p99']} ms; throughput {r['throughput_events_per_s']:,} events/s.", ""]
    if "injected_attacks" in r:
        ia = r["injected_attacks"]
        title = "Labelled attacks in real traffic" if ia.get("labelled") else "Injected attacks on real background traffic"
        L += [f"## {title}", "",
              f"{ia['nodes']} scored nodes, {ia['positives']} attack nodes.", "",
              "| Detector | Accuracy | Precision | Recall | F1 | ROC-AUC |", "|---|---|---|---|---|---|"]
        for name, m in ia["results"].items():
            L.append(f"| {name} | {m['accuracy']:.3f} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['roc_auc']:.3f} |")
        L += ["", "Recall per injected attack: " + ", ".join(f"{k} {v:.2f}" for k, v in ia["recall_per_attack"].items()),
              "", "Recall per node type: " + ", ".join(f"{k} {v['recall']:.2f} (of {v['attack_nodes']})"
                                                        for k, v in ia["recall_per_node_type"].items()),
              "", f"**Attacker identity caught** ({ia['attacker_identities']} injected attackers): "
              + ", ".join(f"{k} {v:.2f}" for k, v in ia["attacker_identity_recall"].items()), ""]
    L += ["## Alerts", "", *[f"- {k}: {v}" for k, v in r["alert_categories"].items()], "",
          "## Zero-Trust decisions", "", "| Action | Per-window decisions | Unique rules |", "|---|---|---|",
          *[f"| {k} | {v} | {r['unique_decisions'].get(k, 0)} |" for k, v in r["decisions"].items()], "",
          "Identities receiving the most rules: " + ", ".join(f"{k} ({v})" for k, v in r["decision_targets"].items()), "",
          "## Most frequently flagged identities", "", "| Identity | Windows flagged | Max risk |", "|---|---|---|",
          *[f"| {x['identity']} | {x['windows_flagged']} | {x['max_risk']:.2f} |" for x in r["top_identities"]], "",
          "## Highest-risk incidents", ""]
    for inc in r["top_incidents"][:5]:
        L += [f"**{inc['identity']}** ({inc['severity']}, risk {inc['risk']:.2f}, window {inc['window']})  ",
              inc["summary"] + "  ", "Evidence: " + "; ".join(inc["evidence"]) + "  ",
              "Recommended: " + "; ".join(inc["recommendations"]), ""]
    if r["top_attack_paths"]:
        L += ["## Most probable attack paths (attack-path GNN)", ""]
        for p in r["top_attack_paths"][:5]:
            L.append(f"- p={p['probability']:.2f} ({p['kind']}): " + " → ".join(p["labels"]))
    return "\n".join(L) + "\n"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("ingest")
    pi.add_argument("--format", choices=["cloudtrail", "envoy", "generic"], required=True)
    pi.add_argument("--input", nargs="+", required=True)
    pi.add_argument("--db", required=True)
    pi.add_argument("--map", default="", help="generic format: field=column,field=column")
    pt = sub.add_parser("train")
    pt.add_argument("--db", required=True)
    pt.add_argument("--out", required=True)
    pt.add_argument("--window-hours", type=float, default=6)
    pt.add_argument("--baseline-fraction", type=float, default=0.3)
    pt.add_argument("--max-windows", type=int, default=200)
    pt.add_argument("--epochs", type=int, default=40)
    pt.add_argument("--trim", type=float, default=0.0,
                    help="robust training: exclude this share of least-explainable baseline nodes (e.g. 0.1)")
    pt.add_argument("--openapi", help="overlay an OpenAPI spec as the authoritative documented set")
    pt.add_argument("--openapi-service", default="crapi_web",
                    help="service name the spec's endpoints belong to (matches the Envoy cluster)")
    pr = sub.add_parser("recalibrate", help="re-derive alert thresholds of a trained model (after a scoring change)")
    pr.add_argument("--db", required=True)
    pr.add_argument("--model", required=True)
    pp = sub.add_parser("policy", help="re-learn policy + known IPs for a trained model dir")
    pp.add_argument("--db", required=True)
    pp.add_argument("--model", required=True)
    pd = sub.add_parser("detect")
    pd.add_argument("--db", required=True)
    pd.add_argument("--model", required=True)
    pd.add_argument("--out", required=True)
    pd.add_argument("--inject", type=int, default=0, help="inject known attacks into about N test windows")
    pd.add_argument("--labeled", action="store_true",
                    help="score the real attack labels already in the logs (e.g. crAPI X-GG-Attack)")
    pd.add_argument("--max-windows", type=int)
    a = p.parse_args()
    if a.cmd == "ingest":
        mapping = dict(x.split("=", 1) for x in a.map.split(",") if "=" in x)
        ingest(a.format, a.input, a.db, mapping=mapping)
    elif a.cmd == "train":
        train(a.db, a.out, a.window_hours, a.baseline_fraction, a.max_windows, a.epochs, trim=a.trim,
              openapi=a.openapi, openapi_service=a.openapi_service)
    elif a.cmd == "policy":
        rebuild_policy(a.db, a.model)
    elif a.cmd == "recalibrate":
        recalibrate(a.db, a.model)
    else:
        detect(a.db, a.model, a.out, a.inject, a.max_windows, labeled=a.labeled)


if __name__ == "__main__":
    main()
