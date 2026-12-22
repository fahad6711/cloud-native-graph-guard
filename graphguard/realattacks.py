"""Real attack techniques (Stratus Red Team detonation logs) replayed into real cloud traffic.

    python -m graphguard.realattacks evaluate --db data/flaws.db --model models/flaws --out reports/real_attacks
    python -m graphguard.realattacks finetune --db data/flaws.db --model models/flaws

Each of the 35 AWS techniques with published CloudTrail logs (credential access, persistence,
defense evasion, lateral movement, exfiltration ...) is replayed inside a real flaws.cloud window,
keeping its exact API sequence, relative timing and error codes, in one of two modes:

  stolen   the attacker uses the credentials of an identity that is active in that window
  new      the attacker uses an identity never seen before

The techniques are split by name into a TRAIN half and a TEST half. Fine-tuning the attack-path GNN
uses TRAIN techniques in baseline-period windows only. Evaluation uses TEST techniques in later
windows, so every reported number is on unseen techniques, unseen time and unseen traffic.
"""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter, defaultdict
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import torch

from . import config
from .adapters import cloudtrail_convert, stratus_techniques
from .attack_paths import AttackPathModel, find_paths, path_tensors
from .collector import Collector, Event
from .evaluate import label_nodes, metrics
from .graph_builder import caller_id, endpoint_id
from .model import GraphGuardModel
from .pipeline import GuardEngine, events_to_graph
from .policy import SecurityPolicy
from .storage import TelemetryStore

STRATUS_DIR = config.ROOT / "datasets" / "stratus"

# Identities that flaws.cloud itself hands to its players, so real strangers really do abuse them
# (summitroute.com/blog flaws walkthroughs): the "backup" key leaked in level 3, the "Level6" key
# given in level 6, and the "flaws" EC2 role whose credentials level 5 steals from instance metadata.
KNOWN_REAL_ATTACKERS = frozenset({"backup", "Level6", "flaws"})


def _principal(G, n: str) -> str:
    d = G.nodes[n]
    return d.get("principal") or d.get("service") or ""


# ---------------------------------------------------------------- techniques

def load_techniques(directory: Path = STRATUS_DIR) -> list[dict]:
    out = []
    for t in stratus_techniques(directory):
        events = sorted(Collector().ingest(list(cloudtrail_convert(t["records"]))), key=lambda e: e.ts)
        if events:
            out.append({**t, "events": events})
    return out


def split(techniques: list[dict]) -> tuple[list[dict], list[dict]]:
    """Alternate within each tactic so both halves cover as many tactics as possible."""
    train, test = [], []
    by_tactic = defaultdict(list)
    for t in techniques:
        by_tactic[t["tactic"]].append(t)
    flip = 0
    for tactic in sorted(by_tactic):
        for t in sorted(by_tactic[tactic], key=lambda x: x["technique"]):
            (train if flip % 2 == 0 else test).append(t)
            flip += 1
    return train, test


def replay(window: list[Event], tech: dict, rnd: random.Random, mode: str,
           exclude: frozenset[str] = frozenset()) -> tuple[list[Event], str | None]:
    """Insert one technique into a real window. Returns (events, attacker caller node id).
    `exclude`: identities whose credentials cannot be stolen (the cloud provider's own services)."""
    t0, t1 = window[0].ts, window[-1].ts
    span = max((t1 - t0).total_seconds(), 600.0)
    atk = tech["events"]
    a0 = atk[0].ts
    dur = (atk[-1].ts - a0).total_seconds()
    scale = min(1.0, span * 0.8 / dur) if dur > 0 else 1.0
    start = t0 + timedelta(seconds=rnd.uniform(0, max(1.0, span - dur * scale)))
    if mode == "stolen":
        ids = sorted({(e.principal, e.token, e.ptype) for e in window
                      if e.ptype in ("user", "service") and not e.principal.startswith(("anonymous", "account-"))
                      and e.principal not in exclude})
        if not ids:
            return window, None
        principal, token, ptype = rnd.choice(ids)
    else:
        principal, token, ptype = f"intruder-{rnd.randrange(10**6)}", f"AKIAINTRUDER{rnd.randrange(10**6):06d}", "user"
    ip = f"203.0.113.{rnd.randint(1, 254)}"  # TEST-NET-3: never in the data
    injected = [replace(e, ts=start + (e.ts - a0) * scale, token=token, principal=principal, ptype=ptype,
                        src_ip=ip, attack=tech["tactic"]) for e in atk]
    actor = caller_id(injected[0])
    return sorted(window + injected, key=lambda e: e.ts), actor


def real_path_labels(G, events: list[Event], keys) -> torch.Tensor:
    """Attacker hops: the calls it made, plus its permissions to sensitive APIs (possible next hops)."""
    attack_calls = {(caller_id(e), endpoint_id(*e.endpoint)) for e in events if e.attack}
    actors = {u for u, _ in attack_calls}
    y = []
    for u, v in keys:
        et = G.edges[u, v]["etype"]
        if et == "calls":
            y.append((u, v) in attack_calls)
        elif et == "allowed":
            y.append(u in actors and G.nodes[v].get("sensitive", False))
        else:
            y.append(False)
    return torch.tensor(y, dtype=torch.float32)


# ---------------------------------------------------------------- shared setup

def load_engine_dir(model_dir: str, path_model: str | None = None) -> tuple[GuardEngine, dict]:
    mdir = Path(model_dir)
    meta = json.loads((mdir / "meta.json").read_text())
    engine = GuardEngine(GraphGuardModel.load(mdir / "model.pt"), policy=SecurityPolicy.from_file(mdir / "policy.json"))
    pm = Path(path_model) if path_model else (mdir / "attack_path.pt" if (mdir / "attack_path.pt").exists() else config.PATH_MODEL_PATH)
    engine.path_model = AttackPathModel.load(pm)
    engine.known_ips = {k: set(v) for k, v in json.loads((mdir / "known_ips.json").read_text()).items()}
    return engine, meta


def sample_windows(store: TelemetryStore, size: timedelta, start, end, n: int, seed: int, min_events: int = 5):
    """n windows spread evenly over [start, end), streamed."""
    starts = [ws for ws, _, _ in store.iter_windows(size, start=start, end=end, min_events=min_events)]
    rnd = random.Random(seed)
    chosen = set(rnd.sample(starts, min(n, len(starts))))
    for ws, _we, evs in store.iter_windows(size, start=start, end=end, min_events=min_events):
        if ws in chosen:
            yield ws, evs


# ---------------------------------------------------------------- evaluate

def evaluate(db: str, model_dir: str, out: str, windows: int = 240, seed: int = 7,
             path_models: dict[str, str] | None = None) -> dict:
    engine, meta = load_engine_dir(model_dir)
    store = TelemetryStore(db)
    size = timedelta(hours=meta["window_hours"])
    split_at = datetime.fromisoformat(meta["split"])
    _, test = split(load_techniques())
    rnd = random.Random(seed)
    path_models = path_models or {}
    pms = {name: AttackPathModel.load(p) for name, p in path_models.items()}

    rows = []                       # (is_attack, tactic, technique, mode, z, gnn, system, ntype, is_actor)
    path_rows = defaultdict(list)   # model -> [(label, prob)]
    path_hits = Counter()
    benign_alarm_windows = unknown_alarm_windows = 0
    for k, (_ws, evs) in enumerate(sample_windows(store, size, split_at, None, windows, seed)):
        tech = test[k % len(test)]
        mode = "stolen" if k % 2 == 0 else "new"
        ievs, actor = replay(evs, tech, rnd, mode, exclude=engine.policy.managed)
        if actor is None:
            continue
        G = events_to_graph(ievs, engine.policy)
        engine.score_graph(G)
        labels = label_nodes(G, ievs)
        for n, lab in labels.items():
            d = G.nodes[n]
            alertable = 0.0 if d.get("managed") else d["risk"]   # provider services never alert
            rows.append((lab is not None, tech["tactic"], tech["technique"], mode, d["zscore_risk"], d["gnn_risk"],
                         alertable, d["ntype"], n == actor))
        false_ids = {n for n, lab in labels.items() if lab is None and G.nodes[n]["ntype"] in ("token", "service")
                     and G.nodes[n]["risk"] >= engine.alert_threshold and not G.nodes[n].get("managed")}
        benign_alarm_windows += bool(false_ids)
        unknown_alarm_windows += any(_principal(G, n) not in KNOWN_REAL_ATTACKERS for n in false_ids)
        pt = path_tensors(G, engine.model.scaler)
        y = real_path_labels(G, ievs, pt.keys).tolist()
        for name, pm in pms.items():
            probs = pm.edge_probabilities(G, engine.model.scaler)
            path_rows[name] += [(bool(lab), probs[key]) for key, lab in zip(pt.keys, y)]
            paths = [p for p in find_paths(G, probs, engine.alert_threshold, limit=50)
                     if _principal(G, p["nodes"][0]) not in KNOWN_REAL_ATTACKERS]
            sources = list(dict.fromkeys(p["nodes"][0] for p in paths))   # in order of path probability
            path_hits[name] += bool(sources) and sources[0] == actor
            path_hits[name + "@3"] += actor in sources[:3]
        print(f"  window {k + 1}: {tech['technique'][:34]:34s} {mode:6s} actor risk {G.nodes[actor]['risk']:.2f}", end="\r")
    store.close()

    thr = config.ALERT_THRESHOLD
    y = [r[0] for r in rows]
    actors = [r for r in rows if r[8]]
    res = {
        "attacks_replayed": len(actors), "test_techniques": [t["technique"] for t in test],
        "nodes": len(rows), "positives": sum(y),
        "node_metrics": {name: metrics(y, [r[i] for r in rows], thr)
                         for name, i in (("z-score baseline", 4), ("GNN only", 5), ("Graph Guard", 6))},
        "attacker_caught": {name: round(sum(r[i] >= thr for r in actors) / max(1, len(actors)), 3)
                            for name, i in (("z-score baseline", 4), ("GNN only", 5), ("Graph Guard", 6))},
        "attacker_caught_by_mode": {m: round(sum(r[6] >= thr for r in actors if r[3] == m) / max(1, sum(r[3] == m for r in actors)), 3)
                                    for m in ("stolen", "new")},
        "attacker_caught_by_tactic": {t: round(sum(r[6] >= thr for r in actors if r[1] == t) / max(1, sum(r[1] == t for r in actors)), 3)
                                      for t in sorted({r[1] for r in actors})},
        "windows_with_another_identity_alarm": round(benign_alarm_windows / max(1, len(actors)), 3),
        "windows_with_an_alarm_on_an_identity_not_known_compromised": round(unknown_alarm_windows / max(1, len(actors)), 3),
        "attack_path_models": {name: {**metrics([a for a, _ in pr], [b for _, b in pr], 0.5),
                                      "top_path_starts_at_attacker": round(path_hits[name] / max(1, len(actors)), 3),
                                      "attacker_among_top3_path_sources": round(path_hits[name + "@3"] / max(1, len(actors)), 3)}
                               for name, pr in path_rows.items()},
    }
    Path(out).mkdir(parents=True, exist_ok=True)
    (Path(out) / "summary.json").write_text(json.dumps(res, indent=2))
    print()
    print(json.dumps({k: res[k] for k in ("attacker_caught", "attacker_caught_by_mode", "windows_with_another_identity_alarm",
                                          "windows_with_an_alarm_on_an_identity_not_known_compromised")}, indent=1))
    for name, m in res["attack_path_models"].items():
        print(f"  path model {name:12s} F1 {m['f1']:.3f}  AUC {m['roc_auc']:.3f}  top path starts at attacker "
              f"{m['top_path_starts_at_attacker']:.2f}  attacker in top-3 sources {m['attacker_among_top3_path_sources']:.2f}")
    return res


# ---------------------------------------------------------------- fine-tune the attack-path GNN on real attacks

def finetune(db: str, model_dir: str, windows: int = 300, epochs: int = 15, seed: int = 3, quickcart_mix: int = 150) -> Path:
    from .pipeline import load_engine, path_samples  # QuickCart engine for the replay mix

    engine, meta = load_engine_dir(model_dir, path_model=str(config.PATH_MODEL_PATH))
    store = TelemetryStore(db)
    size = timedelta(hours=meta["window_hours"])
    split_at = datetime.fromisoformat(meta["split"])
    train, _ = split(load_techniques())
    rnd = random.Random(seed)
    samples = []
    print(f"building {windows} baseline-period windows with {len(train)} TRAIN techniques replayed ...")
    for k, (_ws, evs) in enumerate(sample_windows(store, size, None, split_at, windows, seed)):
        ievs, actor = replay(evs, train[k % len(train)], rnd, "stolen" if k % 2 == 0 else "new",
                             exclude=engine.policy.managed)
        if actor is None:
            continue
        G = events_to_graph(ievs, engine.policy)
        engine.score_graph(G)
        pt = path_tensors(G, engine.model.scaler)
        samples.append((pt, real_path_labels(G, ievs, pt.keys)))
    store.close()
    print(f"adding {quickcart_mix} QuickCart windows so simulated multi-hop knowledge is kept ...")
    qc = load_engine(log=lambda _: None)
    samples += path_samples(qc, quickcart_mix, seed + 50)
    base = AttackPathModel.load(config.PATH_MODEL_PATH)
    model = AttackPathModel.train(samples, epochs=epochs, seed=seed, init=base.net, lr=1e-3)
    out = Path(model_dir) / "attack_path.pt"
    model.save(out)
    print(f"saved {out}")
    return out


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("evaluate")
    e.add_argument("--db", required=True)
    e.add_argument("--model", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--windows", type=int, default=240)
    e.add_argument("--path-model", action="append", default=[], help="name=path, compare attack-path models")
    f = sub.add_parser("finetune")
    f.add_argument("--db", required=True)
    f.add_argument("--model", required=True)
    f.add_argument("--windows", type=int, default=300)
    f.add_argument("--epochs", type=int, default=15)
    a = p.parse_args()
    if a.cmd == "evaluate":
        evaluate(a.db, a.model, a.out, a.windows, path_models=dict(x.split("=", 1) for x in a.path_model))
    else:
        finetune(a.db, a.model, a.windows, a.epochs)


if __name__ == "__main__":
    main()
