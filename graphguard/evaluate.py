"""Phase-1 model evaluation: accuracy, precision, recall, F1 and ROC-AUC.

    python -m graphguard.evaluate [--windows 60] [--seed 500]

Generates fresh QuickCart windows (a different seed from training), some benign and some with
random mixes of attacks A/B/C at random strengths, including stealthy low-volume ones. Ground
truth comes from the simulator's labels; detectors never see them.

A node is a true positive when it was used by the attacker (attacking token / compromised service)
or when most of its traffic in the window is attack traffic. User nodes are identity anchors and
are not scored.

Compared detectors:
  z-score baseline   per-node statistics only, no graph (classic anomaly detection)
  GNN only           GraphSAGE risk from features + neighbourhood
  Graph Guard        full system: GNN + graph novelty + shadow-API inventory
"""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter, defaultdict

from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score

from . import config
from .attack_paths import find_paths, path_labels, path_tensors
from .graph_builder import caller_id, endpoint_id, service_id
from .pipeline import load_engine, records_to_graph
from .scenarios import attack_windows
from .simulator import QuickCartSimulator

SCORED_TYPES = ("token", "service", "endpoint")


def label_nodes(G, events) -> dict[str, str | None]:
    total, attack = Counter(), defaultdict(Counter)
    attackers = {}
    for ev in events:
        keys = [endpoint_id(*ev.endpoint), service_id(ev.service), caller_id(ev)]
        for k in keys:
            total[k] += 1
            if ev.attack:
                attack[k][ev.attack] += 1
        if ev.attack:
            attackers[caller_id(ev)] = ev.attack
    labels = {}
    for n, d in G.nodes(data=True):
        if d["ntype"] not in SCORED_TYPES or d.get("ghost"):
            continue
        if n in attackers:
            labels[n] = attackers[n]
        elif total[n] and sum(attack[n].values()) / total[n] > 0.5:
            labels[n] = attack[n].most_common(1)[0][0]
        else:
            labels[n] = None
    return labels


def make_windows(n: int, seed: int):
    sim = QuickCartSimulator(n_users=config.N_USERS, seed=seed)
    rnd = random.Random(seed)
    for _i in range(n):
        if rnd.random() < 0.25:
            attacks = ()
        else:
            attacks = tuple(a for a in "ABC" if rnd.random() < 0.5) or (rnd.choice("ABC"),)
        kwargs = {
            "A": {"volume": rnd.choice([rnd.randint(10, 40), rnd.randint(40, 400)])},
            "B": {"calls": rnd.randint(1, 5), "probes": rnd.randint(0, 3)},
            "C": {"calls": rnd.randint(1, 30)},
        }
        yield attacks, sim.window(sim.random_start(), config.WINDOW_MINUTES, attacks=attacks, attack_kwargs=kwargs)


def metrics(y_true, scores, threshold):
    y_pred = [s >= threshold for s in scores]
    out = {
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
    }
    out["roc_auc"] = roc_auc_score(y_true, scores) if len(set(y_true)) > 1 else float("nan")
    return out


def heuristic_edge_prob(G, u, v) -> float:
    """The pre-GNN attack-path logic: follow any edge out of a risky node."""
    e = G.edges[u, v]
    return e.get("risk", 0.0) if e["etype"] == "calls" else G.nodes[u].get("risk", 0.0)


def evaluate_paths(engine, n: int, seed: int) -> dict:
    """Attack-path GNN vs heuristic on fresh labelled windows (different seed from training)."""
    y, p_gnn, p_heur = [], [], []
    future_true = future_gnn = future_heur = 0
    pred_gnn = pred_heur = correct_gnn = correct_heur = 0
    chains = chains_found = 0
    for combo, records, truth in attack_windows(n, seed):
        G, events = records_to_graph(records, engine.policy)
        if G.number_of_nodes() == 0:
            continue
        engine.score_graph(G)
        pt = path_tensors(G, engine.model.scaler)
        labels = path_labels(G, events, truth, pt.keys).tolist()
        probs = engine.path_model.edge_probabilities(G, engine.model.scaler)
        for (u, v), lab in zip(pt.keys, labels):
            gp, hp = probs[(u, v)], heuristic_edge_prob(G, u, v)
            y.append(bool(lab))
            p_gnn.append(gp)
            p_heur.append(hp)
            if G.edges[u, v]["etype"] != "calls":   # hops that have not happened yet
                future_true += lab
                future_gnn += lab and gp >= 0.5
                future_heur += lab and hp >= 0.5
                pred_gnn += gp >= 0.5
                pred_heur += hp >= 0.5
                correct_gnn += lab and gp >= 0.5
                correct_heur += lab and hp >= 0.5
        if "D1" in combo:
            chains += 1
            pivots = {(endpoint_id(*ep), service_id(pv)) for ep, pv in truth["pivots"]}
            paths = find_paths(G, probs, engine.alert_threshold)
            hit = any((a, b) in pivots for path in paths for a, b in zip(path["nodes"], path["nodes"][1:]))
            chains_found += hit
    thr = 0.5
    res = {"edges": len(y), "positives": sum(y),
           "gnn": metrics(y, p_gnn, thr), "heuristic": metrics(y, p_heur, thr),
           "next_hop": {
               "true_future_hops": future_true,
               "gnn_recall": future_gnn / max(future_true, 1), "heuristic_recall": future_heur / max(future_true, 1),
               "gnn_precision": correct_gnn / max(pred_gnn, 1), "heuristic_precision": correct_heur / max(pred_heur, 1),
           },
           "stage1_chains": chains, "stage1_pivot_in_top_paths": chains_found / max(chains, 1)}
    return res


def print_paths(res: dict) -> None:
    print(f"\nATTACK-PATH GNN  ({res['edges']} candidate hops, {res['positives']} on attacker paths)")
    print(f"{'detector':18s} {'accuracy':>9s} {'precision':>10s} {'recall':>8s} {'F1':>7s} {'ROC-AUC':>8s}")
    for name, key in (("heuristic (old)", "heuristic"), ("attack-path GNN", "gnn")):
        m = res[key]
        print(f"{name:18s} {m['accuracy']:9.3f} {m['precision']:10.3f} {m['recall']:8.3f} {m['f1']:7.3f} {m['roc_auc']:8.3f}")
    nh = res["next_hop"]
    print(f"predicting hops not yet taken ({nh['true_future_hops']} true):  "
          f"GNN precision {nh['gnn_precision']:.3f} recall {nh['gnn_recall']:.3f}   |   "
          f"heuristic precision {nh['heuristic_precision']:.3f} recall {nh['heuristic_recall']:.3f}")
    print(f"stage-1 lateral chains whose pivot appears in the top paths: "
          f"{res['stage1_pivot_in_top_paths']:.3f} of {res['stage1_chains']}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--windows", type=int, default=60)
    p.add_argument("--path-windows", type=int, default=120)
    p.add_argument("--seed", type=int, default=500)
    p.add_argument("--only", choices=["anomaly", "paths"])
    a = p.parse_args()

    engine = load_engine()
    out_path = config.REPORTS_DIR / "evaluation.json"
    saved = json.loads(out_path.read_text()) if out_path.exists() else {}
    if a.only != "anomaly":
        saved["attack_paths"] = res = evaluate_paths(engine, a.path_windows, a.seed + 400)
        print_paths(res)
        config.REPORTS_DIR.mkdir(exist_ok=True)
        out_path.write_text(json.dumps(saved, indent=2))
    if a.only == "paths":
        print(f"\nsaved {out_path}")
        return
    rows = []  # (label, attack, zscore, gnn, system)
    attack_mix = Counter()
    for attacks, records in make_windows(a.windows, a.seed):
        attack_mix[attacks or ("benign",)] += 1
        G, events = records_to_graph(records)
        if G.number_of_nodes() == 0:
            continue
        engine.score_graph(G)
        for n, lab in label_nodes(G, events).items():
            d = G.nodes[n]
            rows.append((lab is not None, lab, d["zscore_risk"], d["gnn_risk"], d["risk"]))

    y = [r[0] for r in rows]
    thr = config.ALERT_THRESHOLD
    results = {name: metrics(y, [r[i] for r in rows], thr)
               for name, i in (("z-score baseline", 2), ("GNN only", 3), ("Graph Guard", 4))}

    print(f"\n{a.windows} windows, {len(rows)} scored nodes ({sum(y)} attack, {len(y) - sum(y)} benign), "
          f"alert threshold {thr}")
    print(f"{'detector':18s} {'accuracy':>9s} {'precision':>10s} {'recall':>8s} {'F1':>7s} {'ROC-AUC':>8s}")
    for name, m in results.items():
        print(f"{name:18s} {m['accuracy']:9.3f} {m['precision']:10.3f} {m['recall']:8.3f} {m['f1']:7.3f} {m['roc_auc']:8.3f}")

    print("\nrecall per attack type (Graph Guard / GNN only / z-score):")
    per_attack = {}
    for atk in "ABC":
        sel = [r for r in rows if r[1] == atk]
        if sel:
            rec = [sum(r[i] >= thr for r in sel) / len(sel) for i in (4, 3, 2)]
            per_attack[atk] = {"nodes": len(sel), "graph_guard": rec[0], "gnn": rec[1], "zscore": rec[2]}
            print(f"  attack {atk}: {len(sel):3d} nodes   {rec[0]:.3f} / {rec[1]:.3f} / {rec[2]:.3f}")

    config.REPORTS_DIR.mkdir(exist_ok=True)
    saved.update({
        "windows": a.windows, "seed": a.seed, "threshold": thr, "nodes": len(rows), "positives": sum(y),
        "attack_mix": {"+".join(k): v for k, v in attack_mix.items()},
        "results": results, "recall_per_attack": per_attack,
    })
    out_path.write_text(json.dumps(saved, indent=2))
    print(f"\nsaved {out_path}")


if __name__ == "__main__":
    main()
