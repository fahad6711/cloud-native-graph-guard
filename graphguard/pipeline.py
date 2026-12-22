"""The whole analysis for one window: CONNECT -> CHECK -> CATCH -> decide."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from typing import Callable

import networkx as nx
import numpy as np

from . import config, threats, zero_trust
from .attack_paths import AttackPathModel, find_paths, path_labels, path_tensors, predicted_next_hops
from .collector import Collector, Event
from .features import FEATURE_LABELS, FEATURE_NAMES, compute_features, inverse
from .graph_builder import build_graph, caller_id
from .incidents import build_incidents
from .model import PEERS, REQUESTS, GraphGuardModel
from .policy import QUICKCART, SecurityPolicy
from .scenarios import attack_windows
from .simulator import QuickCartSimulator


def records_to_graph(records: list[dict], policy: SecurityPolicy = QUICKCART) -> tuple[nx.DiGraph, list[Event]]:
    """Fresh collector -> graph with features. Used for training and evaluation windows."""
    events = Collector().ingest(records)
    return events_to_graph(events, policy), events


def events_to_graph(events: list[Event], policy: SecurityPolicy = QUICKCART) -> nx.DiGraph:
    G = build_graph(events, policy)
    compute_features(G, events)
    return G


def benign_graphs(n: int, seed: int, n_users: int = config.N_USERS, minutes: int = config.WINDOW_MINUTES):
    sim = QuickCartSimulator(n_users=n_users, seed=seed)
    return [records_to_graph(sim.window(sim.random_start(), minutes))[0] for _ in range(n)]


def train_default_model(seed: int = 1, windows: int = config.TRAIN_WINDOWS,
                        calibration: int = config.CALIBRATION_WINDOWS, epochs: int = config.TRAIN_EPOCHS,
                        log: Callable[[str], None] = print) -> GraphGuardModel:
    log(f"generating {windows} benign training windows and {calibration} calibration windows ...")
    train = benign_graphs(windows, seed)
    calib = benign_graphs(calibration, seed + 100)
    log("training GraphSAGE (masked feature reconstruction + link prediction) ...")
    return GraphGuardModel.train(train, calib, epochs=epochs, seed=seed, log=log)


def load_or_train(path=config.MODEL_PATH, log: Callable[[str], None] = print) -> GraphGuardModel:
    if path.exists():
        return GraphGuardModel.load(path)
    log(f"no model at {path}; training one now (about a minute) ...")
    model = train_default_model(log=log)
    model.save(path)
    log(f"saved model to {path}")
    return model


def path_samples(engine: "GuardEngine", n: int, seed: int, mix=None):
    """Labelled attack windows -> (tensors, labels) for the attack-path GNN."""
    out = []
    for _, records, truth in attack_windows(n, seed, **({"mix": mix} if mix else {})):
        G, events = records_to_graph(records, engine.policy)
        if G.number_of_nodes() == 0:
            continue
        engine.score_graph(G)
        pt = path_tensors(G, engine.model.scaler)
        out.append((pt, path_labels(G, events, truth, pt.keys)))
    return out


def train_path_model(engine: "GuardEngine", windows: int = config.PATH_TRAIN_WINDOWS, seed: int = 3,
                     epochs: int = config.PATH_TRAIN_EPOCHS, log: Callable[[str], None] = print) -> AttackPathModel:
    log(f"generating {windows} labelled attack windows for the attack-path GNN ...")
    samples = path_samples(engine, windows, seed)
    log("training attack-path GNN (GraphSAGE edge classifier) ...")
    return AttackPathModel.train(samples, epochs=epochs, seed=seed, log=log)


def load_engine(log: Callable[[str], None] = print, policy: SecurityPolicy = QUICKCART) -> "GuardEngine":
    """Anomaly GNN + attack-path GNN, training whichever is missing."""
    engine = GuardEngine(load_or_train(config.MODEL_PATH, log=log), policy=policy)
    if config.PATH_MODEL_PATH.exists():
        engine.path_model = AttackPathModel.load(config.PATH_MODEL_PATH)
    else:
        log(f"no attack-path model at {config.PATH_MODEL_PATH}; training one now ...")
        engine.path_model = train_path_model(engine, log=log)
        engine.path_model.save(config.PATH_MODEL_PATH)
    return engine


def _explain(model: GraphGuardModel, d: dict, feat_err: dict, top: int = 3) -> tuple[list[str], dict]:
    """Evidence = features that deviate most from both the GNN's context prediction and the benign
    baseline for this node type. 'normal' is the typical benign value for the type."""
    z = model.scaler.transform(d["ntype"], d["x"])
    typical = model.scaler.inverse(d["ntype"], np.zeros_like(z))
    normal = {name: max(0.0, inverse(name, float(v))) for name, v in zip(FEATURE_NAMES, typical)}
    # Rank by what can raise risk (model.scoring_error): the model's error, plus deviation from typical
    # in the scored direction. A value *below* typical never adds risk (except few partners while busy),
    # so it must never be given as the reason for a block.
    focused = z[PEERS] < 0 and z[REQUESTS] > 0
    score = {name: feat_err[name] + (float(z[i]) ** 2 if z[i] > 0 or (i == PEERS and focused) else 0.0)
             for i, name in enumerate(FEATURE_NAMES)}
    lines = [f"{FEATURE_LABELS[name]}: {d['raw'][name]:.3g} (normal ≈ {normal[name]:.2g})"
             for name, _ in sorted(score.items(), key=lambda kv: -kv[1])[:top]]
    return lines, normal


class GuardEngine:
    def __init__(self, model: GraphGuardModel, alert_threshold: float = config.ALERT_THRESHOLD,
                 policy: SecurityPolicy = QUICKCART, path_model: AttackPathModel | None = None):
        self.model = model
        self.alert_threshold = alert_threshold
        self.policy = policy
        self.path_model = path_model
        self.known_ips: dict[str, set[str]] = {}  # point at Collector.known_ips for IP decisions

    def score_graph(self, G: nx.DiGraph) -> None:
        """Attach gnn_risk / risk / explanation to nodes and risk / novel to call edges."""
        s = self.model.score(G)
        for u, v, e in G.edges(data=True):
            if e["etype"] != "calls":
                e["risk"] = 0.0
                continue
            gnn = s.edge_risk.get((u, v), 0.0)
            if self.policy.unknown_role_allowed:
                # learned policy = the whole baseline: a call is new exactly when this identity never
                # made it (or the endpoint never answered) during the baseline period
                ep, caller = G.nodes[v], G.nodes[u]
                principal = caller.get("principal") or caller.get("service")
                novel = (not e["authorized"]
                         or not self.policy.is_documented((ep["service"], ep["method"], ep["template"]))
                         or principal not in self.policy.allowed)   # first-seen identity
            else:
                novel = self.model.is_novel_edge(G, u, v)
            e.update(gnn_risk=round(gnn, 3), link_prob=round(s.edge_prob.get((u, v), 1.0), 3), novel=novel,
                     risk=max(gnn, config.NOVEL_EDGE_RISK if novel else 0.0))

        for n, d in G.nodes(data=True):
            if d.get("ghost"):  # permitted but idle in this window: nothing to score
                d.update(gnn_risk=0.0, zscore_risk=0.0, explanation=[], expected={}, risk=0.0, flags=["no traffic"])
                continue
            d["gnn_risk"] = s.node_risk[n]
            d["zscore_risk"] = s.zscore_risk[n]
            d["explanation"], d["expected"] = _explain(self.model, d, s.feature_error[n])
            risk, flags = s.node_risk[n], []
            calls = [(v, G.edges[n, v]) for v in G.successors(n) if G.edges[n, v]["etype"] == "calls"]
            for _v, e in calls:
                # Link prediction is reliable for stable identities (services); for short-lived
                # customer tokens only structural surprises (new / unauthorized links) count.
                trusted = d["ntype"] == "service" or e["novel"] or not e["authorized"]
                if trusted and e["risk"] > risk:
                    risk = e["risk"]
                if e["novel"]:
                    flags.append("new link")
                if not e["authorized"]:
                    flags.append("unauthorized call")
            if d["ntype"] == "endpoint" and not d["documented"]:
                flags.append("shadow API" if d["ok_responses"] else "undocumented path")
                risk = max(risk, config.SHADOW_RISK if d["ok_responses"] else config.NOVEL_EDGE_RISK)
            if any(e["novel"] or not e["authorized"] for _, e in calls):
                bad = [G.nodes[v]["label"] for v, e in calls if e["novel"] or not e["authorized"]]
                d["explanation"].insert(0, "calls " + ", ".join(sorted(set(bad))) + " (never seen / not allowed)")
            if d["ntype"] in ("token", "service") and (d.get("principal") or d.get("service")) in self.policy.managed:
                d["managed"] = True   # the cloud provider's own service: scored and shown, never blocked
                flags.append("provider-managed")
            d["risk"] = risk
            d["flags"] = sorted(set(flags))

        for n, d in G.nodes(data=True):
            if d["ntype"] == "user":
                tokens = [G.nodes[t]["risk"] for t in G.successors(n)]
                d["risk"] = max([d["risk"], *tokens])

    def analyze(self, events: list[Event]) -> dict:
        G = events_to_graph(events, self.policy)
        report = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "window": {
                "events": len(events),
                "start": min((e.ts for e in events), default=None),
                "end": max((e.ts for e in events), default=None),
            },
            "nodes": [], "edges": [], "alerts": [], "attack_paths": [], "decisions": [],
            "next_hops": [], "incidents": [],
            "shadow_apis": {"shadow": [], "probed": [], "documented_without_traffic": []},
        }
        for k in ("start", "end"):
            if report["window"][k]:
                report["window"][k] = report["window"][k].isoformat(timespec="seconds")
        if G.number_of_nodes() == 0:
            return report

        self.score_graph(G)
        shadow = threats.shadow_inventory(G, self.policy)
        report["shadow_apis"] = shadow
        report["alerts"] = sorted(
            threats.find_anomalies(G, self.alert_threshold) + threats.shadow_alerts(shadow, config.SHADOW_RISK),
            key=lambda a: -a["risk"])
        report["next_hops"] = []
        if self.path_model:
            probs = self.path_model.edge_probabilities(G, self.model.scaler)
            for (u, v), p in probs.items():
                G.edges[u, v]["path_prob"] = p
            report["attack_paths"] = find_paths(G, probs, self.alert_threshold)
            report["next_hops"] = predicted_next_hops(G, probs)
        else:
            report["attack_paths"] = threats.find_attack_paths(G, self.alert_threshold)
        by_caller: dict[str, Counter] = defaultdict(Counter)
        callers_by_ip: dict[str, set] = defaultdict(set)
        for ev in events:
            c = caller_id(ev)
            by_caller[c][ev.src_ip] += 1
            callers_by_ip[ev.src_ip].add(c)
        ip_ctx = {"by_caller": by_caller, "callers": callers_by_ip, "known": self.known_ips}
        report["decisions"] = zero_trust.decide(G, shadow, ip_ctx, declared_policy=not self.policy.unknown_role_allowed)
        report["incidents"] = build_incidents(G, self.policy, report, self.alert_threshold)
        report["nodes"] = [{
            "id": n, "label": d["label"], "ntype": d["ntype"], "risk": round(d["risk"], 3),
            "gnn_risk": round(d["gnn_risk"], 3), "flags": d["flags"], "explanation": d["explanation"],
            "raw": {k: round(v, 3) for k, v in d["raw"].items()},
            **({"documented": d["documented"]} if d["ntype"] == "endpoint" else {}),
        } for n, d in G.nodes(data=True)]
        report["edges"] = [{
            "source": u, "target": v, "etype": e["etype"], "count": e.get("count", 0),
            "risk": round(e.get("risk", 0.0), 3), "authorized": e.get("authorized", True),
            "novel": e.get("novel", False), "path_prob": round(e.get("path_prob", 0.0), 3),
        } for u, v, e in G.edges(data=True)]
        self.last_graph = G
        return report
