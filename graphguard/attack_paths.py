"""Phase 2: GNN-based attack-path calculation (after SPGNN-API, Jmal et al., IEEE TIFS 2024).

Why a second GNN? The anomaly GNN says *which nodes* look wrong. Attack-path calculation needs to say
*which hops* an attacker will use, including hops that have not happened yet:

    product service --calls--> GET /orders/{id} --served_by--> order service --allowed--> POST /pay
       observed exploit           predicted pivot: order is now compromised    predicted next hop

`AttackPathNet` is a GraphSAGE encoder over the whole interaction graph, policy (`allowed`) edges
included, plus an edge classifier giving P(edge is part of the attacker's path). It is trained with
supervision on simulated attack windows, where stage-1 lateral-movement windows are labelled with the
pivots and permissions the attacker will use in stage 2. That is what lets it predict paths before
they are exploited.

Inputs are z-scored behaviour, node type, anomaly risk and structural flags, with no service or
endpoint names. The model therefore transfers to environments it was not trained on (e.g. AWS
CloudTrail), as SPGNN-API argues.

Paths: every candidate edge gets cost -log p; Dijkstra from each high-risk identity to every sensitive
endpoint gives the most probable path, and path probability = risk(source) x product of hop
probabilities.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import networkx as nx
import numpy as np
import torch
import torch.nn.functional as F
from torch import nn
from torch_geometric.nn import SAGEConv

from .collector import Event
from .features import NODE_TYPES
from .graph_builder import caller_id, endpoint_id, service_id
from .model import N_FEAT, N_TYPES, FeatureScaler

CANDIDATE_TYPES = ("calls", "allowed", "served_by")
MP_TYPES = ("calls", "allowed", "served_by", "owns")
NODE_IN = N_FEAT + N_TYPES + 4
EDGE_IN = len(CANDIDATE_TYPES) + 4
Z_CLIP = 8.0


# ---------------------------------------------------------------- tensors

@dataclass
class PathTensors:
    nodes: list[str]
    x: torch.Tensor
    edge_index: torch.Tensor   # message passing, all types, both directions
    cand: torch.Tensor         # candidate hops, directed
    edge_attr: torch.Tensor
    keys: list[tuple[str, str]]


def path_tensors(G: nx.DiGraph, scaler: FeatureScaler) -> PathTensors:
    """G must already be scored by GuardEngine.score_graph (risk / novel attributes)."""
    nodes = list(G.nodes)
    idx = {n: i for i, n in enumerate(nodes)}
    x = np.zeros((len(nodes), NODE_IN), dtype=np.float32)
    for i, n in enumerate(nodes):
        d = G.nodes[n]
        t = d["ntype"]
        x[i, :N_FEAT] = np.clip(scaler.transform(t, d["x"]), -Z_CLIP, Z_CLIP)
        x[i, N_FEAT + NODE_TYPES.index(t)] = 1.0
        x[i, N_FEAT + N_TYPES] = d.get("risk", 0.0)
        x[i, N_FEAT + N_TYPES + 1] = float(t == "endpoint" and not d.get("documented", True) and d.get("ok_responses", 0) > 0)
        x[i, N_FEAT + N_TYPES + 2] = float(d.get("sensitive", False))
        x[i, N_FEAT + N_TYPES + 3] = float(d.get("documented", True))
    mp, cand, attr, keys = [], [], [], []
    for u, v, e in G.edges(data=True):
        et = e["etype"]
        if et in MP_TYPES:
            mp += [(idx[u], idx[v]), (idx[v], idx[u])]
        if et in CANDIDATE_TYPES:
            cand.append((idx[u], idx[v]))
            keys.append((u, v))
            a = [0.0] * EDGE_IN
            a[CANDIDATE_TYPES.index(et)] = 1.0
            a[3] = float(e.get("authorized", True))
            a[4] = math.log1p(e.get("count", 0))
            a[5] = float(e.get("novel", False))
            a[6] = e.get("risk", 0.0) if et == "calls" else 0.0
            attr.append(a)

    def as_index(pairs):
        return torch.tensor(pairs, dtype=torch.long).t().contiguous() if pairs else torch.empty((2, 0), dtype=torch.long)

    return PathTensors(nodes, torch.from_numpy(x), as_index(mp), as_index(cand),
                       torch.tensor(attr, dtype=torch.float32) if attr else torch.empty((0, EDGE_IN)), keys)


def path_labels(G: nx.DiGraph, events: list[Event], truth: dict, keys: list[tuple[str, str]]) -> torch.Tensor:
    """Ground truth: the hops the attacker uses now, or will use next (simulation only)."""
    attack_calls = {(caller_id(ev), endpoint_id(*ev.endpoint)) for ev in events if ev.attack}
    attackers = {u for u, _ in attack_calls}
    owned = {service_id(s) for s in truth.get("compromised", set()) | truth.get("future", set())}
    pivots = {(endpoint_id(*ep), service_id(p)) for ep, p in truth.get("pivots", [])}
    y = []
    for u, v in keys:
        et = G.edges[u, v]["etype"]
        if et == "calls":
            y.append((u, v) in attack_calls)
        elif et == "served_by":
            y.append((u, v) in pivots)
        else:  # allowed: the permissions of an identity the attacker controls
            y.append(u in owned or (u in attackers and G.nodes[u]["ntype"] == "token" and G.nodes[v].get("sensitive", False)))
    return torch.tensor(y, dtype=torch.float32)


# ---------------------------------------------------------------- network

class AttackPathNet(nn.Module):
    def __init__(self, hidden: int = 64, dropout: float = 0.1):
        super().__init__()
        self.conv1 = SAGEConv(NODE_IN, hidden)
        self.conv2 = SAGEConv(hidden, hidden)
        self.edge_mlp = nn.Sequential(nn.Linear(2 * hidden + EDGE_IN, hidden), nn.ReLU(), nn.Linear(hidden, 1))
        self.dropout = dropout

    def forward(self, pt: PathTensors) -> torch.Tensor:
        h = F.relu(self.conv1(pt.x, pt.edge_index))
        h = F.dropout(h, self.dropout, self.training)
        h = F.relu(self.conv2(h, pt.edge_index))
        c = pt.cand
        return self.edge_mlp(torch.cat([h[c[0]], h[c[1]], pt.edge_attr], dim=1)).squeeze(-1)


# ---------------------------------------------------------------- model wrapper

class AttackPathModel:
    def __init__(self, net: AttackPathNet, meta: dict | None = None):
        self.net = net
        self.meta = meta or {}

    @classmethod
    def train(cls, samples: list[tuple[PathTensors, torch.Tensor]], epochs: int = 40, seed: int = 0,
              log: Callable[[str], None] = print, init: AttackPathNet | None = None, lr: float = 3e-3) -> "AttackPathModel":
        """init: start from these weights (fine-tuning) instead of a fresh network."""
        torch.manual_seed(seed)
        rnd = random.Random(seed)
        samples = [s for s in samples if s[0].cand.size(1) > 0]
        pos = sum(float(y.sum()) for _, y in samples)
        neg = sum(len(y) for _, y in samples) - pos
        pos_weight = torch.tensor(min(neg / max(pos, 1.0), 20.0))
        net = AttackPathNet()
        if init is not None:
            net.load_state_dict(init.state_dict())
        opt = torch.optim.Adam(net.parameters(), lr=lr, weight_decay=1e-4)
        sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(epochs, 1), eta_min=min(1e-4, lr))
        for epoch in range(1, epochs + 1):
            net.train()
            rnd.shuffle(samples)
            total = 0.0
            for pt, y in samples:
                loss = F.binary_cross_entropy_with_logits(net(pt), y, pos_weight=pos_weight)
                opt.zero_grad()
                loss.backward()
                nn.utils.clip_grad_norm_(net.parameters(), 1.0)
                opt.step()
                total += loss.item()
            sched.step()
            if epoch == 1 or epoch % 10 == 0 or epoch == epochs:
                log(f"epoch {epoch:3d}  path-edge loss {total / len(samples):.4f}")
        return cls(net, {"epochs": epochs, "windows": len(samples), "positives": pos, "negatives": neg, "seed": seed})

    @torch.no_grad()
    def edge_probabilities(self, G: nx.DiGraph, scaler: FeatureScaler) -> dict[tuple[str, str], float]:
        self.net.eval()
        pt = path_tensors(G, scaler)
        if pt.cand.size(1) == 0:
            return {}
        p = torch.sigmoid(self.net(pt)).tolist()
        return dict(zip(pt.keys, p))

    def save(self, path: Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        torch.save({"state_dict": self.net.state_dict(), "meta": self.meta}, path)

    @classmethod
    def load(cls, path: Path) -> "AttackPathModel":
        ckpt = torch.load(Path(path), weights_only=True)
        net = AttackPathNet()
        net.load_state_dict(ckpt["state_dict"])
        net.eval()
        return cls(net, ckpt.get("meta"))


# ---------------------------------------------------------------- path search

def find_paths(G: nx.DiGraph, probs: dict[tuple[str, str], float], risk_threshold: float,
               max_hops: int = 5, limit: int = 8, min_prob: float = 0.05, hop_threshold: float = 0.5) -> list[dict]:
    """Most probable attacker path from every high-risk identity to every sensitive endpoint."""
    H = nx.DiGraph()
    for (u, v), p in probs.items():
        H.add_edge(u, v, p=p, w=-math.log(max(p, 1e-4)))
    sources = [n for n, d in G.nodes(data=True)
               if d["ntype"] in ("token", "service") and d.get("risk", 0) >= risk_threshold and n in H
               and not d.get("managed")]   # the provider's own services are not attacker footholds
    targets = {n for n, d in G.nodes(data=True) if d["ntype"] == "endpoint" and d.get("sensitive") and n in H}
    # Taking over another service is an attacker goal in itself (lateral movement), and any call the
    # GNN attributes to the attacker is a target even when no keyword marks the API as sensitive.
    takeovers = {v for (u, v), p in probs.items() if G.edges[u, v]["etype"] == "served_by" and p >= hop_threshold}
    targets |= {v for (u, v), p in probs.items() if G.edges[u, v]["etype"] == "calls" and p >= hop_threshold}
    found = []
    for s in sources:
        r0 = G.nodes[s]["risk"]
        dist, paths = nx.single_source_dijkstra(H, s, weight="w", cutoff=-math.log(min_prob / max(r0, 1e-6)))
        for t in (targets | takeovers) & paths.keys():
            p = paths[t]
            if t == s or len(p) - 1 > max_hops:
                continue
            # (a predicted takeover of t's owner service is reported as its own path)
            hops = []
            for a, b in zip(p, p[1:]):
                e = G.edges[a, b]
                hp = probs.get((a, b), 0.0)
                status = "observed" if e["etype"] == "calls" else ("predicted" if hp >= hop_threshold else "possible")
                hops.append({"from": G.nodes[a]["label"], "to": G.nodes[b]["label"], "etype": e["etype"],
                             "p": round(hp, 3), "status": status,
                             "authorized": e.get("authorized", True)})
            prob = r0 * math.exp(-sum(H.edges[a, b]["w"] for a, b in zip(p, p[1:])))
            found.append({
                "nodes": p, "labels": [G.nodes[x]["label"] for x in p], "hops": hops,
                "probability": round(prob, 3), "score": round(prob, 3),
                "kind": "predicted" if any(h["status"] == "predicted" for h in hops) else "observed",
                "unauthorized_hop": any(not h["authorized"] for h in hops if h["etype"] == "calls"),
                "target": G.nodes[t]["label"], "source": G.nodes[s]["label"],
            })
    found.sort(key=lambda x: (-x["probability"], len(x["nodes"])))
    out, seen = [], set()
    for f in found:
        key = tuple(f["nodes"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out[:limit]


def predicted_next_hops(G: nx.DiGraph, probs: dict[tuple[str, str], float], hop_threshold: float = 0.5) -> list[dict]:
    """Hops the model expects the attacker to take that have not been observed yet."""
    out = []
    for (u, v), p in probs.items():
        et = G.edges[u, v]["etype"]
        if et != "calls" and p >= hop_threshold:
            out.append({"from": G.nodes[u]["label"], "to": G.nodes[v]["label"], "from_id": u, "to_id": v,
                        "etype": et, "p": round(p, 3),
                        "meaning": "attacker likely takes over this service" if et == "served_by"
                        else "attacker likely uses this permission next"})
    return sorted(out, key=lambda x: -x["p"])
