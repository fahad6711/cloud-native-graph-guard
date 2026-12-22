"""Step 5: GNN-Based Security Analysis (PyTorch Geometric).

A two-layer GraphSAGE encoder learns what normal QuickCart traffic looks like, trained only on
benign windows (self-supervised, so no attack labels are needed):

  * Masked feature reconstruction (GraphMAE-style): hide a node's own behaviour and predict it
    from its neighbourhood. A node that behaves unlike anything its context explains (a token
    reading 400 orders) gets a large reconstruction error.
  * Link prediction: predict which caller -> endpoint calls are plausible. A call that the model
    finds implausible (Product -> /pay) gets a low probability.

Raw errors are calibrated on held-out benign windows so that the 99th-percentile benign error maps
to risk 0.5:   risk = 1 - 0.5 ** (error / p99_error)
"""

from __future__ import annotations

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

from .features import FEATURE_NAMES, NODE_TYPES, inverse
from .graph_builder import active_subgraph

N_FEAT = len(FEATURE_NAMES)
PEERS, REQUESTS = FEATURE_NAMES.index("distinct_peers"), FEATURE_NAMES.index("requests_out")
N_TYPES = len(NODE_TYPES)
GNN_EDGE_TYPES = ("calls", "owns", "served_by")
CALLER_TYPES = ("token", "service")
SCORE_FOLDS = 4
STD_FLOOR = 0.2


def scoring_error(diff: torch.Tensor) -> torch.Tensor:
    """Squared anomaly error per feature from diff = observed - predicted (scaled; scaling is monotonic).

    One-sided: only *more* than the neighbourhood predicts is suspicious, so a user who goes quiet,
    logs off mid-window or has a short session never looks compromised. One exception keeps the BOLA
    fingerprint: talking to *fewer* partners than expected while being at least as busy as expected
    (many requests concentrated on one endpoint = enumeration). Narrow and quiet is just a short visit."""
    err = diff.clamp(min=0)
    focused = (diff[:, PEERS] < 0) & (diff[:, REQUESTS] > 0)
    err[:, PEERS] = torch.where(focused, -diff[:, PEERS], err[:, PEERS])
    return err ** 2


def risk_from_error(err: float, threshold: float) -> float:
    return float(min(0.999, 1.0 - 0.5 ** (max(err, 0.0) / max(threshold, 1e-6))))


# ---------------------------------------------------------------- preprocessing

class FeatureScaler:
    """Per-node-type standardisation of the behaviour features."""

    def __init__(self, mean: dict, std: dict):
        self.mean = {t: np.asarray(v, dtype=np.float32) for t, v in mean.items()}
        self.std = {t: np.asarray(v, dtype=np.float32) for t, v in std.items()}

    @classmethod
    def fit(cls, graphs: list[nx.DiGraph]) -> "FeatureScaler":
        rows = {t: [] for t in NODE_TYPES}
        for G in graphs:
            for _, d in G.nodes(data=True):
                if not d.get("ghost") and not d.get("suspect"):
                    rows[d["ntype"]].append(d["x"])
        mean, std = {}, {}
        for t in NODE_TYPES:
            a = np.asarray(rows[t], dtype=np.float32) if rows[t] else np.zeros((1, N_FEAT), np.float32)
            mean[t] = a.mean(0)
            std[t] = np.maximum(a.std(0), STD_FLOOR)
        return cls(mean, std)

    def transform(self, ntype: str, x) -> np.ndarray:
        return (np.asarray(x, dtype=np.float32) - self.mean[ntype]) / self.std[ntype]

    def inverse(self, ntype: str, z: np.ndarray) -> np.ndarray:
        return z * self.std[ntype] + self.mean[ntype]

    def to_dict(self) -> dict:
        return {"mean": {t: v.tolist() for t, v in self.mean.items()},
                "std": {t: v.tolist() for t, v in self.std.items()}}


class Vocab:
    """Stable identities for services and endpoints. 0 = tokens/users, 1 = never seen before."""

    def __init__(self, names: list[str]):
        self.names = list(names)
        self.index = {n: i + 2 for i, n in enumerate(self.names)}

    @classmethod
    def from_graphs(cls, graphs: list[nx.DiGraph]) -> "Vocab":
        names = {n for G in graphs for n, d in G.nodes(data=True)
                 if d["ntype"] in ("service", "endpoint") and not d.get("ghost")}
        return cls(sorted(names))

    def __len__(self) -> int:
        return len(self.names) + 2

    def lookup(self, node: str, ntype: str) -> int:
        if ntype not in ("service", "endpoint"):
            return 0
        return self.index.get(node, 1)

    def known(self, node: str) -> bool:
        return node in self.index


@dataclass
class GraphTensors:
    nodes: list[str]
    ntypes: list[str]
    x: torch.Tensor           # (n, N_FEAT + N_TYPES): standardised features + type one-hot
    ids: torch.Tensor         # (n,) vocab index
    base_edges: torch.Tensor  # owns + served_by, both directions
    call_edges: torch.Tensor  # caller -> endpoint, directed
    callers: torch.Tensor
    endpoints: torch.Tensor
    trusted: torch.Tensor     # False for baseline nodes suspected of being attackers (robust training)

    def edge_index(self, calls: torch.Tensor) -> torch.Tensor:
        return torch.cat([self.base_edges, calls, calls.flip(0)], dim=1)


def tensorize(G: nx.DiGraph, scaler: FeatureScaler, vocab: Vocab) -> GraphTensors:
    G = active_subgraph(G)
    nodes = list(G.nodes)
    idx = {n: i for i, n in enumerate(nodes)}
    ntypes = [G.nodes[n]["ntype"] for n in nodes]
    x = np.zeros((len(nodes), N_FEAT + N_TYPES), dtype=np.float32)
    for i, n in enumerate(nodes):
        x[i, :N_FEAT] = scaler.transform(ntypes[i], G.nodes[n]["x"])
        x[i, N_FEAT + NODE_TYPES.index(ntypes[i])] = 1.0
    ids = [vocab.lookup(n, t) for n, t in zip(nodes, ntypes)]
    base, calls = [], []
    for u, v, d in G.edges(data=True):
        if d["etype"] == "calls":
            calls.append((idx[u], idx[v]))
        elif d["etype"] in GNN_EDGE_TYPES:
            base += [(idx[u], idx[v]), (idx[v], idx[u])]

    def as_index(pairs):
        return torch.tensor(pairs, dtype=torch.long).t().contiguous() if pairs else torch.empty((2, 0), dtype=torch.long)

    return GraphTensors(
        nodes=nodes, ntypes=ntypes, x=torch.from_numpy(x), ids=torch.tensor(ids, dtype=torch.long),
        base_edges=as_index(base), call_edges=as_index(calls),
        callers=torch.tensor([i for i, t in enumerate(ntypes) if t in CALLER_TYPES], dtype=torch.long),
        endpoints=torch.tensor([i for i, t in enumerate(ntypes) if t == "endpoint"], dtype=torch.long),
        trusted=torch.tensor([not G.nodes[n].get("suspect", False) for n in nodes], dtype=torch.bool),
    )


# ---------------------------------------------------------------- network

class GraphGuardNet(nn.Module):
    def __init__(self, vocab_size: int, hidden: int = 64, emb: int = 32, id_dim: int = 8, dropout: float = 0.1):
        super().__init__()
        self.id_emb = nn.Embedding(vocab_size, id_dim)
        in_dim = N_FEAT + N_TYPES + 1 + id_dim
        self.conv1 = SAGEConv(in_dim, hidden)
        self.conv2 = SAGEConv(hidden, emb)
        self.feat_head = nn.Sequential(nn.Linear(emb + N_TYPES, hidden), nn.ReLU(), nn.Linear(hidden, N_FEAT))
        self.link_head = nn.Sequential(nn.Linear(2 * emb, hidden), nn.ReLU(), nn.Linear(hidden, 1))
        self.dropout = dropout

    def encode(self, x, mask, ids, edge_index):
        behaviour = x[:, :N_FEAT] * (~mask).unsqueeze(1).float()
        h = torch.cat([behaviour, x[:, N_FEAT:], mask.float().unsqueeze(1), self.id_emb(ids)], dim=1)
        h = F.relu(self.conv1(h, edge_index))
        h = F.dropout(h, self.dropout, self.training)
        return self.conv2(h, edge_index)

    def reconstruct(self, z, x):
        return self.feat_head(torch.cat([z, x[:, N_FEAT:]], dim=1))

    def link_logits(self, z, pairs):
        return self.link_head(torch.cat([z[pairs[0]], z[pairs[1]]], dim=1)).squeeze(-1)


def _negative_pairs(gt: GraphTensors, k: int, gen: torch.Generator) -> torch.Tensor:
    if k == 0 or len(gt.callers) == 0 or len(gt.endpoints) == 0:
        return torch.empty((2, 0), dtype=torch.long)
    existing = set(map(tuple, gt.call_edges.t().tolist()))
    u = gt.callers[torch.randint(len(gt.callers), (k * 3,), generator=gen)]
    v = gt.endpoints[torch.randint(len(gt.endpoints), (k * 3,), generator=gen)]
    keep = [(a, b) for a, b in zip(u.tolist(), v.tolist()) if (a, b) not in existing][:k]
    if not keep:
        return torch.empty((2, 0), dtype=torch.long)
    return torch.tensor(keep, dtype=torch.long).t()


# ---------------------------------------------------------------- scoring results

@dataclass
class GraphScores:
    node_risk: dict[str, float]
    node_error: dict[str, float]
    expected: dict[str, dict[str, float]]      # model's expected (readable) value per feature
    feature_error: dict[str, dict[str, float]]
    edge_risk: dict[tuple[str, str], float]
    edge_prob: dict[tuple[str, str], float]
    zscore_risk: dict[str, float]              # non-graph statistical baseline


# ---------------------------------------------------------------- model wrapper

class GraphGuardModel:
    def __init__(self, net: GraphGuardNet, scaler: FeatureScaler, vocab: Vocab,
                 thresholds: dict, seen_service_edges: set[tuple[str, str]], meta: dict | None = None):
        self.net = net
        self.scaler = scaler
        self.vocab = vocab
        self.thresholds = thresholds
        self.seen_service_edges = seen_service_edges
        self.meta = meta or {}

    # ----- training

    @classmethod
    def train(cls, graphs: list[nx.DiGraph], calibration: list[nx.DiGraph], epochs: int = 60,
              seed: int = 0, log: Callable[[str], None] = print) -> "GraphGuardModel":
        torch.manual_seed(seed)
        rnd = random.Random(seed)
        gen = torch.Generator().manual_seed(seed)
        graphs = [G for G in graphs if active_subgraph(G).number_of_nodes()]  # quiet windows teach nothing
        scaler = FeatureScaler.fit(graphs)
        vocab = Vocab.from_graphs(graphs)
        data = [tensorize(G, scaler, vocab) for G in graphs]
        net = GraphGuardNet(len(vocab))
        opt = torch.optim.Adam(net.parameters(), lr=5e-3, weight_decay=1e-4)

        for epoch in range(1, epochs + 1):
            net.train()
            rnd.shuffle(data)
            tot_rec = tot_link = 0.0
            for gt in data:
                n = len(gt.nodes)
                mask = torch.rand(n, generator=gen) < 0.3
                if not mask.any():
                    mask[torch.randint(n, (1,), generator=gen)] = True
                z = net.encode(gt.x, mask, gt.ids, gt.edge_index(gt.call_edges))
                rec = net.reconstruct(z, gt.x)
                learn = mask & gt.trusted          # suspected attackers in the baseline teach nothing
                loss_rec = F.mse_loss(rec[learn], gt.x[learn, :N_FEAT]) if learn.any() else rec.sum() * 0

                m = gt.call_edges.size(1)
                loss_link = torch.zeros(())
                if m >= 2:
                    perm = torch.randperm(m, generator=gen)
                    k = max(1, m // 4)
                    held, keep = gt.call_edges[:, perm[:k]], gt.call_edges[:, perm[k:]]
                    neg = _negative_pairs(gt, 2 * k, gen)
                    z2 = net.encode(gt.x, torch.zeros(n, dtype=torch.bool), gt.ids, gt.edge_index(keep))
                    logits = torch.cat([net.link_logits(z2, held), net.link_logits(z2, neg)])
                    labels = torch.cat([torch.ones(held.size(1)), torch.zeros(neg.size(1))])
                    loss_link = F.binary_cross_entropy_with_logits(logits, labels)

                loss = loss_rec + 0.5 * loss_link
                opt.zero_grad()
                loss.backward()
                opt.step()
                tot_rec += loss_rec.item()
                tot_link += loss_link.item()
            if epoch == 1 or epoch % 10 == 0 or epoch == epochs:
                log(f"epoch {epoch:3d}  reconstruction {tot_rec / len(data):.4f}  link {tot_link / len(data):.4f}")

        seen = {(u, v) for G in graphs for u, v, d in G.edges(data=True)
                if d["etype"] == "calls" and G.nodes[u]["ntype"] == "service"}
        model = cls(net, scaler, vocab, thresholds={}, seen_service_edges=seen,
                    meta={"epochs": epochs, "train_windows": len(graphs), "seed": seed})
        model.calibrate(calibration)
        return model

    @classmethod
    def train_robust(cls, graphs: list[nx.DiGraph], calibration: list[nx.DiGraph], epochs: int = 60,
                     seed: int = 0, trim: float = 0.1, log: Callable[[str], None] = print) -> "GraphGuardModel":
        """Self-cleaning training for a baseline that is itself contaminated by attackers.
        Round 1 trains as usual; the `trim` share of baseline nodes it finds least explainable (per
        node type) are marked as suspects; round 2 retrains with the suspects excluded from the
        feature statistics, the reconstruction loss and the calibration (they still pass messages)."""
        log("round 1: training on the full baseline ...")
        first = cls.train(graphs, calibration, epochs=epochs, seed=seed, log=log)
        errs = {t: [] for t in NODE_TYPES}
        per_graph = []
        for G in graphs + calibration:
            ne = first._raw_scores(G)[0]
            per_graph.append((G, ne))
            for n, e in ne.items():
                errs[G.nodes[n]["ntype"]].append(e)
        cut = {t: float(np.quantile(v, 1 - trim)) if v else float("inf") for t, v in errs.items()}
        suspects = 0
        for G, ne in per_graph:
            for n, e in ne.items():
                bad = e > cut[G.nodes[n]["ntype"]]
                G.nodes[n]["suspect"] = bad
                suspects += bad
        log(f"round 2: {suspects} of {sum(len(v) for v in errs.values())} baseline nodes excluded as suspects ...")
        try:
            model = cls.train(graphs, calibration, epochs=epochs, seed=seed, log=log)
        finally:
            for G, _ in per_graph:
                for n in G.nodes:
                    G.nodes[n].pop("suspect", None)
        model.meta.update(trim=trim, suspects=suspects)
        return model

    def calibrate(self, graphs: list[nx.DiGraph], q: float = 0.99) -> None:
        node_err = {t: [] for t in NODE_TYPES}
        edge_err = {t: [] for t in CALLER_TYPES}
        zs = {t: [] for t in NODE_TYPES}
        for G in graphs:
            ne, _, _, ee, _ = self._raw_scores(G)
            for n, e in ne.items():
                if G.nodes[n].get("suspect"):
                    continue
                t = G.nodes[n]["ntype"]
                node_err[t].append(e)
                zs[t].append(self._zscore(G, n))
            for (u, _), e in ee.items():
                if not G.nodes[u].get("suspect"):
                    edge_err[G.nodes[u]["ntype"]].append(e)

        def quant(vals, default):
            return float(max(np.quantile(vals, q), 1e-3)) if vals else default

        self.thresholds = {
            "node": {t: quant(v, 1.0) for t, v in node_err.items()},
            "edge": {t: quant(v, 1.0) for t, v in edge_err.items()},
            "zscore": {t: quant(v, 3.0) for t, v in zs.items()},
        }

    # ----- inference

    def _zscore(self, G: nx.DiGraph, n: str) -> float:
        d = G.nodes[n]
        return float(np.abs(self.scaler.transform(d["ntype"], d["x"])).max())

    def _reconstruct(self, gt: GraphTensors, fold: torch.Tensor, hide: torch.Tensor):
        """Mask each fold in turn (plus the `hide` nodes, kept out of everyone's context)."""
        n = len(gt.nodes)
        full = gt.edge_index(gt.call_edges)
        sq_err = torch.zeros(n, N_FEAT)
        pred = torch.zeros(n, N_FEAT)
        for f in range(SCORE_FOLDS):
            target = fold == f
            if not target.any():
                continue
            z = self.net.encode(gt.x, target | hide, gt.ids, full)
            rec = self.net.reconstruct(z, gt.x)
            # Scored one-sided (see scoring_error); training still learns with the symmetric loss.
            sq_err[target] = scoring_error(gt.x[target, :N_FEAT] - rec[target])
            pred[target] = rec[target]
        return sq_err, pred

    @torch.no_grad()
    def _raw_scores(self, G: nx.DiGraph, robust: bool = True):
        self.net.eval()
        gt = tensorize(G, self.scaler, self.vocab)
        n = len(gt.nodes)
        if n == 0:
            return {}, {}, {}, {}, {}
        gen = torch.Generator().manual_seed(0)
        fold = torch.randperm(n, generator=gen) % SCORE_FOLDS
        sq_err, pred = self._reconstruct(gt, fold, torch.zeros(n, dtype=torch.bool))
        if robust and self.thresholds:
            # Second pass: nodes that look anomalous are hidden from everyone's context and every
            # node is re-scored, so a flooded endpoint (or a user whose old token was stolen) cannot
            # make the normal nodes around it look strange.
            th = torch.tensor([self.thresholds["node"][t] for t in gt.ntypes])
            flagged = sq_err.mean(1) > th * 1.32  # risk > 0.6
            if flagged.any():
                sq_err, pred = self._reconstruct(gt, fold, flagged)
        node_err = {node: float(sq_err[i].mean()) for i, node in enumerate(gt.nodes)}
        feat_err = {node: dict(zip(FEATURE_NAMES, sq_err[i].tolist())) for i, node in enumerate(gt.nodes)}

        expected = {}
        for i, node in enumerate(gt.nodes):
            back = self.scaler.inverse(gt.ntypes[i], pred[i].numpy())
            expected[node] = {name: max(0.0, inverse(name, float(v))) for name, v in zip(FEATURE_NAMES, back)}

        edge_err, edge_p = {}, {}
        m = gt.call_edges.size(1)
        if m:
            efold = torch.randperm(m, generator=gen) % SCORE_FOLDS
            no_mask = torch.zeros(n, dtype=torch.bool)
            for f in range(SCORE_FOLDS):
                sel = efold == f
                if not sel.any():
                    continue
                z = self.net.encode(gt.x, no_mask, gt.ids, gt.edge_index(gt.call_edges[:, ~sel]))
                pairs = gt.call_edges[:, sel]
                p = torch.sigmoid(self.net.link_logits(z, pairs))
                for (a, b), prob in zip(pairs.t().tolist(), p.tolist()):
                    key = (gt.nodes[a], gt.nodes[b])
                    edge_p[key] = prob
                    edge_err[key] = float(-np.log(max(prob, 1e-6)))
        return node_err, feat_err, expected, edge_err, edge_p

    def score(self, G: nx.DiGraph) -> GraphScores:
        node_err, feat_err, expected, edge_err, edge_p = self._raw_scores(G)
        th = self.thresholds
        node_risk = {n: risk_from_error(e, th["node"][G.nodes[n]["ntype"]]) for n, e in node_err.items()}
        edge_risk = {k: risk_from_error(e, th["edge"][G.nodes[k[0]]["ntype"]]) for k, e in edge_err.items()}
        zrisk = {n: risk_from_error(self._zscore(G, n), th["zscore"][G.nodes[n]["ntype"]]) for n in node_err}
        return GraphScores(node_risk, node_err, expected, feat_err, edge_risk, edge_p, zrisk)

    def is_novel_edge(self, G: nx.DiGraph, u: str, v: str) -> bool:
        if not self.vocab.known(v):
            return True
        return G.nodes[u]["ntype"] == "service" and (u, v) not in self.seen_service_edges

    # ----- persistence

    def save(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save({
            "state_dict": self.net.state_dict(),
            "scaler": self.scaler.to_dict(),
            "vocab": self.vocab.names,
            "thresholds": self.thresholds,
            "seen_service_edges": [list(e) for e in sorted(self.seen_service_edges)],
            "meta": self.meta,
        }, path)

    @classmethod
    def load(cls, path: Path) -> "GraphGuardModel":
        ckpt = torch.load(Path(path), weights_only=True)
        vocab = Vocab(ckpt["vocab"])
        net = GraphGuardNet(len(vocab))
        net.load_state_dict(ckpt["state_dict"])
        net.eval()
        return cls(net, FeatureScaler(ckpt["scaler"]["mean"], ckpt["scaler"]["std"]), vocab,
                   ckpt["thresholds"], {tuple(e) for e in ckpt["seen_service_edges"]}, ckpt.get("meta"))
