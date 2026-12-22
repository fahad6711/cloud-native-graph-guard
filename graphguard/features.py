"""Step 4 (cont.): the facts each node carries, used as GNN input features."""

from __future__ import annotations

import math
from collections import Counter, defaultdict

import networkx as nx

from .collector import Event
from .graph_builder import caller_id, endpoint_id, service_id

NODE_TYPES = ("user", "token", "service", "endpoint")

# (name, log-scaled?)
FEATURES = (
    ("requests_out", True),
    ("requests_in", True),
    ("distinct_objects", True),
    ("distinct_peers", True),
    ("error_rate", False),
    ("avg_latency_ms", True),
    ("night_fraction", False),
    ("distinct_ips", True),
    ("burst_10s", True),
)
FEATURE_NAMES = tuple(name for name, _ in FEATURES)
_LOG = dict(FEATURES)

FEATURE_LABELS = {
    "requests_out": "requests sent",
    "requests_in": "requests received",
    "distinct_objects": "different objects accessed",
    "distinct_peers": "different partners",
    "error_rate": "error rate",
    "avg_latency_ms": "average latency (ms)",
    "night_fraction": "share of calls at night",
    "distinct_ips": "different IP addresses",
    "burst_10s": "peak requests in 10 s",
}


def transform(raw: dict) -> list[float]:
    return [math.log1p(raw[n]) if _LOG[n] else float(raw[n]) for n in FEATURE_NAMES]


def inverse(name: str, value: float) -> float:
    return math.expm1(value) if _LOG[name] else value


def _stats(evs: list[Event]) -> dict:
    if not evs:
        return dict(distinct_objects=0, error_rate=0.0, avg_latency_ms=0.0,
                    night_fraction=0.0, distinct_ips=0, burst_10s=0)
    n = len(evs)
    buckets = Counter(int(e.ts.timestamp() // 10) for e in evs)
    return dict(
        distinct_objects=len({(e.service, e.object_id) for e in evs if e.object_id}),
        error_rate=sum(e.status >= 400 for e in evs) / n,
        avg_latency_ms=sum(e.latency_ms for e in evs) / n,
        night_fraction=sum(e.ts.hour < 6 for e in evs) / n,
        distinct_ips=len({e.src_ip for e in evs}),
        burst_10s=max(buckets.values()),
    )


def compute_features(G: nx.DiGraph, events: list[Event]) -> None:
    """Attach `raw` (readable values) and `x` (model input) to every node."""
    out: dict[str, list[Event]] = defaultdict(list)
    inn: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        out[caller_id(ev)].append(ev)
        if ev.ptype == "user":
            out[f"user:{ev.principal}"].append(ev)
        inn[endpoint_id(*ev.endpoint)].append(ev)
        inn[service_id(ev.service)].append(ev)

    for n, d in G.nodes(data=True):
        o, i = out.get(n, []), inn.get(n, [])
        t = d["ntype"]
        if t in ("user", "token"):
            primary, peers = o, {endpoint_id(*e.endpoint) for e in o}
        elif t == "endpoint":
            primary, peers = i, {caller_id(e) for e in i}
        else:
            primary = o + i
            peers = {caller_id(e) for e in i} | {endpoint_id(*e.endpoint) for e in o}
        raw = _stats(primary)
        raw.update(requests_out=len(o), requests_in=len(i), distinct_peers=len(peers))
        d["raw"] = raw
        d["x"] = transform(raw)
