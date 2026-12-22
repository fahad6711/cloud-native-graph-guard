"""Step 6: Threat Analysis. Turns risk scores into named findings.

  * anomalies       "something unusual is happening here" (incl. BOLA, lateral movement)
  * shadow APIs     "there is a door that is not on the official list"
  * attack paths    "if this part is hacked, where can the attacker go next?"
"""

from __future__ import annotations

import networkx as nx

from .graph_builder import service_id
from .policy import QUICKCART, SecurityPolicy


def severity(risk: float) -> str:
    if risk >= 0.85:
        return "critical"
    if risk >= 0.75:
        return "high"
    return "medium"


def _out_calls(G: nx.DiGraph, n: str):
    for v in G.successors(n):
        e = G.edges[n, v]
        if e["etype"] == "calls":
            yield v, e


def classify(G: nx.DiGraph, n: str) -> str:
    d = G.nodes[n]
    raw, exp = d["raw"], d.get("expected", {})
    suspicious_calls = [v for v, e in _out_calls(G, n) if e.get("novel") or not e["authorized"]]
    if d["ntype"] == "service":
        if suspicious_calls:
            return "Lateral movement / privilege escalation"
        return "Abnormal service behaviour"
    if d["ntype"] == "token":
        if d.get("ptype") == "unknown":
            return "Token not issued by IAM"
        if raw["distinct_objects"] > max(5.0, 3 * exp.get("distinct_objects", 1.0)):
            return "Token misuse / BOLA (object enumeration)"
        if suspicious_calls:
            return "Access to unexpected API"
        if raw["distinct_ips"] > max(2.0, 2 * exp.get("distinct_ips", 1.0)):
            return "Token used from unusual locations"
        return "Abnormal token behaviour"
    if d["ntype"] == "endpoint":
        return "Endpoint under unusual load"
    return "Abnormal behaviour"


def find_anomalies(G: nx.DiGraph, threshold: float) -> list[dict]:
    alerts = []
    for n, d in G.nodes(data=True):
        if d["ntype"] not in ("token", "service", "endpoint") or d["risk"] < threshold or d.get("managed"):
            continue
        if d["ntype"] == "endpoint" and not d["documented"]:
            continue  # reported as shadow / probing below
        alerts.append({
            "id": f"anomaly:{n}", "kind": "anomaly", "category": classify(G, n), "node": n,
            "label": d["label"], "risk": round(d["risk"], 3), "severity": severity(d["risk"]),
            "evidence": d.get("explanation", [])[:3],
        })
    return alerts


def shadow_inventory(G: nx.DiGraph, policy: SecurityPolicy = QUICKCART, limit: int = 50) -> dict:
    observed = {(d["service"], d["method"], d["template"]): n
                for n, d in G.nodes(data=True) if d["ntype"] == "endpoint" and not d.get("ghost")}
    shadow, probed = [], []
    for _key, n in observed.items():
        d = G.nodes[n]
        if d["documented"]:
            continue
        callers = sorted(G.nodes[u]["label"] for u in G.predecessors(n) if G.edges[u, n]["etype"] == "calls")
        entry = {"node": n, "label": d["label"], "service": d["service"], "requests": d["raw"]["requests_in"],
                 "callers": callers}
        (shadow if d["ok_responses"] > 0 else probed).append(entry)
    unused = sorted(f"{m} {t} ({s})" for (s, m, t) in policy.documented if (s, m, t) not in observed)
    return {"shadow": shadow, "probed": probed, "documented_without_traffic": unused[:limit],
            "documented_without_traffic_count": len(unused)}


def shadow_alerts(inv: dict, shadow_risk: float) -> list[dict]:
    alerts = [{
        "id": f"shadow:{e['node']}", "kind": "shadow_api", "category": "Shadow API (undocumented but live)",
        "node": e["node"], "label": e["label"], "risk": shadow_risk, "severity": severity(shadow_risk),
        "evidence": [f"{e['requests']} requests answered; not in the API inventory",
                     "callers: " + ", ".join(e["callers"])],
    } for e in inv["shadow"]]
    alerts += [{
        "id": f"probe:{e['node']}", "kind": "reconnaissance", "category": "Probing of undocumented paths",
        "node": e["node"], "label": e["label"], "risk": 0.6, "severity": "medium",
        "evidence": [f"{e['requests']} failed requests", "callers: " + ", ".join(e["callers"])],
    } for e in inv["probed"]]
    return alerts


def find_attack_paths(G: nx.DiGraph, threshold: float, max_hops: int = 4, limit: int = 8) -> list[dict]:
    H = nx.DiGraph()
    H.add_edges_from((u, v, d) for u, v, d in G.edges(data=True) if d["etype"] in ("calls", "served_by", "allowed"))
    sources = [n for n, d in G.nodes(data=True)
               if d["ntype"] in ("token", "service") and d["risk"] >= threshold and n in H]
    targets = [n for n, d in G.nodes(data=True) if d["ntype"] == "endpoint" and d.get("sensitive") and n in H]
    paths = {}
    for s in sources:
        for t in targets:
            for p in nx.all_simple_paths(H, s, t, cutoff=max_hops):
                owner = service_id(G.nodes[t]["service"])
                if owner not in p:
                    p = p + [owner]
                hops = [(a, b, G.edges[a, b]) for a, b in zip(p, p[1:])]
                edge_risk = max((e.get("risk", 0.0) for _, _, e in hops), default=0.0)
                node_risk = sum(G.nodes[x]["risk"] for x in p) / len(p)
                score = round(0.6 * max(edge_risk, G.nodes[s]["risk"]) + 0.4 * node_risk, 3)
                unauthorized = any(e["etype"] == "calls" and not e["authorized"] for _, _, e in hops)
                observed = all(e["etype"] != "allowed" for _, _, e in hops)
                key = tuple(p)
                if key not in paths:
                    paths[key] = {
                        "nodes": p, "labels": [G.nodes[x]["label"] for x in p], "score": score,
                        "kind": "observed" if observed else "potential", "unauthorized_hop": unauthorized,
                        "target": G.nodes[t]["label"],
                    }
    return sorted(paths.values(), key=lambda x: (-x["score"], len(x["nodes"])))[:limit]
