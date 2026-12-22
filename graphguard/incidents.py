"""Phase 2: Threat path analysis.

"Analyse relationships between compromised identities, services, permissions and API endpoints."
Every suspicious identity (token or service principal) becomes one incident joining:

    identity --owned by--> user
             --may call (permissions)--> endpoints          (IAM / least-privilege policy)
             --did call (telemetry)-->   endpoints --> services
    + unauthorized calls, unused permissions (over-privilege), blast radius (sensitive endpoints
      reachable now or via predicted paths), GNN attack paths, alerts and mitigations.
"""

from __future__ import annotations

import networkx as nx

from .policy import SecurityPolicy


def _identity(G: nx.DiGraph, n: str) -> tuple[str, str]:
    d = G.nodes[n]
    if d["ntype"] == "service":
        return "service", d["service"]
    return d.get("ptype", "user"), d.get("principal", "")


def _ep_label(ep: tuple[str, str, str]) -> str:
    return f"{ep[1]} {ep[2]} ({ep[0]})"


def build_incidents(G: nx.DiGraph, policy: SecurityPolicy, report: dict, threshold: float, limit: int = 10) -> list[dict]:
    alerts_by_node: dict[str, list[dict]] = {}
    for a in report.get("alerts", []):
        alerts_by_node.setdefault(a["node"], []).append(a)

    incidents = []
    for n, d in G.nodes(data=True):
        if d["ntype"] not in ("token", "service") or d.get("risk", 0) < threshold or d.get("managed"):
            continue
        if not any(G.edges[n, v]["etype"] == "calls" for v in G.successors(n)):
            continue  # a service that only *receives* odd traffic is a victim (see alerts), not an actor
        ptype, principal = _identity(G, n)
        owner = next((G.nodes[u]["label"] for u in G.predecessors(n) if G.edges[u, n]["etype"] == "owns"), None)
        perms = policy.permissions(ptype, principal)

        used, used_keys, services, endpoint_nodes = [], set(), set(), []
        for v in G.successors(n):
            e = G.edges[n, v]
            if e["etype"] != "calls":
                continue
            ep = G.nodes[v]
            key = (ep["service"], ep["method"], ep["template"])
            used_keys.add(key)
            services.add(ep["service"])
            endpoint_nodes.append(v)
            used.append({"endpoint": ep["label"], "service": ep["service"], "calls": e["count"],
                         "authorized": e["authorized"], "sensitive": ep.get("sensitive", False),
                         "documented": ep.get("documented", True), "risk": round(e.get("risk", 0.0), 3)})
        used.sort(key=lambda u: (u["authorized"], -u["calls"]))
        unauthorized = [u for u in used if not u["authorized"]]
        unused = sorted(perms - used_keys)
        reachable = {_ep_label(k) for k in perms | used_keys if policy.is_sensitive(k)}

        paths = [p for p in report.get("attack_paths", []) if p["nodes"][0] == n]
        for p in paths:
            end = G.nodes[p["nodes"][-1]]
            label = _ep_label((end["service"], end["method"], end["template"])) if end["ntype"] == "endpoint" else end["label"]
            if p["kind"] == "predicted" and label not in reachable:
                label += " (predicted path)"
            reachable.add(label)
        # next hops by this identity, and takeovers triggered by endpoints *it* actually exploited
        next_hops = [h for h in report.get("next_hops", [])
                     if h["from_id"] == n or (h["etype"] == "served_by" and h["from_id"] in endpoint_nodes)]

        related = alerts_by_node.get(n, []) + [a for v in endpoint_nodes for a in alerts_by_node.get(v, [])]
        token = d.get("token")
        mitigations = [x for x in report.get("decisions", [])
                       if x.get("node") == n or (token and x.get("token") == token)
                       or (d["ntype"] == "service" and x.get("caller_service") == d["service"])
                       or x.get("node") in endpoint_nodes and x["action"] == "block_endpoint"]

        recs = []
        if d["ntype"] == "token":
            recs.append(f"revoke {token} and re-verify {owner or principal} (OTP/MFA)")
        if unauthorized:
            recs.append("deny " + ", ".join(u["endpoint"] for u in unauthorized) + " at the gateway / mesh")
        if d["ntype"] == "service":
            recs.append(f"rotate the credentials of {d['label']} and redeploy it from a clean image")
        if unused and d["ntype"] == "service":
            recs.append(f"least privilege: remove {len(unused)} unused permission(s): "
                        + ", ".join(_ep_label(k) for k in unused[:5]))
        for h in next_hops:
            if h["etype"] == "served_by":
                recs.append(f"isolate {h['to']} now; the model expects the attacker to take it over (p={h['p']})")

        severity = "critical" if d["risk"] >= 0.85 else "high" if d["risk"] >= 0.75 else "medium"
        categories = sorted({a["category"] for a in related})
        summary = (f"{d['label']} ({'service principal' if ptype == 'service' else 'token of ' + str(owner or principal)}) "
                   f"made {sum(u['calls'] for u in used)} calls to {len(used)} endpoint(s) on "
                   f"{len(services)} service(s); {len(unauthorized)} unauthorized; "
                   f"{len(perms)} permission(s), {len(unused)} unused; "
                   f"{len(reachable)} sensitive target(s) reachable.")
        incidents.append({
            "id": f"incident:{n}", "node": n, "identity": d["label"], "identity_type": ptype,
            "owner": owner, "risk": round(d["risk"], 3), "severity": severity, "categories": categories,
            "summary": summary, "evidence": d.get("explanation", [])[:3],
            "permissions": [_ep_label(k) for k in sorted(perms)],
            "endpoints_used": used, "unauthorized_calls": unauthorized,
            "unused_permissions": [_ep_label(k) for k in unused],
            "services_touched": sorted(services), "sensitive_reachable": sorted(reachable),
            "attack_paths": paths, "predicted_next_hops": next_hops,
            "alerts": [a["id"] for a in related], "mitigations": mitigations, "recommendations": recs,
        })
    incidents.sort(key=lambda i: -i["risk"])
    return incidents[:limit]
