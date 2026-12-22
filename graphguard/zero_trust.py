"""Step 7: Zero-Trust Security Decision (the judge).

  continuous verification   every token and every service call in the window is checked
  least privilege           a service calling outside its allowed list is blocked, whatever its score
  risk-based decision       allow < rate limit < re-authenticate < block
"""

from __future__ import annotations

import networkx as nx

from . import config


def decision_key(d: dict) -> tuple:
    return tuple(sorted((k, str(v)) for k, v in d.items() if k not in ("reason", "risk", "node")))


def _top_reason(d: dict, fallback: str) -> str:
    return d["explanation"][0] if d.get("explanation") else fallback


def _ip_blocks(G: nx.DiGraph, n: str, d: dict, ip_ctx: dict | None) -> list[dict]:
    """Block the IPs a compromised token was used from, unless they belong to the owner (known
    devices from IAM), are a known device of any other identity (e.g. a shared NAT / office IP whose
    users are just idle in this window), or are shared with identities that still look healthy."""
    if not ip_ctx:
        return []
    known = ip_ctx["known"].get(d["principal"], set())
    out = []
    for ip, count in ip_ctx["by_caller"].get(n, {}).items():
        if ip in known or any(ip in ips for p, ips in ip_ctx["known"].items() if p != d["principal"]):
            continue
        others = ip_ctx["callers"].get(ip, set()) - {n}
        if any(G.nodes[o].get("risk", 0) < config.RISK_RATE_LIMIT for o in others if o in G):
            continue
        out.append({"action": "block_ip", "ip": ip, "risk": round(d["risk"], 3), "node": n,
                    "reason": f"{count} requests with {d['token']} from an IP never associated with "
                              f"{d['principal']} (continuous verification)"})
    return out


def decide(G: nx.DiGraph, shadow: dict, ip_ctx: dict | None = None, declared_policy: bool = True) -> list[dict]:
    """ip_ctx = {"by_caller": {node: {ip: count}}, "callers": {ip: {node}}, "known": {principal: {ip}}}

    declared_policy: the least-privilege policy and API inventory were written by the team, so a
    violation is enforced at once. With a policy *learned* from a baseline, "never did this before"
    is evidence, not proof: routes are blocked only at re-authentication-level risk, and new APIs are
    alerted for review instead of being switched off."""
    out: list[dict] = []

    for n, d in G.nodes(data=True):
        if d["ntype"] != "token" or d.get("managed"):
            continue
        risk, token, owner = d["risk"], d["token"], d["principal"]
        if d.get("ptype") == "unknown":
            out.append({"action": "block_token", "token": token, "risk": 1.0, "node": n,
                        "reason": "token was never issued by IAM"})
            out += _ip_blocks(G, n, dict(d, risk=1.0), ip_ctx)
            continue
        reason = _top_reason(d, "unusual behaviour")
        if risk >= config.RISK_BLOCK:
            out.append({"action": "block_token", "token": token, "risk": round(risk, 3), "node": n, "reason": reason})
            out.append({"action": "reauthenticate", "principal": owner, "token": token, "risk": round(risk, 3),
                        "node": n, "reason": f"token {token} blocked; owner must prove identity (OTP)"})
            out += _ip_blocks(G, n, d, ip_ctx)
        elif risk >= config.RISK_REAUTH:
            out.append({"action": "reauthenticate", "principal": owner, "token": token, "risk": round(risk, 3),
                        "node": n, "reason": reason})
        elif risk >= config.RISK_RATE_LIMIT:
            out.append({"action": "rate_limit", "token": token, "per_minute": config.RATE_LIMIT_PER_MINUTE,
                        "risk": round(risk, 3), "node": n, "reason": reason})

    for u, v, e in G.edges(data=True):
        if e["etype"] != "calls" or G.nodes[u]["ntype"] != "service" or e["authorized"] or G.nodes[u].get("managed"):
            continue
        risk = max(e.get("risk", 0), G.nodes[u]["risk"])
        if not declared_policy and max(e.get("gnn_risk", 0), G.nodes[u].get("gnn_risk", 0)) < config.RISK_REAUTH:
            continue
        ep = G.nodes[v]
        out.append({
            "action": "block_route", "caller_service": G.nodes[u]["service"], "service": ep["service"],
            "method": ep["method"], "template": ep["template"], "risk": round(risk, 3),
            "node": u, "reason": f"{G.nodes[u]['label']} is not allowed to call {ep['label']} "
                                 f"({e['count']} calls seen; least privilege)",
        })

    for s in shadow["shadow"] if declared_policy else []:
        ep = G.nodes[s["node"]]
        out.append({"action": "block_endpoint", "service": ep["service"], "method": ep["method"],
                    "template": ep["template"], "risk": config.SHADOW_RISK, "node": s["node"],
                    "reason": f"shadow API {ep['label']} answered {s['requests']} requests; alert team to switch it off"})

    seen, unique = set(), []
    for d in out:
        k = decision_key(d)
        if k not in seen:
            seen.add(k)
            unique.append(d)
    return unique
