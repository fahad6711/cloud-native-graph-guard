"""Step 4: Dynamic API Interaction Graph.

Nodes:  user:<name>   token:<id>   svc:<service or service principal>   ep:<service>:<METHOD> <template>
Edges:  user  -owns->      token     (IAM: who holds the token)
        token -calls->     endpoint  (API telemetry)
        svc   -calls->     endpoint  (service-to-service traffic)
        endpoint -served_by-> svc
        token/svc -allowed-> endpoint (least-privilege policy; not fed to the anomaly GNN)
"""

from __future__ import annotations

import networkx as nx

from .collector import Event
from .policy import QUICKCART, SecurityPolicy


def service_id(service: str) -> str:
    return f"svc:{service}"


def endpoint_id(service: str, method: str, template: str) -> str:
    return f"ep:{service}:{method} {template}"


def caller_id(ev: Event) -> str:
    return service_id(ev.principal) if ev.ptype == "service" else f"token:{ev.token}"


def _add_service(G: nx.DiGraph, name: str, destination: bool) -> str:
    sid = service_id(name)
    if sid not in G:
        G.add_node(sid, ntype="service", service=name,
                   label=f"{name} service" if destination else f"{name} (workload)")
    elif destination:
        G.nodes[sid]["label"] = f"{name} service"
    return sid


def build_graph(events: list[Event], policy: SecurityPolicy = QUICKCART) -> nx.DiGraph:
    G = nx.DiGraph()
    callers: dict[str, tuple[str, str]] = {}
    for ev in events:
        caller = caller_id(ev)
        if ev.ptype == "service":
            _add_service(G, ev.principal, destination=False)
        elif caller not in G:
            owner = ev.principal if ev.ptype == "user" else "unknown"
            G.add_node(caller, ntype="token", label=f"{ev.token} ({owner})", token=ev.token,
                       principal=ev.principal, ptype=ev.ptype)
        callers[caller] = (ev.ptype, ev.principal)
        if ev.ptype == "user":
            uid = f"user:{ev.principal}"
            if uid not in G:
                G.add_node(uid, ntype="user", label=ev.principal, principal=ev.principal)
            G.add_edge(uid, caller, etype="owns")

        ep_key = ev.endpoint
        eid = endpoint_id(*ep_key)
        if eid not in G:
            G.add_node(eid, ntype="endpoint", label=f"{ev.method} {ev.template}", service=ev.service,
                       method=ev.method, template=ev.template,
                       documented=policy.is_documented(ep_key),
                       sensitive=policy.is_sensitive(ep_key), ok_responses=0)
        if 200 <= ev.status < 300:
            G.nodes[eid]["ok_responses"] += 1
        sid = _add_service(G, ev.service, destination=True)
        G.add_edge(eid, sid, etype="served_by")

        if G.has_edge(caller, eid) and G.edges[caller, eid]["etype"] == "calls":
            G.edges[caller, eid]["count"] += 1
        else:
            G.add_edge(caller, eid, etype="calls", count=1,
                       authorized=policy.is_allowed(ev.ptype, ev.principal, ep_key))

    # Least-privilege policy edges (what each identity *may* call). A service's permitted endpoints
    # are added even without traffic in this window ("ghost" nodes, ignored by the anomaly GNN) so
    # the attack-path GNN can predict hops into them; a token's are linked only when present.
    endpoints = {(d["service"], d["method"], d["template"]): n
                 for n, d in G.nodes(data=True) if d["ntype"] == "endpoint"}
    # every service in the graph, including ones that only received calls so far (possible pivots)
    for n, d in list(G.nodes(data=True)):
        if d["ntype"] == "service" and n not in callers:
            callers[n] = ("service", d["service"])
    for caller, (ptype, principal) in callers.items():
        for ep_key in policy.permissions(ptype, principal):
            eid = endpoints.get(ep_key)
            if eid is None and ptype == "service":
                eid = endpoint_id(*ep_key)
                G.add_node(eid, ntype="endpoint", label=f"{ep_key[1]} {ep_key[2]}", service=ep_key[0],
                           method=ep_key[1], template=ep_key[2], documented=policy.is_documented(ep_key),
                           sensitive=policy.is_sensitive(ep_key), ok_responses=0, ghost=True)
                sid = service_id(ep_key[0])
                if sid not in G:
                    G.add_node(sid, ntype="service", service=ep_key[0], label=f"{ep_key[0]} service", ghost=True)
                G.add_edge(eid, sid, etype="served_by")
                endpoints[ep_key] = eid
            if eid and not G.has_edge(caller, eid):
                G.add_edge(caller, eid, etype="allowed")
    return G


def active_subgraph(G: nx.DiGraph) -> nx.DiGraph:
    """The part of the graph that carried traffic (what the anomaly GNN scores)."""
    if not any(d.get("ghost") for _, d in G.nodes(data=True)):
        return G
    return G.subgraph([n for n, d in G.nodes(data=True) if not d.get("ghost")])
