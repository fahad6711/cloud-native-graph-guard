"""The QuickCart story from the report, end to end, in the terminal.

    python -m graphguard.demo

03:00 at night: an attacker uses Riya's stolen token to read other people's orders (A), finds the
forgotten export API (B), and pivots from the hacked Product service into Payment (C). Meanwhile a
second intrusion has just begun (D, stage 1): Product exploited the Order service, and the GNN must
predict the next hop before it happens.
"""

from __future__ import annotations

import sys
import time
from datetime import datetime

from . import config
from .collector import Collector
from .gateway import APIGateway
from .istio import rules_to_istio, to_yaml
from .pipeline import load_engine
from .simulator import QuickCartSimulator
from .webhook import WebhookDispatcher

BOLD, RED, YEL, GRN, CYA, DIM, END = "\033[1m", "\033[91m", "\033[93m", "\033[92m", "\033[96m", "\033[2m", "\033[0m"


def head(text: str) -> None:
    print(f"\n{BOLD}{'=' * 78}\n{text}\n{'=' * 78}{END}")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    engine = load_engine()
    sim = QuickCartSimulator(n_users=config.N_USERS, seed=7)
    collector = Collector()
    engine.known_ips = collector.known_ips
    start = datetime(2026, 10, 17, 3, 0)
    riya = sim.customers["riya"]
    stolen = riya.token

    head("STEP 1-3  COLLECT  QuickCart telemetry + IAM logs, 03:00-03:10")
    records = sim.window(start, config.WINDOW_MINUTES, attacks=("A", "B", "C", "D"), attack_kwargs={
        "A": {"victim": "riya", "volume": 450, "ip": "185.220.101.7"}, "B": {"calls": 3, "probes": 2},
        "C": {"calls": 12}, "D": {"chain": 3, "stage": 1, "calls": 6}})
    t0 = time.perf_counter()
    events = collector.ingest(records)
    s = collector.stats
    print(f"records received {s['received']}  api events {s['api']}  iam records {s['iam']}  "
          f"dropped: {s['dropped_malformed']} malformed, {s['dropped_duplicate']} duplicate")

    head("STEP 4-5  CONNECT + CHECK  build the graph, score it with both GNNs")
    report = engine.analyze(events)
    elapsed = (time.perf_counter() - t0) * 1000
    print(f"graph: {len(report['nodes'])} nodes, {len(report['edges'])} edges   analysis took {elapsed:.0f} ms")
    print(f"\n{'node':48s} {'risk':>5s}  {'gnn':>5s}  flags")
    for n in sorted(report["nodes"], key=lambda x: -x["risk"])[:10]:
        colour = RED if n["risk"] >= config.RISK_BLOCK else YEL if n["risk"] >= config.ALERT_THRESHOLD else ""
        print(f"{colour}{n['label'][:48]:48s} {n['risk']:5.2f}  {n['gnn_risk']:5.2f}  {', '.join(n['flags'])}{END}")

    head("STEP 6  CATCH  attack paths (attack-path GNN) and predicted next hops")
    for p in report["attack_paths"][:6]:
        tag = f"{CYA}PREDICTED{END}" if p["kind"] == "predicted" else "observed "
        print(f"  p={p['probability']:.2f} {tag} " + "  ->  ".join(p["labels"]))
        for h in p["hops"]:
            if h["status"] != "observed":
                print(f"{DIM}           {h['status']} hop {h['from']} -[{h['etype']}]-> {h['to']}  p={h['p']:.2f}{END}")
    if report["next_hops"]:
        print(f"\n{BOLD}next hops the GNN expects (not yet observed){END}")
        for h in report["next_hops"][:5]:
            print(f"  {CYA}p={h['p']:.2f}{END} {h['from']} -> {h['to']}: {h['meaning']}")

    head("STEP 6  CATCH  threat path analysis: identities, permissions, endpoints, services")
    for inc in report["incidents"][:5]:
        colour = RED if inc["severity"] == "critical" else YEL
        print(f"{colour}[{inc['severity']}] {inc['identity']}{END}  risk {inc['risk']:.2f}  {', '.join(inc['categories'])}")
        print(f"   {inc['summary']}")
        if inc["unauthorized_calls"]:
            print("   unauthorized: " + ", ".join(f"{u['endpoint']} x{u['calls']}" for u in inc["unauthorized_calls"]))
        if inc["sensitive_reachable"]:
            print("   blast radius: " + ", ".join(inc["sensitive_reachable"][:4]))
        for r in inc["recommendations"][:3]:
            print(f"{DIM}   -> {r}{END}")

    head("STEP 7-8  ACT  Zero-Trust decisions sent by signed webhook to the gateway")
    gateway = APIGateway()
    sent = WebhookDispatcher(gateway=gateway).dispatch(report["decisions"])
    for r in sent:
        p = r["payload"]
        target = {k: v for k, v in p.items() if k not in ("action", "reason", "risk")}
        print(f"{GRN}POST /gateway/rules{END} {p['action']:15s} {target}\n{DIM}        reason: {p['reason']}{END}")

    head("STEP 9  ENFORCE  the attacker tries again")
    tries = [
        ("attacker, Riya's stolen token", dict(token=stolen, service="order", method="GET", path="/orders/1002",
                                               src_ip="185.220.101.7")),
        ("attacker IP, a different token", dict(token=sim.customers["arjun"].token, service="product", method="GET",
                                                path="/products", src_ip="185.220.101.7")),
        ("attacker, export API", dict(token=sim.customers["mallory"].token, service="legacy-export",
                                      method="GET", path="/api/v1/export-customers")),
        ("hacked product service -> /pay", dict(token="S-product", caller_service="product", service="payment",
                                                method="POST", path="/pay")),
        ("order service -> /pay (legit)", dict(token="S-order", caller_service="order", service="payment",
                                              method="POST", path="/pay")),
        ("Riya at home, old token", dict(token=stolen, service="cart", method="GET", path="/cart", src_ip=riya.home_ip)),
    ]
    for who, req in tries:
        status, why = gateway.check(**req, now=start)
        colour = GRN if status == 200 else RED
        print(f"  {who:34s} {req['method']} {req['path']:28s} -> {colour}{status}{END} {why or 'allowed'}")
    if stolen in gateway.revoked_tokens():
        new = sim.reauthenticate("riya", start)
        status, _ = gateway.check(token=new, service="order", method="GET", path=f"/orders/{riya.orders[0]}", src_ip=riya.home_ip)
        print(f"\n  Riya receives an OTP, logs in again from home and gets a fresh token {new}: {status}")

    head("REAL MESH  the same rules as Istio AuthorizationPolicies (kubectl apply -f -)")
    print(to_yaml(rules_to_istio(gateway.list_rules()))[:1400] + f"{DIM}...{END}")


if __name__ == "__main__":
    main()
