"""Phase 2: performance and scalability testing.

    python -m graphguard.benchmark            all suites (a few minutes)
    python -m graphguard.benchmark --quick    smaller sizes

Suites
  users      QuickCart with 40 ... 3,000 customers in a 10-minute window (graph grows with identities)
  services   synthetic microservice meshes with 10 ... 500 services (graph grows with the architecture)
  gateway    request checks per second with 10 ... 10,000 active rules
  webhook    signed webhook round trip over real HTTP (decision -> rule applied)
  detection  end-to-end delay from attack start to the blocking rule, on the live loop

Results go to reports/benchmark.json and reports/benchmark.md.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import random
import socket
import statistics
import threading
import time
import tracemalloc
from datetime import datetime, timedelta

import psutil
import uvicorn
from fastapi import FastAPI, HTTPException, Request

from . import config
from .attack_paths import find_paths
from .collector import Collector
from .gateway import APIGateway
from .pipeline import GuardEngine, events_to_graph, load_engine
from .policy import SecurityPolicy
from .simulator import QuickCartSimulator
from .webhook import WebhookDispatcher, verify


def _pct(xs, q):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 2) if xs else None


def _time(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    return out, (time.perf_counter() - t0) * 1000


def profile_window(engine: GuardEngine, records: list[dict], policy: SecurityPolicy) -> dict:
    """Stage-by-stage timing of one analysis window."""
    engine.policy = policy
    col = Collector()
    events, t_collect = _time(col.ingest, records)
    engine.known_ips = col.known_ips
    G, t_graph = _time(events_to_graph, events, policy)
    _, t_anomaly = _time(engine.score_graph, G)
    probs, t_path_gnn = _time(engine.path_model.edge_probabilities, G, engine.model.scaler)
    _, t_search = _time(find_paths, G, probs, engine.alert_threshold)
    report, t_full = _time(engine.analyze, events)
    tracemalloc.start()      # separate pass: tracing slows Python down, so it must not be timed
    engine.analyze(events)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "events": len(events), "nodes": G.number_of_nodes(), "edges": G.number_of_edges(),
        "ms": {"collect": round(t_collect, 1), "graph+features": round(t_graph, 1), "anomaly_gnn": round(t_anomaly, 1),
               "path_gnn": round(t_path_gnn, 1), "path_search": round(t_search, 1), "full_analysis": round(t_full, 1)},
        "events_per_s": round(len(events) / (t_full / 1000)) if t_full else None,
        "peak_python_mb": round(peak / 2**20, 1), "alerts": len(report["alerts"]),
    }


# ---------------------------------------------------------------- suites

def bench_users(engine, sizes) -> list[dict]:
    out = []
    for n in sizes:
        sim = QuickCartSimulator(n_users=n, seed=11)
        recs = sim.window(datetime(2026, 10, 17, 19, 0), config.WINDOW_MINUTES, attacks=("A", "C", "D"))
        r = profile_window(engine, recs, SecurityPolicy.quickcart())
        out.append({"users": n, **r})
        print(f"  users={n:5d}  events={r['events']:6d}  nodes={r['nodes']:5d}  edges={r['edges']:6d}  "
              f"analysis={r['ms']['full_analysis']:8.1f} ms  peak={r['peak_python_mb']} MB")
    return out


def synthetic_mesh(n_services: int, n_users: int = 400, eps_per_service: int = 4, seed: int = 0):
    """A random microservice architecture: a DAG of services, front services called by users,
    each front call fanning out through dependencies. Returns (records, policy)."""
    rnd = random.Random(seed)
    services = [f"svc{i:03d}" for i in range(n_services)]
    endpoints = {s: [(s, rnd.choice(["GET", "POST"]), f"/r{k}" + ("/{id}" if k % 2 else ""))
                     for k in range(eps_per_service)] for s in services}
    deps = {s: [] for s in services}
    for i, s in enumerate(services):
        later = services[i + 1:]
        for t in rnd.sample(later, min(len(later), rnd.randint(1, 3))):
            deps[s].append(rnd.choice(endpoints[t]))
    front = services[: max(1, n_services // 10)]
    t0 = datetime(2026, 10, 17, 19, 0)
    recs = [{"kind": "iam", "ts": t0.isoformat(), "event": "token_issued", "token": f"S-{s}", "principal": s,
             "principal_type": "service", "ip": f"10.1.{i // 250}.{i % 250}"} for i, s in enumerate(services)]
    recs += [{"kind": "iam", "ts": t0.isoformat(), "event": "token_issued", "token": f"T-{u}", "principal": f"user{u}",
              "principal_type": "user", "ip": f"100.64.{u // 250}.{u % 250}"} for u in range(n_users)]

    def path(ep):
        return ep[2].replace("{id}", str(rnd.randint(1, 5000)))

    def call(t, token, ip, ep, depth):
        recs.append({"kind": "api", "ts": t.isoformat(timespec="milliseconds"), "token": token, "src_ip": ip,
                     "service": ep[0], "method": ep[1], "path": path(ep), "status": 200,
                     "latency_ms": round(rnd.uniform(5, 80), 1)})
        if depth < 3:
            for dep in deps[ep[0]]:
                if rnd.random() < 0.7:
                    call(t + timedelta(milliseconds=5), f"S-{ep[0]}", "10.1.0.1", dep, depth + 1)

    for u in range(n_users):
        for _ in range(rnd.randint(1, 3)):
            t = t0 + timedelta(seconds=rnd.uniform(0, config.WINDOW_MINUTES * 60))
            for _ in range(rnd.randint(2, 6)):
                call(t, f"T-{u}", f"100.64.{u // 250}.{u % 250}", rnd.choice(endpoints[rnd.choice(front)]), 0)
    policy = SecurityPolicy(
        name=f"mesh{n_services}", documented=frozenset(e for eps in endpoints.values() for e in eps),
        allowed={**{s: frozenset(deps[s]) for s in services},
                 "customer": frozenset(e for s in front for e in endpoints[s])},
        default_roles={"user": "customer"}, sensitive_pattern=r"/r0")
    return recs, policy


def bench_services(engine, sizes) -> list[dict]:
    out = []
    for n in sizes:
        recs, policy = synthetic_mesh(n, seed=n)
        r = profile_window(engine, recs, policy)
        out.append({"services": n, **r})
        print(f"  services={n:4d}  events={r['events']:6d}  nodes={r['nodes']:5d}  edges={r['edges']:6d}  "
              f"analysis={r['ms']['full_analysis']:8.1f} ms  peak={r['peak_python_mb']} MB")
    engine.policy = SecurityPolicy.quickcart()
    return out


def bench_gateway(sizes, checks: int = 100_000) -> list[dict]:
    out = []
    rnd = random.Random(0)
    for n in sizes:
        gw = APIGateway()
        for i in range(n):
            kind = i % 4
            if kind == 0:
                gw.apply_rule({"action": "block_ip", "ip": f"198.51.{i // 250 % 250}.{i % 250}"})
            elif kind == 1:
                gw.apply_rule({"action": "block_token", "token": f"T-x{i}"})
            elif kind == 2:
                gw.apply_rule({"action": "block_route", "caller_service": f"s{i}", "service": "payment",
                               "method": "POST", "template": "/pay"})
            else:
                gw.apply_rule({"action": "block_endpoint", "service": f"s{i}", "method": "GET", "template": "/x"})
        reqs = [dict(token=f"T-{rnd.randrange(10**6)}", service="order", method="GET", path=f"/orders/{rnd.randrange(9999)}",
                     caller_service=None, src_ip=f"100.64.{rnd.randrange(250)}.{rnd.randrange(250)}") for _ in range(1000)]
        t0 = time.perf_counter()
        for i in range(checks):
            gw.check(**reqs[i % 1000])
        dt = time.perf_counter() - t0
        out.append({"rules": n, "checks_per_s": round(checks / dt), "us_per_check": round(dt / checks * 1e6, 2)})
        print(f"  rules={n:6d}  {out[-1]['checks_per_s']:,} checks/s  ({out[-1]['us_per_check']} us each)")
    return out


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def bench_webhook(n: int = 200) -> dict:
    """Signed webhooks over real HTTP to a gateway control plane running in uvicorn."""
    secret = "bench-secret"
    gw = APIGateway()
    app = FastAPI()

    @app.post("/gateway/rules")
    async def rules(request: Request):
        body = await request.body()
        if not verify(secret, request.headers.get("X-GraphGuard-Timestamp"), request.headers.get("X-GraphGuard-Signature"), body):
            raise HTTPException(401)
        return gw.apply_rule(json.loads(body))

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    while not server.started:
        time.sleep(0.05)
    d = WebhookDispatcher(url=f"http://127.0.0.1:{port}/gateway/rules", secret=secret)
    decisions = [{"action": "block_token", "token": f"T-b{i}", "reason": "bench", "risk": 0.9} for i in range(n)]
    t0 = time.perf_counter()
    res = d.dispatch(decisions)
    total = time.perf_counter() - t0
    bad = WebhookDispatcher(url=f"http://127.0.0.1:{port}/gateway/rules", secret="wrong").dispatch(
        [{"action": "block_ip", "ip": "1.2.3.4", "reason": "forged", "risk": 1}])
    server.should_exit = True
    th.join(timeout=5)
    lat = [r["latency_ms"] for r in res]
    if len(gw.rules) != n:
        raise RuntimeError(f"only {len(gw.rules)} of {n} signed webhooks were applied")
    out = {"webhooks": n, "applied": len(gw.rules), "p50_ms": _pct(lat, 0.5), "p95_ms": _pct(lat, 0.95),
           "p99_ms": _pct(lat, 0.99), "per_second": round(n / total), "forged_signature_status": bad[0].get("http_status")}
    print(f"  {n} signed webhooks: p50 {out['p50_ms']} ms  p95 {out['p95_ms']} ms  {out['per_second']}/s; "
          f"forged signature -> HTTP {out['forged_signature_status']}")
    return out


def bench_detection(engine, reps: int = 3) -> list[dict]:
    """Ticks of the live loop from attack start until the first blocking rule for that attack."""
    from .server import LiveSystem

    expect = {"A": lambda r, st: r["action"] in ("block_token", "block_ip", "reauthenticate"),
              "B": lambda r, st: r["action"] == "block_endpoint" or (r["action"] == "block_token"),
              "C": lambda r, st: r["action"] == "block_route" and r.get("caller_service") == "product",
              "D": lambda r, st: r["action"] == "block_route" and r.get("caller_service") == "product"}

    async def run(name: str, seed: int) -> dict:
        random.seed(seed)
        live = LiveSystem(engine, webhook_url=None)
        for _ in range(30):              # warm-up: a full window of normal traffic
            await live.tick()
        live.start_attack(name)
        t0 = time.perf_counter()
        for k in range(1, 40):
            await live.tick()
            if any(expect[name](r, None) for r in live.gateway.list_rules()):
                return {"attack": name, "ticks": k, "sim_seconds": k * config.TICK_SIM_SECONDS,
                        "compute_ms": round((time.perf_counter() - t0) * 1000), "blocked": True,
                        "false_rules": sum(1 for r in live.gateway.list_rules() if not expect[name](r, None))}
        return {"attack": name, "ticks": None, "blocked": False}

    engine.policy = SecurityPolicy.quickcart()
    out = []
    for name in "ABCD":
        runs = [asyncio.run(run(name, 100 + i)) for i in range(reps)]
        ok = [r for r in runs if r["blocked"]]
        res = {"attack": name, "runs": reps, "blocked": len(ok),
               "median_sim_seconds": statistics.median([r["sim_seconds"] for r in ok]) if ok else None,
               "median_compute_ms": statistics.median([r["compute_ms"] for r in ok]) if ok else None,
               "analysis_cadence_sim_seconds": config.ANALYZE_EVERY_TICKS * config.TICK_SIM_SECONDS}
        out.append(res)
        print(f"  attack {name}: blocked in {res['blocked']}/{reps} runs; median "
              f"{res['median_sim_seconds']} s of simulated traffic, {res['median_compute_ms']} ms of compute")
    return out


def _markdown(r: dict) -> str:
    L = ["# Graph Guard: performance and scalability", "",
         f"Machine: {r['machine']['cpu']} ({r['machine']['cores']} cores), {r['machine']['ram_gb']} GB RAM, "
         f"Python {r['machine']['python']}, CPU only.", ""]
    for key, col in (("users", "Users"), ("services", "Services")):
        if key in r:
            L += [f"## Scaling with {col.lower()} (one 10-minute window)", "",
                  f"| {col} | Events | Nodes | Edges | Graph+features ms | Anomaly GNN ms | Path GNN ms | Path search ms | Full analysis ms | Events/s | Peak MB |",
                  "|---|---|---|---|---|---|---|---|---|---|---|"]
            for x in r[key]:
                m = x["ms"]
                L.append(f"| {x[key]} | {x['events']:,} | {x['nodes']:,} | {x['edges']:,} | {m['graph+features']} | "
                         f"{m['anomaly_gnn']} | {m['path_gnn']} | {m['path_search']} | {m['full_analysis']} | "
                         f"{x['events_per_s']:,} | {x['peak_python_mb']} |")
            L.append("")
    if "gateway" in r:
        L += ["## Gateway enforcement", "", "| Active rules | Checks/s | µs per check |", "|---|---|---|",
              *[f"| {x['rules']:,} | {x['checks_per_s']:,} | {x['us_per_check']} |" for x in r["gateway"]], ""]
    if "webhook" in r:
        w = r["webhook"]
        L += ["## Signed webhook (HTTP, HMAC-SHA256)", "",
              f"{w['webhooks']} deliveries: p50 {w['p50_ms']} ms, p95 {w['p95_ms']} ms, p99 {w['p99_ms']} ms, "
              f"{w['per_second']}/s. A forged signature was refused with HTTP {w['forged_signature_status']}.", ""]
    if "detection" in r:
        L += ["## End-to-end detection delay (live loop)", "",
              "| Attack | Blocked | Median delay (simulated traffic) | Median compute |", "|---|---|---|---|",
              *[f"| {x['attack']} | {x['blocked']}/{x['runs']} | {x['median_sim_seconds']} s | {x['median_compute_ms']} ms |"
                for x in r["detection"]], "",
              f"Analysis runs every {r['detection'][0]['analysis_cadence_sim_seconds']} s of traffic; "
              f"behavioural verdicts must repeat {config.CONFIRM_ANALYSES} times, policy violations act at once.", ""]
    return "\n".join(L)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--quick", action="store_true")
    p.add_argument("--only", nargs="+", choices=["users", "services", "gateway", "webhook", "detection"])
    a = p.parse_args()
    suites = set(a.only or ["users", "services", "gateway", "webhook", "detection"])
    engine = load_engine()
    vm = psutil.virtual_memory()
    out_json = config.REPORTS_DIR / "benchmark.json"
    previous = json.loads(out_json.read_text()) if a.only and out_json.exists() else {}
    result = {**previous, "machine": {"cpu": platform.processor() or platform.machine(), "cores": psutil.cpu_count(),
                          "ram_gb": round(vm.total / 2**30, 1), "python": platform.python_version()},
              "generated_at": datetime.now().isoformat(timespec="seconds")}
    if "users" in suites:
        print("users:")
        result["users"] = bench_users(engine, [40, 200, 1000] if a.quick else [40, 200, 1000, 3000])
    if "services" in suites:
        print("services:")
        result["services"] = bench_services(engine, [10, 50, 200] if a.quick else [10, 50, 200, 500])
    if "gateway" in suites:
        print("gateway:")
        result["gateway"] = bench_gateway([10, 1000] if a.quick else [10, 100, 1000, 10000])
    if "webhook" in suites:
        print("webhook:")
        result["webhook"] = bench_webhook(50 if a.quick else 200)
    if "detection" in suites:
        print("detection:")
        result["detection"] = bench_detection(engine, reps=1 if a.quick else 3)
    config.REPORTS_DIR.mkdir(exist_ok=True)
    (config.REPORTS_DIR / "benchmark.json").write_text(json.dumps(result, indent=2))
    (config.REPORTS_DIR / "benchmark.md").write_text(_markdown(result), encoding="utf-8")
    print(f"\nsaved {config.REPORTS_DIR / 'benchmark.md'}")


if __name__ == "__main__":
    main()
