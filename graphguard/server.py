"""Live Graph Guard: the full loop running in real time, with a dashboard.

    python -m graphguard.server            then open http://127.0.0.1:8000

Every tick the QuickCart simulator produces traffic, the gateway lets it through or refuses it
using its current rules, the collector ingests it, and every few ticks the engine re-analyses the
last WINDOW_MINUTES of simulated traffic. New Zero-Trust decisions travel to the gateway as signed
HTTP webhooks (POST /gateway/rules), closing the loop of Step 9. GET /gateway/istio exports the same
rules as Istio AuthorizationPolicies for a real mesh. Gateway rules expire after GG_RULE_TTL seconds
(default 1 h) unless the decision is made again.

    GG_SHADOW=1 python -m graphguard.server    shadow mode: every decision is logged and shown on the
                                               dashboard (and counted as "would block"), none is applied
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse

from . import config
from .collector import Collector, Event
from .gateway import APIGateway
from .istio import rules_to_istio, to_yaml
from .pipeline import GuardEngine, load_engine
from .simulator import QuickCartSimulator
from .storage import TelemetryStore
from .webhook import WebhookDispatcher, verify
from .zero_trust import decision_key

log = logging.getLogger("graphguard.server")
IMMEDIATE_ACTIONS = {"block_route", "block_endpoint"}
STATIC = Path(__file__).parent / "static"

ATTACKS = {
    "A": {"title": "Stolen token reads other people's orders (BOLA)", "ticks": 15},
    "B": {"title": "Forgotten export API is used (shadow API)", "ticks": 12},
    "C": {"title": "Hacked Product service calls Payment (lateral movement)", "ticks": 12},
    "D": {"title": "Multi-hop: Product exploits Order, then Order abuses its payment access", "ticks": 20},
}
D_STAGE2_AFTER = 8  # ticks of stage 1 (exploit only) before the pivot starts acting


class LiveSystem:
    def __init__(self, engine: GuardEngine, webhook_url: str | None, store: TelemetryStore | None = None,
                 shadow: bool | None = None):
        self.engine = engine
        self.shadow = config.SHADOW_MODE if shadow is None else shadow
        self.gateway = APIGateway()
        self.shadow_gateway = APIGateway()   # shadow mode: the rules that *would* be enforced
        self.dispatcher = WebhookDispatcher(url=webhook_url, gateway=self.gateway, secret=config.WEBHOOK_SECRET,
                                            shadow=self.shadow, shadow_gateway=self.shadow_gateway)
        self.store = store
        self.lock = asyncio.Lock()
        self.analysis_ms: deque[float] = deque(maxlen=200)
        self._reset_world()

    def _reset_world(self) -> None:
        self.sim = QuickCartSimulator(n_users=config.N_USERS, seed=random.randrange(10_000))
        self.clock = datetime.now().replace(hour=19, minute=0, second=0, microsecond=0)
        self.collector = Collector()
        self.collector.ingest(self.sim.iam_snapshot(self.clock))
        self.engine.known_ips = self.collector.known_ips
        self.events: deque[Event] = deque()
        self.active: dict[str, dict] = {}
        self.timeline: deque[dict] = deque(maxlen=150)
        self.webhooks: deque[dict] = deque(maxlen=150)
        self.report: dict | None = None
        self.ticks = 0
        self.blocked_requests = 0
        self.would_block_requests = 0   # shadow mode: refused by the shadow rules, let through
        self.total_requests = 0
        self.handled_reauth: set[str] = set()
        self.streak: dict[tuple, int] = {}

    def reset(self) -> None:
        self.gateway.reset()
        self.shadow_gateway.reset()
        self.dispatcher.reset()
        self._reset_world()
        self.note("system reset")

    def note(self, text: str, kind: str = "info") -> None:
        self.timeline.appendleft({"sim_time": self.clock.strftime("%H:%M:%S"), "kind": kind, "text": text})

    # ---------- attacks

    def start_attack(self, name: str) -> None:
        if name in self.active:
            return
        state = {"ticks": ATTACKS[name]["ticks"], "age": 0}
        if name == "A":
            victim = self.sim.customers["riya"]
            state.update(token=victim.token, ip=f"185.220.101.{random.randint(1, 254)}")
            self.note(f"attack A started: attacker uses Riya's token {victim.token} from {state['ip']}", "attack")
        elif name == "B":
            self.sim.ensure_mallory(self.clock)
            self.note("attack B started: mallory probes for forgotten APIs", "attack")
        elif name == "C":
            self.note("attack C started: Product service is compromised", "attack")
        else:
            self.note("attack D started: Product service exploits GET /orders/{id} on Order", "attack")
        self.active[name] = state

    def _attack_traffic(self, minutes: float) -> list[dict]:
        recs = []
        for name, st in list(self.active.items()):
            if name == "A":
                recs += self.sim.attack_a(self.clock, minutes, volume=random.randint(10, 20), token=st["token"], ip=st["ip"])
            elif name == "B":
                recs += self.sim.attack_b(self.clock, minutes, calls=int(random.random() < 0.4),
                                          probes=int(random.random() < 0.3))
            elif name == "C":
                recs += self.sim.attack_c(self.clock, minutes, calls=random.randint(1, 3))
            else:
                stage = 1 if st["age"] < D_STAGE2_AFTER else 2
                if st["age"] == D_STAGE2_AFTER:
                    self.note("attack D stage 2: the compromised Order service starts abusing POST /pay", "attack")
                recs += self.sim.attack_d(self.clock, minutes, chain=1, stage=stage, calls=random.randint(1, 2),
                                          intensity=0.15)
            st["ticks"] -= 1
            st["age"] += 1
            if st["ticks"] <= 0:
                del self.active[name]
                self.note(f"attack {name} stopped", "attack")
        return recs

    # ---------- the loop

    def _enforce(self, recs: list[dict]) -> None:
        """Gateway / mesh: every request is checked against the current rules."""
        for r in recs:
            if r.get("kind") != "api":
                continue
            self.total_requests += 1
            caller = r["token"][2:] if r["token"].startswith("S-") else None
            status, why = self.gateway.check(token=r["token"], service=r["service"], method=r["method"],
                                             path=r["path"], caller_service=caller, src_ip=r["src_ip"],
                                             now=datetime.fromisoformat(r["ts"]))
            if status != 200:
                r.update(status=status, latency_ms=1.0, blocked=why)
                self.blocked_requests += 1
            elif self.shadow and self.shadow_gateway.rules:
                st, _ = self.shadow_gateway.check(token=r["token"], service=r["service"], method=r["method"],
                                                  path=r["path"], caller_service=caller, src_ip=r["src_ip"],
                                                  now=datetime.fromisoformat(r["ts"]))
                self.would_block_requests += st != 200

    def _confirmed(self, decisions: list[dict]) -> list[dict]:
        """Policy violations act at once; behavioural verdicts must repeat in consecutive analyses."""
        now = {decision_key(d): d for d in decisions}
        ready = [d for k, d in now.items()
                 if d["action"] in IMMEDIATE_ACTIONS or d["risk"] >= 1.0
                 or self.streak.get(k, 0) + 1 >= config.CONFIRM_ANALYSES]
        self.streak = {k: self.streak.get(k, 0) + 1 for k in now}
        return ready

    def _reauthenticate_victims(self) -> None:
        for tok in self.gateway.revoked_tokens() - self.handled_reauth:
            self.handled_reauth.add(tok)
            owner = next((c for c in self.sim.customers.values() if c.token == tok), None)
            if owner and owner.name != "mallory":
                new = self.sim.reauthenticate(owner.name, self.clock)
                self.note(f"{owner.name} confirmed an OTP and received a fresh token {new}", "action")

    async def tick(self) -> None:
        minutes = config.TICK_SIM_SECONDS / 60
        async with self.lock:
            recs = self.sim.normal_traffic(self.clock, minutes) + self._attack_traffic(minutes)
            self._enforce(recs)
            recs += self.sim.drain_iam()
            new_events = self.collector.ingest(recs)
            self.events.extend(new_events)
            if self.store:
                self.store.insert_events(new_events)
            self.clock += timedelta(seconds=config.TICK_SIM_SECONDS)
            cutoff = self.clock - timedelta(minutes=config.WINDOW_MINUTES)
            while self.events and self.events[0].ts < cutoff:
                self.events.popleft()
            self.ticks += 1
            snapshot = sorted(self.events, key=lambda e: e.ts) if self.ticks % config.ANALYZE_EVERY_TICKS == 0 else None

        if snapshot is None:
            return
        t0 = time.perf_counter()
        report = await asyncio.to_thread(self.engine.analyze, snapshot)
        self.analysis_ms.append((time.perf_counter() - t0) * 1000)
        self.report = report
        results = await self.dispatcher.adispatch(self._confirmed(report["decisions"]))
        for res in results:
            p = res["payload"]
            target = ", ".join(f"{k}={v}" for k, v in p.items() if k not in ("action", "reason", "risk"))
            self.webhooks.appendleft({"sim_time": self.clock.strftime("%H:%M:%S"), **res})
            if res.get("via") == "shadow":
                self.note(f"[shadow] would send {p['action']} ({target}) - {p['reason']}; not applied", "shadow")
            else:
                self.note(f"webhook {p['action']} ({target}) - {p['reason']}", "action")
            if self.store:
                self.store.insert_decision(p, self.clock, res)
        async with self.lock:
            self._reauthenticate_victims()

    def state(self) -> dict:
        r = self.report or {}
        lat = sorted(d["latency_ms"] for d in self.dispatcher.deliveries if "latency_ms" in d)
        an = sorted(self.analysis_ms)
        pct = lambda xs, q: round(xs[min(len(xs) - 1, int(q * len(xs)))], 1) if xs else None  # noqa: E731
        return {
            "sim_time": self.clock.strftime("%Y-%m-%d %H:%M:%S"),
            "ticks": self.ticks,
            "window_minutes": config.WINDOW_MINUTES,
            "shadow_mode": self.shadow,
            "rule_ttl_seconds": self.gateway.ttl_seconds,
            "stats": {
                "events_in_window": len(self.events), "total_requests": self.total_requests,
                "blocked_requests": self.blocked_requests, "rules": len(self.gateway.list_rules()),
                "would_block_requests": self.would_block_requests, "shadow_rules": len(self.shadow_gateway.list_rules()),
                "expired_rules": self.gateway.expired,
                "alerts": len(r.get("alerts", [])), "incidents": len(r.get("incidents", [])),
                "analysis_ms_p50": pct(an, 0.5), "analysis_ms_p95": pct(an, 0.95),
                "webhook_ms_p50": pct(lat, 0.5), "webhook_ms_p95": pct(lat, 0.95),
                **dict(self.collector.stats),
            },
            "active_attacks": {k: {"title": ATTACKS[k]["title"], "ticks_left": v["ticks"]} for k, v in self.active.items()},
            "attacks": {k: v["title"] for k, v in ATTACKS.items()},
            "graph": {"nodes": r.get("nodes", []), "edges": r.get("edges", [])},
            "alerts": r.get("alerts", []),
            "incidents": r.get("incidents", []),
            "attack_paths": r.get("attack_paths", []),
            "next_hops": r.get("next_hops", []),
            "shadow_apis": r.get("shadow_apis", {}),
            "rules": self.gateway.list_rules(),
            "shadow_rules": self.shadow_gateway.list_rules(),
            "webhooks": list(self.webhooks)[:40],
            "timeline": list(self.timeline)[:60],
        }


system: LiveSystem | None = None


async def _loop() -> None:
    while True:
        try:
            await system.tick()
        except Exception:  # keep the demo alive; the error is in the log
            log.exception("tick failed")
        await asyncio.sleep(config.TICK_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global system
    engine = load_engine(log=log.info)
    store = TelemetryStore(config.DB_PATH) if config.DB_PATH else None
    system = LiveSystem(engine, config.WEBHOOK_URL, store)
    system.note("Graph Guard started; watching QuickCart" + (f" (storing telemetry in {config.DB_PATH})" if store else "")
                + (" in SHADOW MODE: decisions are logged, not applied" if system.shadow else ""))
    task = asyncio.create_task(_loop())
    yield
    task.cancel()
    if store:
        store.close()


app = FastAPI(title="Cloud-Native API Graph Guard", version="0.2.0", lifespan=lifespan)


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC / "index.html")


@app.get("/api/state")
def state():
    return system.state()


@app.post("/api/attack/{name}")
async def attack(name: str):
    name = name.upper()
    if name not in ATTACKS:
        raise HTTPException(404, "attack must be one of " + ", ".join(ATTACKS))
    async with system.lock:
        system.start_attack(name)
    return {"started": name, "title": ATTACKS[name]["title"]}


@app.post("/api/reset")
async def reset():
    async with system.lock:
        system.reset()
    return {"reset": True}


@app.post("/ingest")
async def ingest(records: list[dict]):
    """Collector endpoint for external telemetry (gateway access logs, IAM audit logs)."""
    async with system.lock:
        events = system.collector.ingest(records)
        system.events.extend(events)
        if system.store:
            system.store.insert_events(events)
    return {"accepted": len(events), "stats": dict(system.collector.stats)}


# ---------- the gateway's control plane (webhook receiver) ----------

@app.post("/gateway/rules")
async def add_rule(request: Request):
    body = await request.body()
    if config.WEBHOOK_SECRET and not verify(config.WEBHOOK_SECRET, request.headers.get("X-GraphGuard-Timestamp"),
                                            request.headers.get("X-GraphGuard-Signature"), body):
        raise HTTPException(401, "bad or missing webhook signature")
    try:
        if system.shadow:   # an external sender in shadow mode: record it, do not enforce
            log.info("[shadow] received rule %s; not applied", body.decode(errors="replace"))
            return {**system.shadow_gateway.apply_rule(json.loads(body)), "shadow": True}
        return system.gateway.apply_rule(json.loads(body))
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/gateway/rules")
def list_rules():
    return system.gateway.list_rules()


@app.get("/gateway/istio", response_class=PlainTextResponse)
def istio():
    """Current rules as Istio AuthorizationPolicy YAML (kubectl apply -f -)."""
    return to_yaml(rules_to_istio(system.gateway.list_rules(), namespace=config.ISTIO_NAMESPACE))


@app.post("/gateway/check")
def check(req: dict):
    """Ask the gateway whether a request may pass: {token, service, method, path, caller_service?, src_ip?}."""
    try:
        status, why = system.gateway.check(token=req["token"], service=req["service"], method=req["method"],
                                           path=req["path"], caller_service=req.get("caller_service"),
                                           src_ip=req.get("src_ip"))
    except KeyError as exc:
        raise HTTPException(422, f"missing field {exc}") from exc
    out = {"status": status, "reason": why or "allowed"}
    if system.shadow:
        st, w = system.shadow_gateway.check(token=req["token"], service=req["service"], method=req["method"],
                                            path=req["path"], caller_service=req.get("caller_service"),
                                            src_ip=req.get("src_ip"))
        out["shadow"] = {"status": st, "reason": w or "allowed"}
    return out


def main() -> None:
    import uvicorn
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    print(f"\n  Graph Guard dashboard: http://127.0.0.1:{config.PORT}\n")
    uvicorn.run(app, host="127.0.0.1", port=config.PORT, log_level="warning")


if __name__ == "__main__":
    main()
