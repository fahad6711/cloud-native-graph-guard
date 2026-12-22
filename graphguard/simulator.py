"""Step 1-2: QuickCart traffic generator.

Produces the two "diaries" from the report as JSON-style records:
  * API telemetry  {"kind": "api", ts, token, src_ip, service, method, path, status, latency_ms}
  * IAM logs       {"kind": "iam", ts, event, token, principal, principal_type, scopes, mfa}

Every API record carries an "attack" field (None, "A", "B" or "C"). The collector keeps it only
as a ground-truth label for evaluation; detection never reads it.

Attacks (from the report):
  A  stolen customer token reads hundreds of other people's orders (BOLA)
  B  the forgotten /api/v1/export-customers shadow API is used to download customers
  C  the hacked Product service calls the Payment service (lateral movement)
"""

from __future__ import annotations

import itertools
import math
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .quickcart import BASE_LATENCY_MS, SERVICES, SHADOW_ENDPOINT

# Share of peak traffic for each hour of the day (quiet at night, busy in the evening).
HOURLY_ACTIVITY = [
    0.15, 0.10, 0.08, 0.06, 0.06, 0.08, 0.15, 0.30, 0.45, 0.55, 0.60, 0.65,
    0.70, 0.65, 0.60, 0.60, 0.65, 0.75, 0.90, 1.00, 1.00, 0.90, 0.60, 0.30,
]
SESSIONS_PER_USER_PER_HOUR = 4.0
N_PRODUCTS = 200

FIRST_NAMES = [
    "riya", "arjun", "meera", "rahul", "anjali", "vikram", "sneha", "kiran", "nikhil", "divya",
    "aditya", "pooja", "rohan", "lakshmi", "sanjay", "neha", "varun", "kavya", "manoj", "asha",
]

USER_SCOPES = ["login", "products:read", "cart:write", "orders:own"]

# Multi-hop lateral movement (attack D):
# (entry service, endpoint it exploits, pivot service that becomes compromised,
#  stage-2 calls the pivot is NOT allowed to make, stage-2 calls it IS allowed to make but abuses)
LATERAL_CHAINS = [
    ("product", ("cart", "GET", "/cart"), "cart",
     [("payment", "POST", "/pay")], [("product", "GET", "/products/{id}")]),
    ("product", ("order", "GET", "/orders/{id}"), "order",
     [], [("payment", "POST", "/pay"), ("cart", "GET", "/cart")]),
    ("login", ("order", "GET", "/orders/{id}"), "order",
     [("legacy-export", "GET", "/api/v1/export-customers")], [("payment", "POST", "/pay")]),
    ("cart", ("order", "POST", "/orders"), "order",
     [], [("payment", "POST", "/pay")]),
    ("login", ("cart", "GET", "/cart"), "cart",
     [("order", "GET", "/orders/{id}")], [("product", "GET", "/products/{id}")]),
]


@dataclass
class Customer:
    name: str
    home_ip: str
    mobile_ip: str
    orders: list[int] = field(default_factory=list)
    token: str = ""


def _ts(t: datetime) -> str:
    return t.isoformat(timespec="milliseconds")


class QuickCartSimulator:
    def __init__(self, n_users: int = 40, seed: int = 0):
        self.rng = random.Random(seed)
        self._token_seq = itertools.count(10 + seed * 1000)
        self._order_seq = itertools.count(1000)
        self.pending_iam: list[dict] = []
        self.service_ip = {s: f"10.0.1.{i + 10}" for i, s in enumerate(SERVICES)}
        self.service_tokens = {s: f"S-{s}" for s in SERVICES}
        self.truth: dict = {"compromised": set(), "pivots": [], "future": set()}
        self.customers: dict[str, Customer] = {}
        self.order_owner: dict[int, str] = {}
        start = datetime(2026, 10, 1)
        for i in range(n_users):
            base = FIRST_NAMES[i % len(FIRST_NAMES)]
            name = base if i < len(FIRST_NAMES) else f"{base}{i // len(FIRST_NAMES)}"
            c = Customer(name=name, home_ip=self._public_ip("103"), mobile_ip=self._public_ip("49"))
            for _ in range(self.rng.randint(1, 5)):
                self._new_order(c)
            self.customers[name] = c
            self.issue_token(c, start)
        self.pending_iam.clear()  # initial tokens are part of the snapshot, not news

    # ---------- identities ----------

    def _public_ip(self, first: str) -> str:
        r = self.rng
        return f"{first}.{r.randint(1, 254)}.{r.randint(1, 254)}.{r.randint(1, 254)}"

    def _new_order(self, c: Customer) -> int:
        oid = next(self._order_seq)
        c.orders.append(oid)
        self.order_owner[oid] = c.name
        return oid

    def issue_token(self, c: Customer, ts: datetime, mfa: bool = False) -> str:
        c.token = f"T-{next(self._token_seq)}"
        self.pending_iam.append(self._token_record(c, ts, mfa))
        return c.token

    def _token_record(self, c: Customer, ts: datetime, mfa: bool = False) -> dict:
        return {
            "kind": "iam", "ts": _ts(ts), "event": "token_issued", "token": c.token,
            "principal": c.name, "principal_type": "user", "scopes": USER_SCOPES, "mfa": mfa,
            "ip": c.home_ip, "known_ips": [c.home_ip, c.mobile_ip],
        }

    def reauthenticate(self, name: str, ts: datetime) -> str:
        """Owner proves who they are again (OTP) and receives a fresh token."""
        return self.issue_token(self.customers[name], ts, mfa=True)

    def iam_snapshot(self, ts: datetime) -> list[dict]:
        """Export of every active token, as an IAM system would provide."""
        recs = [self._token_record(c, ts) for c in self.customers.values()]
        recs += [{
            "kind": "iam", "ts": _ts(ts), "event": "token_issued", "token": tok,
            "principal": svc, "principal_type": "service", "scopes": [f"svc:{svc}"], "mfa": False,
            "ip": self.service_ip[svc],
        } for svc, tok in self.service_tokens.items()]
        return recs

    def drain_iam(self) -> list[dict]:
        recs, self.pending_iam = self.pending_iam, []
        return recs

    # ---------- telemetry ----------

    def _api(self, t, token, ip, service, method, path, template, status=None, attack=None, latency=None):
        r = self.rng
        if status is None:
            status = 200 if r.random() > 0.02 else r.choice([400, 404, 500])
        if latency is None:
            latency = BASE_LATENCY_MS.get((service, method, template), 50) * r.lognormvariate(0, 0.35)
        return {
            "kind": "api", "ts": _ts(t), "token": token, "src_ip": ip, "service": service,
            "method": method, "path": path, "status": status, "latency_ms": round(latency, 1),
            "attack": attack,
        }

    def _internal(self, t, caller, service, method, path, template, attack=None, status=None):
        return self._api(t, self.service_tokens[caller], self.service_ip[caller], service, method,
                         path, template, status=status, attack=attack)

    def _session(self, c: Customer, t: datetime) -> list[dict]:
        r = self.rng
        ip = c.home_ip if r.random() < 0.85 else c.mobile_ip
        recs: list[dict] = []

        def call(service, method, path, template):
            nonlocal t
            t += timedelta(seconds=r.uniform(1, 8))
            recs.append(self._api(t, c.token, ip, service, method, path, template))

        if r.random() < 0.3:
            call("login", "POST", "/login", "/login")
        for _ in range(r.randint(1, 3)):
            call("product", "GET", "/products", "/products")
        for _ in range(r.randint(0, 4)):
            pid = r.randint(1, N_PRODUCTS)
            call("product", "GET", f"/products/{pid}", "/products/{id}")
        for _ in range(r.randint(0, 3)):
            call("cart", "POST", "/cart", "/cart")
            pid = r.randint(1, N_PRODUCTS)
            recs.append(self._internal(t + timedelta(milliseconds=15), "cart", "product", "GET",
                                       f"/products/{pid}", "/products/{id}"))
        if r.random() < 0.4:
            call("cart", "GET", "/cart", "/cart")
        if r.random() < 0.12:
            call("order", "POST", "/orders", "/orders")
            self._new_order(c)
            recs.append(self._internal(t + timedelta(milliseconds=20), "order", "cart", "GET", "/cart", "/cart"))
            recs.append(self._internal(t + timedelta(milliseconds=60), "order", "payment", "POST", "/pay", "/pay"))
        for _ in range(r.randint(0, 2)):
            oid = r.choice(c.orders)
            call("order", "GET", f"/orders/{oid}", "/orders/{id}")
        return recs

    def normal_traffic(self, start: datetime, minutes: float) -> list[dict]:
        lam = SESSIONS_PER_USER_PER_HOUR * HOURLY_ACTIVITY[start.hour] * minutes / 60
        recs: list[dict] = []
        for c in self.customers.values():
            if c.name == "mallory":
                continue
            for _ in range(self._poisson(lam)):
                t = start + timedelta(seconds=self.rng.uniform(0, minutes * 60))
                recs += self._session(c, t)
        return recs

    def _poisson(self, lam: float) -> int:
        limit, k, p = math.exp(-lam), 0, 1.0
        while True:
            p *= self.rng.random()
            if p <= limit:
                return k
            k += 1

    def _spread(self, start: datetime, minutes: float, n: int) -> list[datetime]:
        return sorted(start + timedelta(seconds=self.rng.uniform(0, minutes * 60)) for _ in range(n))

    # ---------- attacks ----------

    def attack_a(self, start, minutes, victim: str | None = None, volume: int | None = None,
                 token: str | None = None, ip: str | None = None) -> list[dict]:
        """BOLA: a stolen token enumerates other customers' orders."""
        r = self.rng
        victim_c = self.customers[victim] if victim else r.choice(list(self.customers.values()))
        token = token or victim_c.token
        ip = ip or f"185.220.101.{r.randint(1, 254)}"
        volume = volume if volume is not None else r.randint(60, 400)
        top = max(self.order_owner) + 50
        recs = []
        for t in self._spread(start, minutes, volume):
            oid = r.randint(1000, top)
            status = 200 if oid in self.order_owner else 404
            recs.append(self._api(t, token, ip, "order", "GET", f"/orders/{oid}", "/orders/{id}",
                                  status=status, attack="A"))
        return recs

    def ensure_mallory(self, ts: datetime) -> Customer:
        if "mallory" not in self.customers:
            c = Customer(name="mallory", home_ip=f"45.83.{self.rng.randint(1, 254)}.{self.rng.randint(1, 254)}",
                         mobile_ip=self._public_ip("45"))
            self.customers["mallory"] = c
            self.issue_token(c, ts)
        return self.customers["mallory"]

    def attack_b(self, start, minutes, calls: int | None = None, probes: int | None = None) -> list[dict]:
        """Shadow API abuse: a registered user finds and uses the forgotten export endpoint."""
        r = self.rng
        m = self.ensure_mallory(start)
        calls = calls if calls is not None else r.randint(1, 5)
        probes = probes if probes is not None else r.randint(0, 3)
        svc, method, path = SHADOW_ENDPOINT
        recs = []
        for t in self._spread(start, minutes, probes):
            p = r.choice(["/api/v1/users", "/api/v1/admin", "/api/v1/backup", "/api/v2/export"])
            recs.append(self._api(t, m.token, m.home_ip, svc, "GET", p, p, status=404, attack="B", latency=8.0))
        for t in self._spread(start, minutes, calls):
            recs.append(self._api(t, m.token, m.home_ip, svc, method, path, path, status=200, attack="B"))
        return recs

    def attack_c(self, start, minutes, calls: int | None = None) -> list[dict]:
        """Lateral movement: the compromised Product service calls Payment (and reads orders)."""
        r = self.rng
        calls = calls if calls is not None else r.randint(3, 30)
        self.truth["compromised"].add("product")
        recs = [self._internal(t, "product", "payment", "POST", "/pay", "/pay", attack="C")
                for t in self._spread(start, minutes, calls)]
        for t in self._spread(start, minutes, r.randint(0, 3)):
            oid = r.choice(list(self.order_owner))
            recs.append(self._internal(t, "product", "order", "GET", f"/orders/{oid}", "/orders/{id}", attack="C"))
        return recs

    def _concrete(self, endpoint: tuple[str, str, str]) -> str:
        template = endpoint[2]
        if "{id}" not in template:
            return template
        oid = self.rng.choice(list(self.order_owner)) if "orders" in template else self.rng.randint(1, N_PRODUCTS)
        return template.replace("{id}", str(oid))

    def attack_d(self, start, minutes, chain: int | None = None, stage: int = 2,
                 calls: int | None = None, intensity: float = 1.0) -> list[dict]:
        """Multi-hop lateral movement. Stage 1: the entry service exploits an endpoint of the pivot
        service. Stage 2: the now-compromised pivot uses (and exceeds) its own permissions."""
        r = self.rng
        entry, exploit, pivot, unauthorized, abused = LATERAL_CHAINS[r.randrange(len(LATERAL_CHAINS)) if chain is None else chain]
        recs = []
        for t in self._spread(start, minutes, calls if calls is not None else r.randint(2, 10)):
            recs.append(self._internal(t, entry, exploit[0], exploit[1], self._concrete(exploit), exploit[2], attack="D"))
        self.truth["compromised"].add(entry)
        self.truth["pivots"].append((exploit, pivot))
        if stage >= 2:
            self.truth["compromised"].add(pivot)
            for ep in unauthorized:
                for t in self._spread(start, minutes, max(1, round(r.randint(1, 8) * intensity))):
                    recs.append(self._internal(t, pivot, ep[0], ep[1], self._concrete(ep), ep[2], attack="D"))
            for ep in abused:
                for t in self._spread(start, minutes, max(1, round(r.randint(10, 40) * intensity))):
                    recs.append(self._internal(t, pivot, ep[0], ep[1], self._concrete(ep), ep[2], attack="D"))
        else:
            self.truth["future"].add(pivot)
        return recs

    # ---------- whole windows ----------

    def window(self, start: datetime, minutes: float = 10, attacks: tuple[str, ...] = (),
               dirty: bool = True, attack_kwargs: dict | None = None) -> list[dict]:
        """IAM snapshot + normal traffic + chosen attacks for one analysis window.

        `self.truth` afterwards holds what the attacker controls (for training / evaluation only):
        compromised services, pivots (exploited endpoint -> service) and services about to fall."""
        attack_kwargs = attack_kwargs or {}
        self.truth = {"compromised": set(), "pivots": [], "future": set()}
        recs = self.iam_snapshot(start)
        api = self.normal_traffic(start, minutes)
        for a in attacks:
            fn = {"A": self.attack_a, "B": self.attack_b, "C": self.attack_c, "D": self.attack_d}[a]
            api += fn(start, minutes, **attack_kwargs.get(a, {}))
        recs += self.drain_iam()
        if dirty:
            api += self._noise(api)
        self.rng.shuffle(api)
        return recs + api

    def _noise(self, api: list[dict]) -> list[dict]:
        """Duplicate and broken lines, so the collector has something to clean."""
        r = self.rng
        noise = [dict(x) for x in r.sample(api, k=min(len(api), max(1, len(api) // 100)))] if api else []
        noise.append({"kind": "api", "ts": "not-a-time", "token": "T-0", "path": "/"})
        noise.append({"kind": "api", "service": "cart"})
        return noise

    def random_start(self, base: datetime | None = None, hour: int | None = None) -> datetime:
        base = base or datetime(2026, 10, 1)
        h = self.rng.randrange(24) if hour is None else hour
        return base + timedelta(days=self.rng.randrange(28), hours=h, minutes=self.rng.randrange(50))
