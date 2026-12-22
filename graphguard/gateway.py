"""Step 9: API Gateway / Service Mesh Enforcement (a stand-in for Envoy / Istio).

Holds the rules received by webhook and answers "may this request pass?" for every call.
Every rule expires (`expires_at`, default `config.RULE_TTL_SECONDS` = 1 h, or the rule's own
`ttl_seconds`), so a wrong automatic block heals itself; if the threat is still there, Graph Guard
decides again and the webhook re-sends the rule.
"""

from __future__ import annotations

import heapq
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Callable

from . import config
from .collector import template_path
from .zero_trust import decision_key

ACTIONS = {
    "block_ip": ("ip",),
    "block_token": ("token",),
    "reauthenticate": ("principal", "token"),
    "rate_limit": ("token", "per_minute"),
    "block_route": ("caller_service", "service", "method", "template"),
    "block_endpoint": ("service", "method", "template"),
}


class APIGateway:
    """Rules are indexed by what they match, so a check costs O(1) however many rules exist."""

    def __init__(self, ttl_seconds: float | None = config.RULE_TTL_SECONDS,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.ttl_seconds = ttl_seconds   # None or 0: rules never expire
        self.clock = clock               # wall clock (UTC) for expiry; check(now=...) is traffic time
        self.rules: dict[tuple, dict] = {}
        self.expired = 0
        self._calls: dict[str, deque] = defaultdict(deque)
        self._expiry: list[tuple[datetime, tuple]] = []   # heap of (expires_at, key)
        self._reset_index()

    def _reset_index(self) -> None:
        self._ips: set[str] = set()
        self._tokens: set[str] = set()
        self._reauth: set[str] = set()
        self._endpoints: set[tuple] = set()
        self._routes: set[tuple] = set()
        self._limits: dict[str, int] = {}

    def _index(self, r: dict) -> None:
        a = r["action"]
        if a == "block_ip":
            self._ips.add(r["ip"])
        elif a == "block_token":
            self._tokens.add(r["token"])
        elif a == "reauthenticate":
            self._reauth.add(r["token"])
        elif a == "block_endpoint":
            self._endpoints.add((r["service"], r["method"], r["template"]))
        elif a == "block_route":
            self._routes.add((r["caller_service"], r["service"], r["method"], r["template"]))
        elif a == "rate_limit":
            self._limits[r["token"]] = min(int(r["per_minute"]), self._limits.get(r["token"], 10**9))

    def apply_rule(self, rule: dict) -> dict:
        action = rule.get("action")
        if action not in ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        missing = [f for f in ACTIONS[action] if rule.get(f) in (None, "")]
        if missing:
            raise ValueError(f"{action} needs {', '.join(missing)}")
        rule = {k: v for k, v in rule.items() if k not in ("applied_at", "expires_at")}
        key = decision_key({k: v for k, v in rule.items() if k != "ttl_seconds"})
        self.expire()
        now = self.clock()
        ttl = rule.get("ttl_seconds", self.ttl_seconds)
        expires = now + timedelta(seconds=float(ttl)) if ttl else None
        if key in self.rules:   # the same decision again: keep the rule, extend its lifetime
            stored = self.rules[key]
            old = stored.get("expires_at")
            if old and (expires is None or expires > datetime.fromisoformat(old)):
                stored["expires_at"] = expires.isoformat(timespec="seconds") if expires else None
                if expires:
                    heapq.heappush(self._expiry, (expires, key))
                return {"status": "renewed", "rule": stored}
            return {"status": "exists", "rule": stored}
        stored = dict(rule, applied_at=now.isoformat(timespec="seconds"),
                      expires_at=expires.isoformat(timespec="seconds") if expires else None)
        self.rules[key] = stored
        self._index(stored)
        if expires:
            heapq.heappush(self._expiry, (expires, key))
        return {"status": "applied", "rule": stored}

    def expire(self) -> int:
        """Drop rules whose expires_at has passed. Cheap when nothing is due (one heap peek)."""
        now = self.clock()
        if not self._expiry or self._expiry[0][0] > now:
            return 0
        gone = 0
        while self._expiry and self._expiry[0][0] <= now:
            at, key = heapq.heappop(self._expiry)
            r = self.rules.get(key)
            if r and r.get("expires_at") and datetime.fromisoformat(r["expires_at"]) <= now:
                del self.rules[key]
                gone += 1
        if gone:  # several rules can share one index entry, so rebuild from what is left
            self.expired += gone
            self._reset_index()
            for r in self.rules.values():
                self._index(r)
        return gone

    def reset(self) -> None:
        self.rules.clear()
        self._calls.clear()
        self._expiry.clear()
        self._reset_index()

    def list_rules(self) -> list[dict]:
        self.expire()
        return list(self.rules.values())

    def revoked_tokens(self) -> set[str]:
        self.expire()
        return self._tokens | self._reauth

    def check(self, *, token: str, service: str, method: str, path: str, caller_service: str | None = None,
              src_ip: str | None = None, now: datetime | None = None) -> tuple[int, str | None]:
        self.expire()
        template, _ = template_path(path)
        method = method.upper()
        if src_ip in self._ips:
            return 403, "IP blocked"
        if (service, method, template) in self._endpoints:
            return 403, "endpoint blocked (shadow API)"
        if token in self._tokens:
            return 403, "token blocked"
        if caller_service and (caller_service, service, method, template) in self._routes:
            return 403, "route blocked (least privilege)"
        if token in self._reauth:
            return 401, "re-authentication required"
        limit = self._limits.get(token)
        if limit is not None:
            now = now or datetime.now()
            q = self._calls[token]
            while q and (now - q[0]).total_seconds() > 60:
                q.popleft()
            if len(q) >= limit:
                return 429, "rate limited"
            q.append(now)
        return 200, None
