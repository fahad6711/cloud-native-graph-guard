"""Step 8: Webhook / Automated Mitigation. Sends each new decision to the gateway exactly once.

    POST /gateway/rules
    X-GraphGuard-Delivery:  <uuid>                     (idempotency / audit)
    X-GraphGuard-Timestamp: <unix seconds>             (replay protection)
    X-GraphGuard-Signature: sha256=<hex HMAC of "timestamp.body" with the shared secret>
    {"action": "block_token", "token": "T-88", "reason": "...", "risk": 0.94}

Delivery is retried with exponential backoff on network errors and 5xx answers. Every attempt is kept
in `deliveries` with its latency (used by the performance tests). A decision is sent again once its
gateway rule may have expired (`resend_after`, default the rule TTL) if Graph Guard still makes it.

Shadow mode (`GG_SHADOW=1`, or `shadow=True`): decisions are logged and kept in `deliveries` as
"shadow", and recorded in an optional `shadow_gateway` (what *would* be enforced), but nothing is sent
and no rule touches traffic. Use it to measure false blocks on a new system before switching on.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
import uuid
from collections import deque

import httpx

from . import config
from .gateway import APIGateway
from .zero_trust import decision_key

log = logging.getLogger("graphguard.webhook")
MAX_SKEW_SECONDS = 300


def sign(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify(secret: str, timestamp: str | None, signature: str | None, body: bytes, now: float | None = None) -> bool:
    if not timestamp or not signature:
        return False
    try:
        if abs((now or time.time()) - float(timestamp)) > MAX_SKEW_SECONDS:
            return False
    except ValueError:
        return False
    return hmac.compare_digest(sign(secret, timestamp, body), signature)


class WebhookDispatcher:
    def __init__(self, url: str | None = None, gateway: APIGateway | None = None, timeout: float = 3.0,
                 secret: str | None = None, retries: int = 3, backoff: float = 0.2, shadow: bool | None = None,
                 shadow_gateway: APIGateway | None = None, resend_after: float | None = config.RULE_TTL_SECONDS):
        self.shadow = config.SHADOW_MODE if shadow is None else shadow
        if url is None and gateway is None and not self.shadow:
            raise ValueError("need a webhook url or an in-process gateway")
        self.url = url
        self.gateway = gateway
        self.shadow_gateway = shadow_gateway
        self.timeout = timeout
        self.secret = secret
        self.retries = retries
        self.backoff = backoff
        self.resend_after = resend_after   # None / 0: each decision is sent once
        self.sent: dict[tuple, float] = {}  # decision key -> time sent
        self.deliveries: deque[dict] = deque(maxlen=1000)

    def reset(self) -> None:
        self.sent.clear()
        self.deliveries.clear()

    def _new(self, decisions: list[dict]) -> list[dict]:
        fresh, now = [], time.time()
        for d in decisions:
            k = decision_key(d)
            last = self.sent.get(k)
            if last is None or (self.resend_after and now - last >= self.resend_after):
                self.sent[k] = now
                fresh.append({k2: v for k2, v in d.items() if k2 != "node"})
        return fresh

    def _shadow(self, payload: dict, t0: float) -> dict:
        """Shadow mode: log the decision and record what would be enforced, apply nothing."""
        log.info("[shadow] would apply %s", json.dumps(payload, sort_keys=True))
        res = {"payload": payload, "via": "shadow", "status": "shadow", "applied": False}
        if self.shadow_gateway is not None:
            res["would_be"] = self.shadow_gateway.apply_rule(payload)["status"]
        res["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        self.deliveries.append(res)
        return res

    def _request(self, payload: dict) -> tuple[bytes, dict]:
        body = json.dumps(payload, sort_keys=True).encode()
        ts = str(int(time.time()))
        headers = {"Content-Type": "application/json", "X-GraphGuard-Delivery": str(uuid.uuid4()),
                   "X-GraphGuard-Timestamp": ts}
        if self.secret:
            headers["X-GraphGuard-Signature"] = sign(self.secret, ts, body)
        return body, headers

    def _local(self, payload: dict, t0: float) -> dict:
        res = {"payload": payload, "via": "in-process", **self.gateway.apply_rule(payload)}
        res["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        self.deliveries.append(res)
        return res

    def _record(self, payload, t0, attempts, status=None, error=None) -> dict:
        res = {"payload": payload, "via": self.url, "attempts": attempts,
               "latency_ms": round((time.perf_counter() - t0) * 1000, 2)}
        if status is not None:
            res["http_status"] = status
        if error:
            res["error"] = error
        self.deliveries.append(res)
        return res

    def dispatch(self, decisions: list[dict]) -> list[dict]:
        if self.shadow:
            return [self._shadow(p, time.perf_counter()) for p in self._new(decisions)]
        results = []
        with httpx.Client(timeout=self.timeout) as client:
            for payload in self._new(decisions):
                t0 = time.perf_counter()
                if not self.url:
                    results.append(self._local(payload, t0))
                    continue
                body, headers = self._request(payload)
                error, status = None, None
                for attempt in range(1, self.retries + 1):
                    try:
                        r = client.post(self.url, content=body, headers=headers)
                        status = r.status_code
                        if status < 500:
                            break
                    except httpx.HTTPError as exc:
                        error = str(exc)
                    time.sleep(self.backoff * 2 ** (attempt - 1))
                if status is None and self.gateway:
                    log.warning("webhook to %s failed (%s); applying in-process", self.url, error)
                    results.append(self._local(payload, t0))
                else:
                    results.append(self._record(payload, t0, attempt, status, error if status is None else None))
        return results

    async def adispatch(self, decisions: list[dict]) -> list[dict]:
        results = []
        fresh = self._new(decisions)
        if self.shadow:
            return [self._shadow(p, time.perf_counter()) for p in fresh]
        if not fresh:
            return results
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            for payload in fresh:
                t0 = time.perf_counter()
                if not self.url:
                    results.append(self._local(payload, t0))
                    continue
                body, headers = self._request(payload)
                error, status = None, None
                for attempt in range(1, self.retries + 1):
                    try:
                        r = await client.post(self.url, content=body, headers=headers)
                        status = r.status_code
                        if status < 500:
                            break
                    except httpx.HTTPError as exc:
                        error = str(exc)
                    await asyncio.sleep(self.backoff * 2 ** (attempt - 1))
                if status is None and self.gateway:
                    log.warning("webhook to %s failed (%s); applying in-process", self.url, error)
                    results.append(self._local(payload, t0))
                else:
                    results.append(self._record(payload, t0, attempt, status, error if status is None else None))
        return results
