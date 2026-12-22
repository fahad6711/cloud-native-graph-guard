"""Step 3: Telemetry & Log Collection.

Gathers API telemetry and IAM records in one place, drops broken and duplicate lines, turns raw
paths into endpoint templates (/orders/1001 -> /orders/{id}) and joins every API call with the
identity that owns its token.
"""

from __future__ import annotations

import re
from collections import Counter, OrderedDict
from dataclasses import asdict, dataclass
from datetime import datetime

_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{36})$")
REQUIRED_API_FIELDS = ("ts", "token", "src_ip", "service", "method", "path", "status", "latency_ms")
TEXT_API_FIELDS = ("ts", "token", "src_ip", "service", "method", "path")


def template_path(path: str) -> tuple[str, str | None]:
    """Normalise a concrete path to its endpoint template and pull out the object id."""
    path = path.split("?", 1)[0].rstrip("/") or "/"
    segments, object_id = [], None
    for seg in path.split("/")[1:]:
        if _ID_SEGMENT.match(seg):
            segments.append("{id}")
            object_id = seg
        else:
            segments.append(seg)
    return "/" + "/".join(segments), object_id


@dataclass(slots=True)
class Event:
    ts: datetime
    token: str
    principal: str
    ptype: str          # "user", "service" or "unknown"
    src_ip: str
    service: str
    method: str
    path: str
    template: str
    object_id: str | None
    status: int
    latency_ms: float
    attack: str | None = None    # ground-truth label (evaluation only)
    blocked: str | None = None   # set when the gateway refused the call

    @property
    def endpoint(self) -> tuple[str, str, str]:
        return (self.service, self.method, self.template)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ts"] = self.ts.isoformat(timespec="milliseconds")
        return d


class Collector:
    def __init__(self, dedupe_memory: int = 200_000, learn_ips: bool = False):
        self.tokens: dict[str, dict] = {}
        self.known_ips: dict[str, set[str]] = {}   # principal -> IPs vouched for by IAM / baseline
        self.learn_ips = learn_ips                  # True while ingesting a trusted baseline
        self.stats: Counter = Counter()
        self._seen: OrderedDict = OrderedDict()
        self._dedupe_memory = dedupe_memory

    def is_known_ip(self, principal: str, ip: str) -> bool:
        return ip in self.known_ips.get(principal, ())

    def ingest(self, records: list[dict]) -> list[Event]:
        events = []
        for rec in sorted(records, key=lambda r: str(r.get("ts", ""))):
            self.stats["received"] += 1
            kind = rec.get("kind")
            if kind == "iam":
                self._ingest_iam(rec)
            elif kind == "api":
                ev = self._normalise_api(rec)
                if ev is not None:
                    events.append(ev)
            else:
                self.stats["dropped_malformed"] += 1
        return events

    def _ingest_iam(self, rec: dict) -> None:
        token = rec.get("token")
        if not token or not rec.get("principal"):
            self.stats["dropped_malformed"] += 1
            return
        self.stats["iam"] += 1
        if rec.get("event") == "token_revoked":
            self.tokens.pop(token, None)
            return
        self.tokens[token] = {
            "principal": rec["principal"],
            "ptype": rec.get("principal_type", "user"),
            "scopes": rec.get("scopes", []),
            "mfa": bool(rec.get("mfa", False)),
        }
        ips = [*rec.get("known_ips", []), *([rec["ip"]] if rec.get("ip") else [])]
        if ips:
            self.known_ips.setdefault(rec["principal"], set()).update(ips)

    def _normalise_api(self, rec: dict) -> Event | None:
        if any(rec.get(f) in (None, "") for f in REQUIRED_API_FIELDS) or \
                not all(isinstance(rec[f], str) for f in TEXT_API_FIELDS):
            self.stats["dropped_malformed"] += 1
            return None
        try:
            ts = datetime.fromisoformat(rec["ts"])
            status = int(rec["status"])
            latency = float(rec["latency_ms"])
        except (TypeError, ValueError):
            self.stats["dropped_malformed"] += 1
            return None

        # Real logs carry a unique id (CloudTrail eventID, Envoy x-request-id); otherwise use the content.
        key = rec.get("event_id") or (rec["ts"], rec["token"], rec["method"], rec["path"], rec["src_ip"], status)
        if key in self._seen:
            self.stats["dropped_duplicate"] += 1
            return None
        self._seen[key] = None
        if len(self._seen) > self._dedupe_memory:
            self._seen.popitem(last=False)

        ident = self.tokens.get(rec["token"])
        principal = ident["principal"] if ident else f"unknown:{rec['token']}"
        ptype = ident["ptype"] if ident else "unknown"
        if rec.get("template"):  # adapters for non-REST sources (e.g. CloudTrail) template themselves
            template, object_id = rec["template"], rec.get("object_id")
        else:
            template, object_id = template_path(rec["path"])
        if self.learn_ips and ident:
            self.known_ips.setdefault(principal, set()).add(rec["src_ip"])
        self.stats["api"] += 1
        return Event(
            ts=ts, token=rec["token"], principal=principal, ptype=ptype, src_ip=rec["src_ip"],
            service=rec["service"], method=rec["method"].upper(), path=rec["path"],
            template=template, object_id=object_id, status=status, latency_ms=latency,
            attack=rec.get("attack"), blocked=rec.get("blocked"),
        )
