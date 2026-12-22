"""API inventory + least-privilege policy, pluggable per environment.

* `SecurityPolicy.quickcart()`      the example app from the report
* `SecurityPolicy.from_file(path)`  JSON/YAML written by a team (or by `save`)
* `SecurityPolicy.from_openapi()`   documented endpoints taken from an OpenAPI spec
* `SecurityPolicy.infer(events)`    learned from a benign baseline period: what each role
                                    actually used becomes its allowed set (least privilege)

Endpoints are (service, METHOD, template) triples. Permissions are granted to *roles*; a principal's
role is looked up in `roles`, else the default role for its type (e.g. every customer -> "customer"),
else the principal name itself.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import quickcart

Endpoint = tuple[str, str, str]

DEFAULT_SENSITIVE_PATTERN = (
    r"pay|order|export|customer|secret|credential|password|key|token|admin|backup|snapshot|"
    r"iam|role|policy|user|delete|kms|getobject|putbucket"
)


@dataclass
class SecurityPolicy:
    name: str
    documented: frozenset[Endpoint]
    allowed: dict[str, frozenset[Endpoint]]
    sensitive: frozenset[Endpoint] = frozenset()
    roles: dict[str, str] = field(default_factory=dict)
    default_roles: dict[str, str] = field(default_factory=dict)
    sensitive_pattern: str | None = None
    unknown_role_allowed: bool = False   # inferred policies: identities never seen are not judged
    managed: frozenset[str] = frozenset()  # identities run by the cloud provider itself (cannot be blocked)

    # ---------- queries

    def role_of(self, ptype: str, principal: str) -> str:
        return self.roles.get(principal) or self.default_roles.get(ptype) or principal

    def is_allowed(self, ptype: str, principal: str, endpoint: Endpoint) -> bool:
        if ptype == "unknown":
            return False
        allowed = self.allowed.get(self.role_of(ptype, principal))
        if allowed is None:
            return self.unknown_role_allowed
        return endpoint in allowed

    def permissions(self, ptype: str, principal: str) -> frozenset[Endpoint]:
        return self.allowed.get(self.role_of(ptype, principal), frozenset())

    def is_documented(self, endpoint: Endpoint) -> bool:
        return endpoint in self.documented

    def is_sensitive(self, endpoint: Endpoint) -> bool:
        if endpoint in self.sensitive:
            return True
        if self.sensitive_pattern:
            return re.search(self.sensitive_pattern, f"{endpoint[0]} {endpoint[2]}", re.I) is not None
        return False

    # ---------- constructors

    @classmethod
    def quickcart(cls) -> "SecurityPolicy":
        allowed = {f"svc:{s}": a for s, a in quickcart.SERVICE_ALLOWED.items()}
        allowed["customer"] = quickcart.USER_ALLOWED
        return cls(
            name="quickcart", documented=quickcart.DOCUMENTED_ENDPOINTS, allowed=allowed,
            sensitive=quickcart.SENSITIVE_ENDPOINTS,
            roles={s: f"svc:{s}" for s in quickcart.SERVICES},
            default_roles={"user": "customer"},
        )

    @classmethod
    def infer(cls, events, name: str = "inferred", per_principal: bool = True,
              sensitive_pattern: str = DEFAULT_SENSITIVE_PATTERN, min_calls: int = 1) -> "SecurityPolicy":
        """Least privilege learned from a benign baseline: each identity may do what it did."""
        b = PolicyBuilder(per_principal)
        b.update(events)
        return b.build(name, sensitive_pattern, min_calls)

    @classmethod
    def from_openapi(cls, spec: dict | str | Path, service: str, base: "SecurityPolicy | None" = None) -> "SecurityPolicy":
        """Documented endpoints from an OpenAPI 3 spec ({param} paths are already templates)."""
        if not isinstance(spec, dict):
            spec = _load(Path(spec))
        eps = set()
        for path, ops in spec.get("paths", {}).items():
            template = re.sub(r"\{[^}]+\}", "{id}", path)
            for method in ops:
                if method.lower() in {"get", "post", "put", "patch", "delete", "head", "options"}:
                    eps.add((service, method.upper(), template))
        if base is None:
            return cls(name=f"openapi:{service}", documented=frozenset(eps), allowed={}, unknown_role_allowed=True,
                       sensitive_pattern=DEFAULT_SENSITIVE_PATTERN)
        base.documented = base.documented | eps
        return base

    @classmethod
    def from_file(cls, path: str | Path) -> "SecurityPolicy":
        d = _load(Path(path))
        ep = lambda xs: frozenset(tuple(x) for x in xs)  # noqa: E731
        return cls(
            name=d.get("name", Path(path).stem), documented=ep(d.get("documented", [])),
            allowed={r: ep(v) for r, v in d.get("allowed", {}).items()},
            sensitive=ep(d.get("sensitive", [])), roles=d.get("roles", {}),
            default_roles=d.get("default_roles", {}), sensitive_pattern=d.get("sensitive_pattern"),
            unknown_role_allowed=d.get("unknown_role_allowed", False), managed=frozenset(d.get("managed", [])),
        )

    def to_dict(self) -> dict:
        ep = lambda xs: sorted(list(x) for x in xs)  # noqa: E731
        return {
            "name": self.name, "documented": ep(self.documented),
            "allowed": {r: ep(v) for r, v in sorted(self.allowed.items())}, "sensitive": ep(self.sensitive),
            "roles": self.roles, "default_roles": self.default_roles,
            "sensitive_pattern": self.sensitive_pattern, "unknown_role_allowed": self.unknown_role_allowed,
            "managed": sorted(self.managed),
        }

    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(self.to_dict(), indent=1))


class PolicyBuilder:
    """Streaming version of SecurityPolicy.infer for baselines too big to hold in memory."""

    def __init__(self, per_principal: bool = True):
        self.per_principal = per_principal
        self.counts: dict[tuple[str, Endpoint], int] = {}
        self.documented: set[Endpoint] = set()
        self.managed: set[str] = set()

    def update(self, events) -> None:
        for ev in events:
            if 200 <= ev.status < 400:
                self.documented.add(ev.endpoint)
            if ev.ptype == "unknown":
                continue
            # CloudTrail marks calls made by the provider's own services with a service hostname
            if ev.ptype == "service" and (ev.src_ip.endswith(".amazonaws.com") or ev.src_ip == "AWS Internal"):
                self.managed.add(ev.principal)
            key = (ev.principal if self.per_principal else ev.ptype, ev.endpoint)
            self.counts[key] = self.counts.get(key, 0) + 1

    def build(self, name: str = "inferred", sensitive_pattern: str = DEFAULT_SENSITIVE_PATTERN,
              min_calls: int = 1) -> SecurityPolicy:
        allowed: dict[str, set] = {}
        for (role, ep), c in self.counts.items():
            if c >= min_calls:
                allowed.setdefault(role, set()).add(ep)
        return SecurityPolicy(
            name=name, documented=frozenset(self.documented),
            allowed={r: frozenset(v) for r, v in allowed.items()},
            default_roles={} if self.per_principal else {"user": "user", "service": "service"},
            sensitive_pattern=sensitive_pattern, unknown_role_allowed=True, managed=frozenset(self.managed),
        )


def _load(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        import yaml
        return yaml.safe_load(text)
    return json.loads(text)


QUICKCART = SecurityPolicy.quickcart()
