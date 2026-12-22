"""Turn gateway rules into Istio AuthorizationPolicy manifests (DENY), so a real mesh can enforce
the same decisions:   kubectl apply -f <(curl -s http://127.0.0.1:8000/gateway/istio)

* block_ip         -> DENY from remoteIpBlocks
* block_token,
  reauthenticate   -> DENY when request.auth.claims[jti] is the revoked token (JWT id)
* block_route      -> DENY on the target workload from the caller's service account (mTLS identity)
* block_endpoint   -> DENY the method + path on the workload that serves it

Rate limits need an Envoy local-rate-limit filter and stay with the Graph Guard gateway adapter.
"""

from __future__ import annotations

import re


def _istio_path(template: str) -> str:
    """Istio paths allow only a leading or trailing '*': /orders/{id} -> /orders/*."""
    if "{" not in template:
        return template
    return template[: template.index("{")] + "*"


def _name(*parts: str) -> str:
    return ("gg-" + "-".join(re.sub(r"[^a-z0-9]+", "-", p.lower()).strip("-") for p in parts))[:63].rstrip("-")


def rules_to_istio(rules: list[dict], namespace: str = "quickcart", trust_domain: str = "cluster.local") -> list[dict]:
    meta = lambda name: {"name": name, "namespace": namespace,  # noqa: E731
                         "labels": {"app.kubernetes.io/managed-by": "graph-guard"}}
    out = []
    ips = sorted({r["ip"] for r in rules if r["action"] == "block_ip"})
    if ips:
        out.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": meta("gg-block-ips"),
                    "spec": {"action": "DENY", "rules": [{"from": [{"source": {"remoteIpBlocks": ips}}]}]}})
    tokens = sorted({r["token"] for r in rules if r["action"] in ("block_token", "reauthenticate")})
    if tokens:
        out.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": meta("gg-revoked-tokens"),
                    "spec": {"action": "DENY", "rules": [{"when": [{"key": "request.auth.claims[jti]", "values": tokens}]}]}})
    for r in rules:
        if r["action"] == "block_route":
            out.append({
                "apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
                "metadata": meta(_name("route", r["caller_service"], r["service"], r["method"], r["template"])),
                "spec": {"selector": {"matchLabels": {"app": r["service"]}}, "action": "DENY", "rules": [{
                    "from": [{"source": {"principals": [f"{trust_domain}/ns/{namespace}/sa/{r['caller_service']}"]}}],
                    "to": [{"operation": {"methods": [r["method"]], "paths": [_istio_path(r["template"])]}}]}]}})
        elif r["action"] == "block_endpoint":
            out.append({
                "apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
                "metadata": meta(_name("endpoint", r["service"], r["method"], r["template"])),
                "spec": {"selector": {"matchLabels": {"app": r["service"]}}, "action": "DENY", "rules": [{
                    "to": [{"operation": {"methods": [r["method"]], "paths": [_istio_path(r["template"])]}}]}]}})
    return out


def to_yaml(policies: list[dict]) -> str:
    import yaml
    return yaml.safe_dump_all(policies, sort_keys=False) if policies else "# no Graph Guard rules yet\n"
