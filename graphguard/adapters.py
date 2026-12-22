"""Real telemetry -> Graph Guard records ({"kind": "api"|"iam", ...}), streamed.

    cloudtrail   AWS CloudTrail JSON (.json / .json.gz, {"Records": [...]}) e.g. the flaws.cloud dataset
    envoy        Envoy / Istio JSON access logs, one object per line
    generic      CSV or JSONL with any column names, mapped with --map field=column,...

CloudTrail mapping (an AWS API call is an API call too):
    service  = eventSource without ".amazonaws.com"     ec2, s3, iam, sts ...
    endpoint = METHOD /eventName                         GET /DescribeSnapshots
    object   = the resource in requestParameters         bucket, key, instance, snapshot, user ...
    token    = accessKeyId (one per credential)          identity = IAM user / role / AWS service
    status   = 200, or 403 / 404 / 400 from errorCode
"""

from __future__ import annotations

import base64
import csv
import glob
import gzip
import hashlib
import json
from pathlib import Path
from typing import Iterable, Iterator

# ---------------------------------------------------------------- helpers

def _open(path: Path):
    return gzip.open(path, "rt", encoding="utf-8") if path.suffix == ".gz" else path.open(encoding="utf-8")


def _naive_utc(ts: str) -> str:
    ts = ts.strip().replace("Z", "")
    return ts.split("+")[0]


def expand(paths: Iterable[str]) -> list[Path]:
    out = []
    for p in paths:
        pp = Path(p)
        if any(ch in str(p) for ch in "*?["):
            out += sorted(Path(x) for x in glob.glob(str(p)))
        elif pp.is_dir():
            out += sorted(x for x in pp.iterdir() if x.is_file())
        else:
            out.append(pp)
    return out


# ---------------------------------------------------------------- AWS CloudTrail

_READ = ("Get", "List", "Describe", "Head", "Lookup", "Search", "Scan", "Query", "Select", "Check", "Generate", "BatchGet")
_DELETE = ("Delete", "Remove", "Terminate", "Detach", "Revoke", "Deregister", "Disable", "Stop")
_UPDATE = ("Update", "Modify", "Put", "Set", "Replace", "Reset", "Change")
_RESOURCE_KEYS = ("bucketName", "key", "instanceId", "instancesSet", "snapshotId", "volumeId", "imageId",
                  "userName", "roleName", "policyArn", "groupName", "functionName", "dBInstanceIdentifier",
                  "keyId", "secretId", "name", "roleArn", "restApiId", "trailName", "logGroupName")


def _verb(event_name: str) -> str:
    if event_name.startswith(_READ):
        return "GET"
    if event_name.startswith(_DELETE):
        return "DELETE"
    if event_name.startswith(_UPDATE):
        return "PUT"
    return "POST"


def _status(error_code: str | None) -> int:
    if not error_code:
        return 200
    e = error_code.lower()
    if "denied" in e or "unauthorized" in e or "forbidden" in e or "notauthorized" in e:
        return 403
    if "nosuch" in e or "notfound" in e or "nosuchentity" in e:
        return 404
    if "throttl" in e or "limitexceeded" in e:
        return 429
    return 400


def _resource(params) -> str | None:
    if not isinstance(params, dict):
        return None
    for k in _RESOURCE_KEYS:
        v = params.get(k)
        if isinstance(v, str) and v:
            return v[:120]
        if isinstance(v, dict):  # e.g. instancesSet: {"items": [{"instanceId": ...}]}
            items = v.get("items") or []
            if items and isinstance(items[0], dict):
                inner = next((x for x in items[0].values() if isinstance(x, str)), None)
                if inner:
                    return inner[:120]
    return None


def _identity(ui: dict, record: dict) -> tuple[str, str, str]:
    """-> (ptype, principal, token)"""
    t = ui.get("type")
    arn = ui.get("arn") or ""
    if t == "IAMUser":
        principal, ptype = ui.get("userName") or arn.rsplit("/", 1)[-1] or ui.get("principalId", "?"), "user"
    elif t == "Root":
        principal, ptype = "root", "user"
    elif t == "AssumedRole":
        issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
        principal = issuer.get("userName") or (arn.split("/")[1] if arn.count("/") >= 1 else arn) or "role"
        ptype = "service"
    elif t == "AWSService":
        principal = (ui.get("invokedBy") or record.get("sourceIPAddress") or "aws").replace(".amazonaws.com", "")
        ptype = "service"
    elif t == "FederatedUser":
        principal, ptype = arn.rsplit("/", 1)[-1] or "federated", "user"
    else:  # AWSAccount (cross-account / anonymous), Unknown
        principal, ptype = "anonymous" if not ui.get("accountId") else f"account-{ui.get('accountId')}", "user"
    token = ui.get("accessKeyId") or f"{ptype}:{principal}"
    return ptype, principal, token


def cloudtrail_records(paths: Iterable[str | Path]) -> Iterator[dict]:
    seen: set[str] = set()
    for path in paths:
        with _open(Path(path)) as f:
            data = json.load(f)
        yield from cloudtrail_convert(data.get("Records", data) if isinstance(data, dict) else data, seen)


def cloudtrail_convert(records: Iterable[dict], seen: set[str] | None = None) -> Iterator[dict]:
    """CloudTrail records (already parsed) -> Graph Guard records."""
    seen = set() if seen is None else seen
    for r in records:
        if not r.get("eventTime") or not r.get("eventName") or not r.get("eventSource"):
            continue
        ptype, principal, token = _identity(r.get("userIdentity") or {}, r)
        ts = _naive_utc(r["eventTime"])
        ip = r.get("sourceIPAddress") or "unknown"
        if token not in seen:
            seen.add(token)
            yield {"kind": "iam", "ts": ts, "event": "token_issued", "token": token, "principal": principal,
                   "principal_type": ptype, "scopes": [], "mfa": False}
        service = r["eventSource"].split(".")[0]
        name = r["eventName"]
        obj = _resource(r.get("requestParameters"))
        template = "/" + name
        yield {
            "kind": "api", "ts": ts, "token": token, "src_ip": ip, "service": service,
            "method": _verb(name), "path": template + (f"/{obj}" if obj else ""), "template": template,
            "object_id": obj, "status": _status(r.get("errorCode")), "latency_ms": 0.0,
            "event_id": r.get("eventID"), "user_agent": (r.get("userAgent") or "")[:80],
        }


# ---------------------------------------------------------------- Stratus Red Team detonation logs

def stratus_techniques(directory: str | Path) -> list[dict]:
    """Real CloudTrail logs of AWS attack techniques, from the Stratus Red Team docs
    (aws.<tactic>.<technique>.md, section "View raw detonation logs").
    -> [{"technique", "tactic", "records": [CloudTrail records]}]"""
    out = []
    for f in sorted(Path(directory).glob("aws.*.md")):
        lines = f.read_text(encoding="utf-8").splitlines()
        try:
            start = next(i for i, line in enumerate(lines) if "View raw detonation logs" in line)
            first = next(i for i in range(start, len(lines)) if lines[i].strip().startswith("```json"))
            end = next(i for i in range(first + 1, len(lines)) if lines[i].strip() == "```")
        except StopIteration:
            continue
        records = json.loads("\n".join(lines[first + 1:end]))
        _, tactic, technique = f.stem.split(".", 2)
        out.append({"technique": technique, "tactic": tactic, "records": records})
    return out


# ---------------------------------------------------------------- Envoy / Istio access logs

def _cluster_service(cluster: str) -> str:
    """outbound|8080||payment.quickcart.svc.cluster.local -> payment"""
    if not isinstance(cluster, str):
        return "unknown"
    host = cluster.split("|")[-1] if "|" in cluster else cluster
    return host.split(".")[0] or "unknown"


def _jwt_claims(auth: str | None) -> tuple[str | None, str | None]:
    """Read (sub, jti) from a 'Bearer <jwt>' header WITHOUT verifying it (for identity only, not trust).
    crAPI's JWT `sub` is the user's email, so each user becomes its own principal. Returns (None, None)
    for anything that is not a readable JWT."""
    if not isinstance(auth, str) or not auth:
        return None, None
    tok = auth.split(" ", 1)[1] if auth.lower().startswith("bearer ") else auth
    parts = tok.split(".")
    if len(parts) != 3:
        return None, None
    try:
        payload = parts[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except Exception:
        return None, None
    if not isinstance(claims, dict):
        return None, None
    sub = claims.get("sub") or claims.get("email") or claims.get("username")
    return (str(sub) if sub else None), (str(claims["jti"]) if claims.get("jti") else None)


def _str(r: dict, *keys: str) -> str | None:
    """First usable string among `keys`. Envoy writes "-" (and some versions null) for an absent header;
    a value of the wrong type is treated as absent."""
    return next((v for k in keys if isinstance(v := r.get(k), str) and v not in ("", "-")), None)


def _envoy_line(r: dict, token_field: str, user_field: str) -> tuple[dict, dict]:
    """One parsed access-log object -> (iam record, api record). Raises ValueError if it is unusable."""
    ts = r.get("start_time")
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError("no start_time")
    if not isinstance(r.get("path", "/"), str) or not isinstance(r.get("method", "GET"), str):
        raise ValueError("path / method is not text")
    san = _str(r, "downstream_peer_uri_san") or ""
    if "/sa/" in san:          # mTLS workload identity: spiffe://cluster.local/ns/x/sa/order
        principal, ptype = san.rsplit("/sa/", 1)[-1], "service"
        token = f"S-{principal}"
    else:
        sub, jti = _jwt_claims(_str(r, "authorization"))
        principal = _str(r, user_field, "jwt_sub") or sub or "anonymous"
        ptype = "user"
        raw = _str(r, token_field, "jwt_jti") or jti or _str(r, "authorization") or principal
        token = raw if len(raw) <= 24 else "T-" + hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:12]
    ip = (_str(r, "x_forwarded_for", "downstream_remote_address") or "unknown").split(",")[0].rsplit(":", 1)[0]
    ts = _naive_utc(ts)
    iam = {"kind": "iam", "ts": ts, "event": "token_issued", "token": token, "principal": principal,
           "principal_type": ptype}
    api = {
        "kind": "api", "ts": ts, "token": token, "src_ip": ip,
        "service": _cluster_service(_str(r, "upstream_cluster", "authority") or ""),
        "method": _str(r, "method") or "GET", "path": _str(r, "path") or "/",
        "status": int(r.get("response_code") or 0), "latency_ms": float(r.get("duration") or 0),
        "event_id": _str(r, "request_id", "x_request_id"), "attack": _str(r, "x_attack"),
    }
    return iam, api


def envoy_records(paths: Iterable[str | Path], token_field: str = "x_token_id", user_field: str = "x_user") -> Iterator[dict]:
    """A line that cannot be parsed becomes a {"kind": "malformed"} record, which the collector counts
    as dropped_malformed, so one bad line never stops an ingest of millions."""
    seen: set[str] = set()
    for path in paths:
        with _open(Path(path)) as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    r = json.loads(line)
                    if not isinstance(r, dict):
                        raise ValueError("not an object")
                    iam, api = _envoy_line(r, token_field, user_field)
                except (ValueError, TypeError, OverflowError):
                    yield {"kind": "malformed"}
                    continue
                if api["token"] not in seen:
                    seen.add(api["token"])
                    yield iam
                yield api


# ---------------------------------------------------------------- generic CSV / JSONL

GENERIC_FIELDS = ("ts", "token", "principal", "principal_type", "src_ip", "service", "method", "path", "status", "latency_ms")


def generic_records(paths: Iterable[str | Path], mapping: dict[str, str] | None = None) -> Iterator[dict]:
    """Rows with (after mapping) ts, token, src_ip, service, method, path, status, latency_ms and
    optionally principal / principal_type (an IAM record is synthesised the first time a token appears)."""
    mapping = mapping or {}
    seen: set[str] = set()
    for path in paths:
        path = Path(path)
        with _open(path) as f:
            rows = csv.DictReader(f) if ".csv" in path.suffixes else (json.loads(x) for x in f if x.strip())
            for row in rows:
                rec = {k: row.get(mapping.get(k, k)) for k in GENERIC_FIELDS}
                if not rec["ts"] or not rec["token"]:
                    continue
                rec["ts"] = _naive_utc(str(rec["ts"]))
                if rec["token"] not in seen and rec.get("principal"):
                    seen.add(rec["token"])
                    yield {"kind": "iam", "ts": rec["ts"], "event": "token_issued", "token": rec["token"],
                           "principal": rec["principal"], "principal_type": rec.get("principal_type") or "user"}
                yield {"kind": "api", **{k: rec[k] for k in GENERIC_FIELDS if k not in ("principal", "principal_type")},
                       "latency_ms": rec["latency_ms"] or 0}


def iter_records(fmt: str, paths: Iterable[str], mapping: dict[str, str] | None = None) -> Iterator[dict]:
    files = expand(paths)
    if not files:
        raise FileNotFoundError(f"no input files match {list(paths)}")
    if fmt == "cloudtrail":
        return cloudtrail_records(files)
    if fmt == "envoy":
        return envoy_records(files)
    if fmt == "generic":
        return generic_records(files, mapping)
    raise ValueError(f"unknown format {fmt!r}")
