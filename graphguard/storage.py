"""Database layer.

* `TelemetryStore`: SQLite (built into Python, no server needed). Holds API events, IAM identities,
  mitigation decisions and window reports; streams fixed-size time windows over millions of events
  for training, analysis and benchmarks.
* `export_cypher` / `export_neo4j_csv` / `push_neo4j`: the interaction graph in Neo4j, as suggested in
  the literature review, for exploration in Neo4j Browser / Bloom.
"""

from __future__ import annotations

import csv
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterator

import networkx as nx

from .collector import Event

_EVENT_COLS = ("ts", "token", "principal", "ptype", "src_ip", "service", "method", "path", "template",
               "object_id", "status", "latency_ms", "attack", "blocked")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, token TEXT, principal TEXT, ptype TEXT, src_ip TEXT,
    service TEXT, method TEXT, path TEXT, template TEXT, object_id TEXT, status INTEGER,
    latency_ms REAL, attack TEXT, blocked TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_principal ON events(principal, ts);
CREATE TABLE IF NOT EXISTS identities (
    token TEXT PRIMARY KEY, principal TEXT, ptype TEXT, scopes TEXT, mfa INTEGER);
CREATE TABLE IF NOT EXISTS known_ips (principal TEXT, ip TEXT, PRIMARY KEY (principal, ip));
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY, ts TEXT, action TEXT, payload TEXT, delivery TEXT);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY, window_start TEXT, window_end TEXT, alerts INTEGER, report TEXT);
"""


def _ts(t: datetime) -> str:
    return t.isoformat(timespec="milliseconds")


class TelemetryStore:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = str(path)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # ---------- writes

    def insert_events(self, events: list[Event]) -> int:
        rows = [(_ts(e.ts), e.token, e.principal, e.ptype, e.src_ip, e.service, e.method, e.path, e.template,
                 e.object_id, e.status, e.latency_ms, e.attack, e.blocked) for e in events]
        with self.db:
            self.db.executemany(f"INSERT INTO events ({','.join(_EVENT_COLS)}) VALUES ({','.join('?' * len(_EVENT_COLS))})", rows)  # nosec B608: columns are the _EVENT_COLS constant, values are bound '?' parameters
        return len(rows)

    def save_identities(self, tokens: dict[str, dict], known_ips: dict[str, set[str]]) -> None:
        with self.db:
            self.db.executemany(
                "INSERT OR REPLACE INTO identities VALUES (?,?,?,?,?)",
                [(t, d["principal"], d["ptype"], json.dumps(d.get("scopes", [])), int(d.get("mfa", False)))
                 for t, d in tokens.items()])
            self.db.executemany("INSERT OR IGNORE INTO known_ips VALUES (?,?)",
                                [(p, ip) for p, ips in known_ips.items() for ip in ips])

    def load_identities(self) -> tuple[dict[str, dict], dict[str, set[str]]]:
        tokens = {t: {"principal": p, "ptype": pt, "scopes": json.loads(s), "mfa": bool(m)}
                  for t, p, pt, s, m in self.db.execute("SELECT * FROM identities")}
        known: dict[str, set[str]] = {}
        for p, ip in self.db.execute("SELECT principal, ip FROM known_ips"):
            known.setdefault(p, set()).add(ip)
        return tokens, known

    def insert_decision(self, payload: dict, ts: datetime, delivery: dict | None = None) -> None:
        with self.db:
            self.db.execute("INSERT INTO decisions (ts, action, payload, delivery) VALUES (?,?,?,?)",
                            (_ts(ts), payload.get("action"), json.dumps(payload),
                             json.dumps({k: v for k, v in (delivery or {}).items() if k != "payload"}, default=str)))

    def save_report(self, report: dict) -> None:
        w = report.get("window", {})
        slim = {k: report.get(k) for k in ("window", "alerts", "incidents", "attack_paths", "next_hops", "decisions", "shadow_apis")}
        with self.db:
            self.db.execute("INSERT INTO reports (window_start, window_end, alerts, report) VALUES (?,?,?,?)",
                            (w.get("start"), w.get("end"), len(report.get("alerts", [])), json.dumps(slim, default=str)))

    # ---------- reads

    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def time_range(self) -> tuple[datetime | None, datetime | None]:
        lo, hi = self.db.execute("SELECT MIN(ts), MAX(ts) FROM events").fetchone()
        return (datetime.fromisoformat(lo) if lo else None, datetime.fromisoformat(hi) if hi else None)

    @staticmethod
    def _event(row) -> Event:
        d = dict(zip(_EVENT_COLS, row))
        d["ts"] = datetime.fromisoformat(d["ts"])
        return Event(**d)

    def window(self, start: datetime, end: datetime) -> list[Event]:
        cur = self.db.execute(f"SELECT {','.join(_EVENT_COLS)} FROM events WHERE ts >= ? AND ts < ? ORDER BY ts",  # nosec B608: columns are the _EVENT_COLS constant, values are bound '?' parameters
                              (_ts(start), _ts(end)))
        return [self._event(r) for r in cur]

    def iter_windows(self, size: timedelta, start: datetime | None = None, end: datetime | None = None,
                     min_events: int = 1) -> Iterator[tuple[datetime, datetime, list[Event]]]:
        """Consecutive [start, start+size) windows, streamed in one ordered scan."""
        lo, hi = self.time_range()
        if lo is None:
            return
        start = start or lo
        end = end or hi + timedelta(milliseconds=1)  # timestamps are stored to the millisecond
        cur = self.db.execute(f"SELECT {','.join(_EVENT_COLS)} FROM events WHERE ts >= ? AND ts < ? ORDER BY ts",  # nosec B608: columns are the _EVENT_COLS constant, values are bound '?' parameters
                              (_ts(start), _ts(end)))
        ws, buf = start, []
        for row in cur:
            ev = self._event(row)
            while ev.ts >= ws + size:
                if len(buf) >= min_events:
                    yield ws, ws + size, buf
                buf, ws = [], ws + size
            buf.append(ev)
        if len(buf) >= min_events:
            yield ws, ws + size, buf


# ---------------------------------------------------------------- Neo4j

_LABELS = {"user": "User", "token": "Token", "service": "Service", "endpoint": "Endpoint"}
_PROPS = ("label", "risk", "gnn_risk", "documented", "sensitive", "principal", "service", "method", "template")


def _node_props(n: str, d: dict) -> dict:
    p = {"id": n, **{k: d[k] for k in _PROPS if k in d and isinstance(d[k], (str, int, float, bool))}}
    return p


def _edge_props(e: dict) -> dict:
    return {k: e[k] for k in ("count", "risk", "authorized", "novel", "path_prob") if k in e}


def export_cypher(G: nx.DiGraph, path: str | Path) -> int:
    """A Cypher script: cypher-shell -f graph.cypher (or paste into Neo4j Browser)."""
    lines = ["CREATE CONSTRAINT gg_id IF NOT EXISTS FOR (n:GGNode) REQUIRE n.id IS UNIQUE;"]
    for n, d in G.nodes(data=True):
        lines.append(f"MERGE (n:GGNode:{_LABELS[d['ntype']]} {{id: {json.dumps(n)}}}) SET n += {_cypher_map(_node_props(n, d))};")
    for u, v, e in G.edges(data=True):
        lines.append(f"MATCH (a:GGNode {{id: {json.dumps(u)}}}), (b:GGNode {{id: {json.dumps(v)}}}) "
                     f"MERGE (a)-[r:{e['etype'].upper()}]->(b) SET r += {_cypher_map(_edge_props(e))};")
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def _cypher_map(d: dict) -> str:
    return "{" + ", ".join(f"{k}: {json.dumps(v)}" for k, v in d.items()) + "}"


def export_neo4j_csv(G: nx.DiGraph, directory: str | Path) -> tuple[Path, Path]:
    """CSV files for: neo4j-admin database import full --nodes=nodes.csv --relationships=relationships.csv"""
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    nodes, rels = out / "nodes.csv", out / "relationships.csv"
    with nodes.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id:ID", "label", "risk:float", ":LABEL"])
        for n, d in G.nodes(data=True):
            w.writerow([n, d.get("label", n), d.get("risk", 0.0), f"GGNode;{_LABELS[d['ntype']]}"])
    with rels.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([":START_ID", ":END_ID", ":TYPE", "count:int", "risk:float", "path_prob:float"])
        for u, v, e in G.edges(data=True):
            w.writerow([u, v, e["etype"].upper(), e.get("count", 0), e.get("risk", 0.0), e.get("path_prob", 0.0)])
    return nodes, rels


def push_neo4j(G: nx.DiGraph, uri: str, user: str, password: str) -> int:
    """Write the graph straight into a running Neo4j (pip install neo4j)."""
    from neo4j import GraphDatabase  # optional dependency
    with GraphDatabase.driver(uri, auth=(user, password)) as driver, driver.session() as s:
        s.run("CREATE CONSTRAINT gg_id IF NOT EXISTS FOR (n:GGNode) REQUIRE n.id IS UNIQUE")
        for n, d in G.nodes(data=True):
            s.run(f"MERGE (n:GGNode:{_LABELS[d['ntype']]} {{id: $id}}) SET n += $props", id=n, props=_node_props(n, d))
        for u, v, e in G.edges(data=True):
            s.run(f"MATCH (a:GGNode {{id: $u}}), (b:GGNode {{id: $v}}) MERGE (a)-[r:{e['etype'].upper()}]->(b) SET r += $props",
                  u=u, v=v, props=_edge_props(e))
    return G.number_of_nodes() + G.number_of_edges()
