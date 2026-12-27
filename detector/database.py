"""SQLite persistence for detected incidents, syslog messages, and audit scans."""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class FaultDatabase:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT,
                    status TEXT NOT NULL DEFAULT 'open',
                    source TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    device TEXT NOT NULL,
                    description TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    remediation_cli TEXT NOT NULL,
                    verify_cli TEXT NOT NULL,
                    impacted_nodes TEXT NOT NULL,
                    week_ref TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS syslog_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    received_at TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    facility TEXT,
                    severity INTEGER,
                    mnemonic TEXT,
                    message TEXT NOT NULL,
                    raw TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    health_score INTEGER NOT NULL,
                    fault_count INTEGER NOT NULL,
                    summary TEXT NOT NULL
                );
                """
            )

    def record_scan(self, source: str, health_score: int, fault_count: int, summary: str) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO scans (created_at, source, health_score, fault_count, summary) VALUES (?, ?, ?, ?, ?)",
                (_utc_now(), source, health_score, fault_count, summary),
            )
            return int(cur.lastrowid)

    def add_incidents(self, findings: list[dict[str, Any]], source: str) -> list[int]:
        ids: list[int] = []
        now = _utc_now()
        with self._lock, self._connect() as conn:
            for f in findings:
                existing = conn.execute(
                    """
                    SELECT id FROM incidents
                    WHERE status = 'open' AND rule_id = ? AND device = ? AND evidence = ?
                    LIMIT 1
                    """,
                    (f["rule_id"], f["device"], f["evidence"]),
                ).fetchone()
                if existing:
                    continue
                cur = conn.execute(
                    """
                    INSERT INTO incidents (
                        created_at, status, source, rule_id, title, severity, category,
                        device, description, evidence, remediation_cli, verify_cli,
                        impacted_nodes, week_ref
                    ) VALUES (?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now,
                        source,
                        f["rule_id"],
                        f["title"],
                        f["severity"],
                        f["category"],
                        f["device"],
                        f["description"],
                        f["evidence"],
                        json.dumps(f.get("remediation_cli", [])),
                        json.dumps(f.get("verify_cli", [])),
                        json.dumps(f.get("impacted_nodes", [])),
                        f.get("week_ref", ""),
                    ),
                )
                ids.append(int(cur.lastrowid))
        return ids

    def add_syslog(self, source_ip: str, event: dict[str, Any]) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO syslog_events (received_at, source_ip, facility, severity, mnemonic, message, raw)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_now(),
                    source_ip,
                    event.get("facility"),
                    event.get("severity"),
                    event.get("mnemonic"),
                    event.get("message", event.get("raw", "")),
                    event.get("raw", ""),
                ),
            )
            return int(cur.lastrowid)

    def list_incidents(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        query = "SELECT * FROM incidents"
        params: list[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["remediation_cli"] = json.loads(d["remediation_cli"])
            d["verify_cli"] = json.loads(d["verify_cli"])
            d["impacted_nodes"] = json.loads(d["impacted_nodes"])
            items.append(d)
        return items

    def resolve_incident(self, incident_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE incidents SET status = 'resolved', resolved_at = ? WHERE id = ?",
                (_utc_now(), incident_id),
            )
            return cur.rowcount > 0

    def resolve_all_open(self) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE incidents SET status = 'resolved', resolved_at = ? WHERE status = 'open'",
                (_utc_now(),),
            )
            return cur.rowcount

    def list_syslog(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM syslog_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
