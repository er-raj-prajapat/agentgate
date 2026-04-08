"""Append-only structured audit log — JSONL file + SQLite index.

Design invariant: writes must never be silently dropped.
If a write fails, we raise rather than swallow the error.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .policy import PolicyAction, PolicyDecision


# ─── Event record ─────────────────────────────────────────────────────────────


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _make_entry(
    session_id: str,
    action_type: str,
    subject: str,
    decision: PolicyDecision,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "ts": _now(),
        "session": session_id,
        "type": action_type,   # file_write | file_delete | command | env | network
        "subject": subject,    # path, command string, env var name, hostname
        "action": decision.action.value,
        "rule": decision.rule_matched,
        "reason": decision.reason,
        **(extra or {}),
    }


# ─── AuditLog ─────────────────────────────────────────────────────────────────


class AuditLog:
    """Thread-safe, fail-closed audit logger.

    Writes to two sinks in lockstep:
    1. JSONL file (human-readable, VCS-diffable)
    2. SQLite DB (queryable for forensics)
    """

    def __init__(self, jsonl_path: Path, db_path: Path, session_id: str):
        self.jsonl_path = jsonl_path
        self.db_path = db_path
        self.session_id = session_id
        self._lock = threading.Lock()
        self._init_storage()

    # ── Setup ─────────────────────────────────────────────────────────────────

    def _init_storage(self) -> None:
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          TEXT    NOT NULL,
                    session     TEXT    NOT NULL,
                    type        TEXT    NOT NULL,
                    subject     TEXT    NOT NULL,
                    action      TEXT    NOT NULL,
                    rule        TEXT,
                    reason      TEXT,
                    extra       TEXT
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_session ON events(session)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_type    ON events(type)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_action  ON events(action)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ts      ON events(ts)")
            conn.commit()

    def _db(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    # ── Write ─────────────────────────────────────────────────────────────────

    def log(
        self,
        action_type: str,
        subject: str,
        decision: PolicyDecision,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        entry = _make_entry(self.session_id, action_type, subject, decision, extra)
        with self._lock:
            self._write_jsonl(entry)
            self._write_db(entry)

    def _write_jsonl(self, entry: Dict[str, Any]) -> None:
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        # Open in append mode with explicit flush + fsync — fail-closed
        fd = os.open(
            str(self.jsonl_path),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        try:
            os.write(fd, line.encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def _write_db(self, entry: Dict[str, Any]) -> None:
        extra_keys = {k: v for k, v in entry.items()
                      if k not in ("ts", "session", "type", "subject", "action", "rule", "reason")}
        with self._db() as conn:
            conn.execute(
                """
                INSERT INTO events (ts, session, type, subject, action, rule, reason, extra)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["ts"],
                    entry["session"],
                    entry["type"],
                    entry["subject"],
                    entry["action"],
                    entry.get("rule"),
                    entry.get("reason"),
                    json.dumps(extra_keys) if extra_keys else None,
                ),
            )
            conn.commit()

    # ── Query ─────────────────────────────────────────────────────────────────

    def query(
        self,
        session: Optional[str] = None,
        action: Optional[str] = None,
        action_type: Optional[str] = None,
        limit: int = 100,
        db_path: Optional[Path] = None,
    ) -> List[Dict[str, Any]]:
        dbp = db_path or self.db_path
        clauses = []
        params: List[Any] = []
        if session:
            clauses.append("session = ?")
            params.append(session)
        if action:
            clauses.append("action = ?")
            params.append(action)
        if action_type:
            clauses.append("type = ?")
            params.append(action_type)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM events {where} ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        with self._db() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def session_summary(self, session: Optional[str] = None) -> Dict[str, Any]:
        sid = session or self.session_id
        with self._db() as conn:
            rows = conn.execute(
                "SELECT action, COUNT(*) as cnt FROM events WHERE session=? GROUP BY action",
                (sid,),
            ).fetchall()
            total = conn.execute(
                "SELECT COUNT(*) FROM events WHERE session=?", (sid,)
            ).fetchone()[0]
        counts = {r["action"]: r["cnt"] for r in rows}
        return {
            "session": sid,
            "total": total,
            "allowed": counts.get("allow", 0),
            "blocked": counts.get("block", 0),
            "warned": counts.get("warn", 0),
            "dry_run": counts.get("dry_run", 0),
        }


# ─── Standalone query helper (no live session needed) ─────────────────────────


def query_audit(db_path: Path, **kwargs) -> List[Dict[str, Any]]:
    dummy = AuditLog.__new__(AuditLog)
    dummy.db_path = db_path
    dummy.jsonl_path = db_path.with_suffix(".jsonl")
    dummy.session_id = ""
    dummy._lock = threading.Lock()
    return dummy.query(**kwargs)
