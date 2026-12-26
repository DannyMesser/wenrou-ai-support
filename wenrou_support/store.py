"""Thread-safe SQLite persistence layer for WenRou AI Support."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

TICKET_STATUSES: tuple[str, ...] = (
    "queued",
    "running",
    "answered",
    "fix_ready_verifying",
    "verify_failed",
    "verified_pending_approval",
    "publishing",
    "published",
    "rejected",
    "rolled_back",
    "failed",
)

_TICKET_STATUS_SET: frozenset[str] = frozenset(TICKET_STATUSES)

_TICKET_TEXT_FIELDS: frozenset[str] = frozenset(
    {
        "title",
        "mode",
        "user_prompt",
        "status",
        "answer_markdown",
        "root_cause",
        "fix_summary",
        "worktree_path",
        "branch_name",
        "base_commit",
        "diff_text",
        "error_text",
    }
)

_TICKET_JSON_FIELDS: dict[str, tuple[str, type]] = {
    "changed_files": ("changed_files_json", list),
    "security_audit": ("security_audit_json", dict),
    "verify_result": ("verify_result_json", dict),
    "publish_result": ("publish_result_json", dict),
}

_TICKET_RAW_JSON_COLUMNS: frozenset[str] = frozenset(
    col for col, _ in _TICKET_JSON_FIELDS.values()
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    client_tag TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'qa',
    content TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    title TEXT NOT NULL,
    mode TEXT NOT NULL,
    user_prompt TEXT NOT NULL,
    status TEXT NOT NULL,
    answer_markdown TEXT NOT NULL DEFAULT '',
    root_cause TEXT NOT NULL DEFAULT '',
    fix_summary TEXT NOT NULL DEFAULT '',
    worktree_path TEXT NOT NULL DEFAULT '',
    branch_name TEXT NOT NULL DEFAULT '',
    base_commit TEXT NOT NULL DEFAULT '',
    changed_files_json TEXT NOT NULL DEFAULT '[]',
    diff_text TEXT NOT NULL DEFAULT '',
    security_audit_json TEXT NOT NULL DEFAULT '{}',
    verify_result_json TEXT NOT NULL DEFAULT '{}',
    publish_result_json TEXT NOT NULL DEFAULT '{}',
    error_text TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session_id
    ON messages(session_id, id);

CREATE INDEX IF NOT EXISTS idx_tickets_status_updated
    ON tickets(status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_tickets_session_updated
    ON tickets(session_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_ticket_id
    ON audit_events(ticket_id, id);
"""


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _json_loads_dict(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _json_loads_list(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return []
    return parsed if isinstance(parsed, list) else []


def _default_ticket_title(user_prompt: str) -> str:
    for line in (user_prompt or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:60] + ("..." if len(stripped) > 60 else "")
    return "未命名工单"


def _row_to_session(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "title": str(row["title"]),
        "client_tag": str(row["client_tag"]),
        "created_at": float(row["created_at"]),
        "updated_at": float(row["updated_at"]),
    }


def _row_to_message(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "session_id": str(row["session_id"]),
        "role": str(row["role"]),
        "mode": str(row["mode"]),
        "content": str(row["content"]),
        "meta": _json_loads_dict(row["meta_json"]),
        "created_at": float(row["created_at"]),
    }


def _row_to_ticket(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "session_id": str(row["session_id"]),
        "title": str(row["title"]),
        "mode": str(row["mode"]),
        "user_prompt": str(row["user_prompt"]),
        "status": str(row["status"]),
        "answer_markdown": str(row["answer_markdown"]),
        "root_cause": str(row["root_cause"]),
        "fix_summary": str(row["fix_summary"]),
        "worktree_path": str(row["worktree_path"]),
        "branch_name": str(row["branch_name"]),
        "base_commit": str(row["base_commit"]),
        "changed_files": _json_loads_list(row["changed_files_json"]),
        "diff_text": str(row["diff_text"]),
        "security_audit": _json_loads_dict(row["security_audit_json"]),
        "verify_result": _json_loads_dict(row["verify_result_json"]),
        "publish_result": _json_loads_dict(row["publish_result_json"]),
        "error_text": str(row["error_text"]),
        "created_at": float(row["created_at"]),
        "updated_at": float(row["updated_at"]),
    }


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "ticket_id": str(row["ticket_id"]),
        "event_type": str(row["event_type"]),
        "payload": _json_loads_dict(row["payload_json"]),
        "created_at": float(row["created_at"]),
    }


class SupportStore:
    """Thread-safe SQLite store for sessions, messages, tickets, and audit events."""

    def __init__(self, db_path: Path | str) -> None:
        raw_path = str(db_path)
        self._is_memory = raw_path == ":memory:"
        self.db_path = Path(raw_path)
        if not self._is_memory:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(
            raw_path if self._is_memory else str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=15000;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("SupportStore connection is closed")

    def __enter__(self) -> SupportStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def create_session(
        self, title: str = "新对话", client_tag: str = ""
    ) -> dict[str, Any]:
        session_id = f"S-{uuid.uuid4().hex[:12]}"
        clean_title = (title or "").strip() or "新对话"
        clean_tag = str(client_tag or "")
        now = time.time()
        with self._lock:
            self._ensure_open()
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO sessions (id, title, client_tag, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (session_id, clean_title, clean_tag, now, now),
                )
        return {
            "id": session_id,
            "title": clean_title,
            "client_tag": clean_tag,
            "created_at": now,
            "updated_at": now,
        }

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT * FROM sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
            return _row_to_session(row) if row is not None else None

    def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(0, int(limit))
        if safe_limit == 0:
            return []
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                """
                SELECT * FROM sessions
                ORDER BY updated_at DESC, created_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [_row_to_session(row) for row in rows]

    def update_session_title(self, session_id: str, title: str) -> None:
        clean_title = (title or "").strip() or "新对话"
        now = time.time()
        with self._lock:
            self._ensure_open()
            with self._conn:
                self._conn.execute(
                    "UPDATE sessions SET title = ?, updated_at = ? WHERE id = ?",
                    (clean_title, now, session_id),
                )

    def add_message(
        self,
        session_id: str,
        role: str,
        content: str,
        *,
        mode: str = "qa",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        meta_json = _json_dumps(dict(meta) if meta is not None else {})
        now = time.time()
        with self._lock:
            self._ensure_open()
            with self._conn:
                cur = self._conn.execute(
                    """
                    INSERT INTO messages (session_id, role, mode, content, meta_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (session_id, str(role), str(mode), str(content), meta_json, now),
                )
                msg_id = int(cur.lastrowid)
                self._conn.execute(
                    "UPDATE sessions SET updated_at = ? WHERE id = ?",
                    (now, session_id),
                )
        return {
            "id": msg_id,
            "session_id": str(session_id),
            "role": str(role),
            "mode": str(mode),
            "content": str(content),
            "meta": _json_loads_dict(meta_json),
            "created_at": now,
        }

    def get_messages(self, session_id: str, limit: int = 100) -> list[dict[str, Any]]:
        safe_limit = max(0, int(limit))
        if safe_limit == 0:
            return []
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                """
                SELECT * FROM (
                    SELECT * FROM messages
                    WHERE session_id = ?
                    ORDER BY id DESC
                    LIMIT ?
                ) AS recent_messages
                ORDER BY id ASC
                """,
                (session_id, safe_limit),
            ).fetchall()
            return [_row_to_message(row) for row in rows]

    def create_ticket(
        self,
        session_id: str,
        mode: str,
        user_prompt: str,
        title: str = "",
    ) -> dict[str, Any]:
        clean_title = (title or "").strip() or _default_ticket_title(user_prompt)
        now = time.time()
        with self._lock:
            self._ensure_open()
            ticket_id = ""
            for _ in range(8):
                candidate = f"T-{uuid.uuid4().hex[:8]}"
                try:
                    with self._conn:
                        self._conn.execute(
                            """
                            INSERT INTO tickets (
                                id, session_id, title, mode, user_prompt, status,
                                created_at, updated_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                candidate,
                                str(session_id),
                                clean_title,
                                str(mode),
                                str(user_prompt),
                                "queued",
                                now,
                                now,
                            ),
                        )
                        self._conn.execute(
                            "UPDATE sessions SET updated_at = ? WHERE id = ?",
                            (now, session_id),
                        )
                    ticket_id = candidate
                    break
                except sqlite3.IntegrityError:
                    continue
            if not ticket_id:
                raise RuntimeError("Failed to allocate unique ticket ID")
            ticket = self.get_ticket(ticket_id)
            assert ticket is not None
            return ticket

    def update_ticket(self, ticket_id: str, **fields: Any) -> dict[str, Any] | None:
        assignments: list[str] = []
        values: list[Any] = []

        for key, raw_value in fields.items():
            if key in _TICKET_TEXT_FIELDS:
                if key == "status" and raw_value not in _TICKET_STATUS_SET:
                    raise ValueError(f"Invalid ticket status: {raw_value!r}")
                assignments.append(f"{key} = ?")
                values.append("" if raw_value is None else str(raw_value))
            elif key in _TICKET_JSON_FIELDS:
                col_name, expected_type = _TICKET_JSON_FIELDS[key]
                if raw_value is None:
                    normalized: Any = expected_type()
                elif expected_type is list and isinstance(raw_value, (list, tuple)):
                    normalized = list(raw_value)
                elif expected_type is dict and isinstance(raw_value, dict):
                    normalized = dict(raw_value)
                else:
                    raise TypeError(
                        f"Field {key!r} expects {expected_type.__name__}, "
                        f"got {type(raw_value).__name__}"
                    )
                assignments.append(f"{col_name} = ?")
                values.append(_json_dumps(normalized))
            elif key in _TICKET_RAW_JSON_COLUMNS:
                assignments.append(f"{key} = ?")
                values.append(
                    raw_value if isinstance(raw_value, str) else _json_dumps(raw_value)
                )
            else:
                raise ValueError(f"Unknown ticket field: {key!r}")

        now = time.time()
        assignments.append("updated_at = ?")
        values.append(now)
        values.append(ticket_id)

        sql = f"UPDATE tickets SET {', '.join(assignments)} WHERE id = ?"
        with self._lock:
            self._ensure_open()
            with self._conn:
                cur = self._conn.execute(sql, values)
            if cur.rowcount == 0:
                return None
            return self.get_ticket(ticket_id)

    def get_ticket(self, ticket_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT * FROM tickets WHERE id = ?",
                (ticket_id,),
            ).fetchone()
            return _row_to_ticket(row) if row is not None else None

    def list_tickets(
        self,
        *,
        status: str | None = None,
        session_id: str | None = None,
        limit: int = 60,
    ) -> list[dict[str, Any]]:
        safe_limit = max(0, int(limit))
        if safe_limit == 0:
            return []

        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(safe_limit)

        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                f"""
                SELECT * FROM tickets
                {where_sql}
                ORDER BY updated_at DESC, created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [_row_to_ticket(row) for row in rows]

    def append_event(
        self,
        ticket_id: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload_json = _json_dumps(dict(payload) if payload is not None else {})
        now = time.time()
        with self._lock:
            self._ensure_open()
            with self._conn:
                cur = self._conn.execute(
                    """
                    INSERT INTO audit_events (ticket_id, event_type, payload_json, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (str(ticket_id), str(event_type), payload_json, now),
                )
                event_id = int(cur.lastrowid)
        return {
            "id": event_id,
            "ticket_id": str(ticket_id),
            "event_type": str(event_type),
            "payload": _json_loads_dict(payload_json),
            "created_at": now,
        }

    def get_events(
        self,
        ticket_id: str,
        *,
        after_id: int = 0,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        safe_limit = max(0, int(limit))
        if safe_limit == 0:
            return []
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                """
                SELECT * FROM audit_events
                WHERE ticket_id = ? AND id > ?
                ORDER BY id ASC
                LIMIT ?
                """,
                (ticket_id, int(after_id), safe_limit),
            ).fetchall()
            return [_row_to_event(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            self._ensure_open()
            sessions_count = int(
                self._conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            )
            messages_count = int(
                self._conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            )
            tickets_count = int(
                self._conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
            )
            by_status: dict[str, int] = {status: 0 for status in TICKET_STATUSES}
            rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM tickets GROUP BY status"
            ).fetchall()
            for row in rows:
                by_status[str(row["status"])] = int(row["cnt"])
            return {
                "sessions": sessions_count,
                "messages": messages_count,
                "tickets": tickets_count,
                "by_status": by_status,
            }

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()


__all__ = ["TICKET_STATUSES", "SupportStore"]
