"""Append-only structured event store for all framework activity."""

from __future__ import annotations

import json
import hashlib
import sqlite3
import threading
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterable


VALID_EVENT_STATUSES = {"ok", "low_confidence", "fallback", "error", "sandbox_violation"}


@dataclass(frozen=True)
class Event:
    timestamp: str
    component: str
    status: str
    detail: dict[str, Any]
    latency_ms: int
    task_id: str | None = None
    previous_hash: str = ""
    event_hash: str = ""


class EventLogger:
    """Thread-safe SQLite event writer with a stable audit schema."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._listener_lock = threading.Lock()
        self._listeners: set[Callable[[], None]] = set()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database_path, timeout=5, check_same_thread=False)

    def add_listener(self, listener: Callable[[], None]) -> None:
        """Register a lightweight callback after a durable event is written."""
        with self._listener_lock:
            self._listeners.add(listener)

    def remove_listener(self, listener: Callable[[], None]) -> None:
        with self._listener_lock:
            self._listeners.discard(listener)

    def _initialize(self) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    component TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    latency_ms INTEGER NOT NULL,
                    task_id TEXT,
                    previous_hash TEXT NOT NULL DEFAULT '',
                    event_hash TEXT NOT NULL DEFAULT ''
                )
                """
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_events_task_id ON events(task_id)")
            columns = {row[1] for row in connection.execute("PRAGMA table_info(events)")}
            if "previous_hash" not in columns:
                connection.execute("ALTER TABLE events ADD COLUMN previous_hash TEXT NOT NULL DEFAULT ''")
            if "event_hash" not in columns:
                connection.execute("ALTER TABLE events ADD COLUMN event_hash TEXT NOT NULL DEFAULT ''")
            latest_hashes = connection.execute(
                "SELECT previous_hash, event_hash FROM events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if latest_hashes is not None and (not latest_hashes[0] or not latest_hashes[1]):
                previous_hash = "0" * 64
                rows = connection.execute(
                    "SELECT id, timestamp, component, status, detail_json, latency_ms, task_id, event_hash FROM events ORDER BY id"
                ).fetchall()
                for row in rows:
                    event_data = {
                        "timestamp": row[1], "component": row[2], "status": row[3],
                        "detail": json.loads(row[4]), "latency_ms": row[5], "task_id": row[6],
                    }
                    digest = row[7] or self._digest(previous_hash, event_data)
                    if not row[7]:
                        connection.execute(
                            "UPDATE events SET previous_hash = ?, event_hash = ? WHERE id = ?",
                            (previous_hash, digest, row[0]),
                        )
                    previous_hash = digest
            connection.execute("CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'events are append-only'); END")
            connection.execute("CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'events are append-only'); END")

    @staticmethod
    def _digest(previous_hash: str, event_data: dict[str, Any]) -> str:
        canonical = json.dumps(event_data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256((previous_hash + canonical).encode("utf-8")).hexdigest()

    def log(
        self,
        component: str,
        status: str,
        detail: dict[str, Any] | None = None,
        latency_ms: int = 0,
        task_id: str | None = None,
    ) -> Event:
        if status not in VALID_EVENT_STATUSES:
            raise ValueError(f"unsupported event status: {status}")
        event = Event(
            timestamp=datetime.now(UTC).isoformat(),
            component=component,
            status=status,
            detail=detail or {},
            latency_ms=max(0, int(latency_ms)),
            task_id=task_id,
        )
        with self._lock, closing(self._connect()) as connection, connection:
            row = connection.execute("SELECT event_hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            previous_hash = row[0] if row and row[0] else "0" * 64
            event_data = {
                "timestamp": event.timestamp, "component": event.component, "status": event.status,
                "detail": event.detail, "latency_ms": event.latency_ms, "task_id": event.task_id,
            }
            digest = self._digest(previous_hash, event_data)
            event = Event(**event_data, previous_hash=previous_hash, event_hash=digest)
            connection.execute(
                "INSERT INTO events(timestamp, component, status, detail_json, latency_ms, task_id, previous_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (event.timestamp, event.component, event.status, json.dumps(event.detail, sort_keys=True), event.latency_ms, event.task_id, previous_hash, digest),
            )
        with self._listener_lock:
            listeners = tuple(self._listeners)
        for listener in listeners:
            try:
                listener()
            except Exception:
                # A notification must never invalidate a committed audit event.
                continue
        return event

    def list_recent_events(self, limit: int = 100, task_id: str | None = None) -> list[Event]:
        if limit < 1 or limit > 10_000:
            raise ValueError("limit must be between 1 and 10000")
        sql = "SELECT timestamp, component, status, detail_json, latency_ms, task_id, previous_hash, event_hash FROM events"
        values: tuple[Any, ...] = ()
        if task_id is not None:
            sql += " WHERE task_id = ?"
            values = (task_id,)
        sql += " ORDER BY id DESC LIMIT ?"
        values += (limit,)
        with closing(self._connect()) as connection:
            rows = connection.execute(sql, values).fetchall()
        return [
            Event(timestamp=row[0], component=row[1], status=row[2], detail=json.loads(row[3]), latency_ms=row[4], task_id=row[5], previous_hash=row[6], event_hash=row[7])
            for row in rows
        ]

    def export_events(self, limit: int = 100, task_id: str | None = None) -> list[dict[str, Any]]:
        return [asdict(event) for event in self.list_recent_events(limit=limit, task_id=task_id)]

    def snapshot_events_for_stream(
        self, task_id: str | None = None, limit: int = 250,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Return the live-stream backlog and a cursor from one SQLite snapshot."""
        if not 1 <= limit <= 10_000:
            raise ValueError("limit must be between 1 and 10000")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            latest_id = int(connection.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0])
            sql = (
                "SELECT id, timestamp, component, status, detail_json, latency_ms, task_id, previous_hash, event_hash "
                "FROM events WHERE id <= ?"
            )
            values: tuple[Any, ...] = (latest_id,)
            if task_id is not None:
                sql += " AND task_id = ?"
                values += (task_id,)
            sql += " ORDER BY id DESC LIMIT ?"
            values += (limit,)
            rows = connection.execute(sql, values).fetchall()
        events = [
            {
                "sequence": row[0], "timestamp": row[1], "component": row[2], "status": row[3],
                "detail": json.loads(row[4]), "latency_ms": row[5], "task_id": row[6],
                "previous_hash": row[7], "event_hash": row[8],
            }
            for row in reversed(rows)
        ]
        return latest_id, events

    def export_events_after(
        self, event_id: int, limit: int = 250, task_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return new events in append order for an incremental live stream."""
        if event_id < 0 or not 1 <= limit <= 10_000:
            raise ValueError("event_id must be non-negative and limit must be between 1 and 10000")
        sql = (
            "SELECT id, timestamp, component, status, detail_json, latency_ms, task_id, previous_hash, event_hash "
            "FROM events WHERE id > ?"
        )
        values: tuple[Any, ...] = (event_id,)
        if task_id is not None:
            sql += " AND task_id = ?"
            values += (task_id,)
        sql += " ORDER BY id ASC LIMIT ?"
        values += (limit,)
        with closing(self._connect()) as connection:
            rows = connection.execute(sql, values).fetchall()
        return [
            {
                "sequence": row[0], "timestamp": row[1], "component": row[2], "status": row[3],
                "detail": json.loads(row[4]), "latency_ms": row[5], "task_id": row[6],
                "previous_hash": row[7], "event_hash": row[8],
            }
            for row in rows
        ]

    def verify_event_hash_chain(self) -> bool:
        """Check every stored digest and link from the genesis hash onward."""
        previous_hash = "0" * 64
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT timestamp, component, status, detail_json, latency_ms, task_id, previous_hash, event_hash FROM events ORDER BY id"
            ).fetchall()
        for row in rows:
            if row[6] != previous_hash:
                return False
            event_data = {
                "timestamp": row[0], "component": row[1], "status": row[2],
                "detail": json.loads(row[3]), "latency_ms": row[4], "task_id": row[5],
            }
            digest = self._digest(previous_hash, event_data)
            if digest != row[7]:
                return False
            previous_hash = digest
        return True
