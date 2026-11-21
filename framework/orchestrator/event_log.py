"""Append-only structured event store for all framework activity."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable


VALID_STATUSES = {"ok", "low_confidence", "fallback", "error", "sandbox_violation"}


@dataclass(frozen=True)
class Event:
    timestamp: str
    component: str
    status: str
    detail: dict[str, Any]
    latency_ms: int
    task_id: str | None = None


class EventLogger:
    """Thread-safe SQLite event writer with a stable audit schema."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database_path, timeout=5, check_same_thread=False)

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
                    task_id TEXT
                )
                """
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_events_task_id ON events(task_id)")

    def log(
        self,
        component: str,
        status: str,
        detail: dict[str, Any] | None = None,
        latency_ms: int = 0,
        task_id: str | None = None,
    ) -> Event:
        if status not in VALID_STATUSES:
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
            connection.execute(
                "INSERT INTO events(timestamp, component, status, detail_json, latency_ms, task_id) VALUES (?, ?, ?, ?, ?, ?)",
                (event.timestamp, event.component, event.status, json.dumps(event.detail, sort_keys=True), event.latency_ms, event.task_id),
            )
        return event

    def recent(self, limit: int = 100, task_id: str | None = None) -> list[Event]:
        if limit < 1 or limit > 10_000:
            raise ValueError("limit must be between 1 and 10000")
        sql = "SELECT timestamp, component, status, detail_json, latency_ms, task_id FROM events"
        values: tuple[Any, ...] = ()
        if task_id is not None:
            sql += " WHERE task_id = ?"
            values = (task_id,)
        sql += " ORDER BY id DESC LIMIT ?"
        values += (limit,)
        with closing(self._connect()) as connection:
            rows = connection.execute(sql, values).fetchall()
        return [
            Event(timestamp=row[0], component=row[1], status=row[2], detail=json.loads(row[3]), latency_ms=row[4], task_id=row[5])
            for row in rows
        ]

    def export(self, limit: int = 100, task_id: str | None = None) -> list[dict[str, Any]]:
        return [asdict(event) for event in self.recent(limit=limit, task_id=task_id)]
