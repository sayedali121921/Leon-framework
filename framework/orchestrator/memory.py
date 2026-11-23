"""Persistent task status and result store used by the HTTP layer."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


TASK_STATUSES = frozenset({"queued", "running", "completed", "error"})


class DuplicateTaskError(ValueError):
    """A task identifier is already present in the store."""


class TaskStore:
    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    status TEXT NOT NULL, result_json TEXT
                )"""
            )

    def create(self, task_id: str) -> None:
        timestamp = datetime.now(UTC).isoformat()
        try:
            with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
                connection.execute("INSERT INTO tasks VALUES (?, ?, ?, ?, NULL)", (task_id, timestamp, timestamp, "queued"))
        except sqlite3.IntegrityError as exc:
            raise DuplicateTaskError(f"task ID already exists: {task_id}") from exc

    def update(self, task_id: str, status: str, result: dict[str, Any] | None = None) -> None:
        if status not in TASK_STATUSES:
            raise ValueError(f"unsupported task status: {status}")
        timestamp = datetime.now(UTC).isoformat()
        encoded = json.dumps(result, sort_keys=True) if result is not None else None
        with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
            cursor = connection.execute(
                "UPDATE tasks SET updated_at = ?, status = ?, result_json = COALESCE(?, result_json) WHERE task_id = ?",
                (timestamp, status, encoded, task_id),
            )
            if cursor.rowcount != 1:
                raise KeyError(task_id)

    def get(self, task_id: str) -> dict[str, Any]:
        with closing(sqlite3.connect(self.database_path)) as connection:
            row = connection.execute("SELECT task_id, created_at, updated_at, status, result_json FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if row is None:
            raise KeyError(task_id)
        return {"task_id": row[0], "created_at": row[1], "updated_at": row[2], "status": row[3], "result": json.loads(row[4]) if row[4] else None}
