"""Persistent task status and result store used by the HTTP layer."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


TASK_STATUSES = frozenset({"queued", "running", "pending_approval", "completed", "rejected", "error", "timed_out"})
STATE_SUMMARY_EVENTS = 8
STATE_DETAIL_CHARS = 1_200
STATE_COMPACT_INTERVAL = 12
STATE_COMPACT_ITEMS = 12
DEFAULT_EVENT_COMPACTION_INTERVAL = 15
FAILURE_EVENT_TYPES = frozenset({
    "watchdog_triggered", "command_rejected", "verification_result", "fallback_selected",
    "agent_result", "route_decision", "tool_retry", "command_result",
    "fallback_chain_exhausted", "agent_switch",
})


def classify_failure(event_type: str, content: str, metadata: dict[str, Any] | None = None) -> str | None:
    """Return a stable failure label for events that record a failure or escalation."""
    details = metadata or {}
    explicit = details.get("failure_class")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    if event_type not in FAILURE_EVENT_TYPES:
        return None
    status = str(details.get("status", "")).casefold()
    text = " ".join((content, str(details.get("error", "")), str(details.get("reason", "")))).casefold()
    if "timeout" in text or "timed out" in text:
        return "timeout"
    if event_type == "route_decision":
        if details.get("invalid_route") is True:
            return "wrong_agent_routed"
        return None
    if event_type == "command_rejected":
        return "hallucinated_command"
    if event_type == "verification_result":
        if details.get("passed") is not False:
            return None
        return "verification_failed"
    if event_type == "watchdog_triggered":
        if any(word in text for word in ("repeat", "loop", "repetition")):
            return "looping"
        if "step limit" in text:
            return "step_limit_exceeded"
        if "retry limit" in text:
            return "retry_limit_exceeded"
        return "watchdog_limit"
    if event_type == "fallback_selected":
        return "fallback_escalation"
    if event_type == "fallback_chain_exhausted":
        return "fallback_chain_exhausted"
    if event_type == "agent_switch" and details.get("fallback") is True:
        return "fallback_escalation"
    if event_type == "tool_retry":
        return "retry_attempt"
    if event_type == "command_result":
        try:
            result = json.loads(content)
        except (TypeError, json.JSONDecodeError):
            result = {}
        if isinstance(result, dict) and result.get("error"):
            return "timeout" if "timeout" in str(result["error"]).casefold() else "tool_error"
        return None
    if event_type == "agent_result" and status not in {"error", "failed", "timeout"} and not details.get("error"):
        return None
    if any(word in text for word in ("model", "backend", "connection refused", "unavailable")):
        return "model_error"
    return "agent_error"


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
                    status TEXT NOT NULL, result_json TEXT, request_json TEXT
                )"""
            )
            columns = {row[1] for row in connection.execute("PRAGMA table_info(tasks)")}
            if "request_json" not in columns:
                connection.execute("ALTER TABLE tasks ADD COLUMN request_json TEXT")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks(status, created_at)")

    def create(self, task_id: str, request: dict[str, Any] | None = None) -> None:
        timestamp = datetime.now(UTC).isoformat()
        encoded_request = json.dumps(request, sort_keys=True) if request is not None else None
        try:
            with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
                connection.execute(
                    "INSERT INTO tasks(task_id, created_at, updated_at, status, result_json, request_json) VALUES (?, ?, ?, ?, NULL, ?)",
                    (task_id, timestamp, timestamp, "queued", encoded_request),
                )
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

    def get_task(self, task_id: str) -> dict[str, Any]:
        with closing(sqlite3.connect(self.database_path)) as connection:
            row = connection.execute("SELECT task_id, created_at, updated_at, status, result_json, request_json FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if row is None:
            raise KeyError(task_id)
        return {
            "task_id": row[0], "created_at": row[1], "updated_at": row[2],
            "status": row[3], "result": json.loads(row[4]) if row[4] else None,
            "request": json.loads(row[5]) if row[5] else None,
        }

    def list_tasks(self, limit: int = 100, target: str | None = None) -> list[dict[str, Any]]:
        """Return newest task summaries, optionally scoped to one exact target."""
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        query = "SELECT task_id, created_at, updated_at, status, result_json, request_json FROM tasks"
        values: tuple[Any, ...] = ()
        if target is not None:
            query += " WHERE json_extract(request_json, '$.target') = ?"
            values = (target,)
        query += " ORDER BY created_at DESC LIMIT ?"
        values += (limit,)
        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(query, values).fetchall()
        return [
            {
                "task_id": row[0], "created_at": row[1], "updated_at": row[2],
                "status": row[3], "result": json.loads(row[4]) if row[4] else None,
                "request": json.loads(row[5]) if row[5] else None,
            }
            for row in rows
        ]

    def list_active_tasks(self) -> list[dict[str, Any]]:
        """Return only queued or executing task records for status reporting."""
        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(
                "SELECT task_id, created_at, status, request_json FROM tasks "
                "WHERE status IN ('queued', 'running', 'pending_approval') "
                "ORDER BY created_at, task_id"
            ).fetchall()
        return [
            {
                "task_id": row[0], "created_at": row[1], "status": row[2],
                "request": json.loads(row[3]) if row[3] else None,
            }
            for row in rows
        ]

    def list_active_tasks(self) -> list[dict[str, Any]]:
        """Return only queued or executing task records for status reporting."""
        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(
                "SELECT task_id, created_at, status, request_json FROM tasks "
                "WHERE status IN ('queued', 'running', 'pending_approval') "
                "ORDER BY created_at, task_id"
            ).fetchall()
        return [
            {
                "task_id": row[0], "created_at": row[1], "status": row[2],
                "request": json.loads(row[3]) if row[3] else None,
            }
            for row in rows
        ]

    def list_recoverable_tasks(self) -> list[dict[str, Any]]:
        """Return queued requests and interrupted requests for safe startup handling."""
        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(
                "SELECT task_id, status, request_json FROM tasks "
                "WHERE status IN ('queued', 'running', 'pending_approval') "
                "AND request_json IS NOT NULL ORDER BY created_at, rowid"
            ).fetchall()
        return [{"task_id": row[0], "status": row[1], "request": json.loads(row[2])} for row in rows]

    def list_interrupted_tasks(self) -> list[dict[str, str]]:
        """List only work that was already executing and must not be replayed."""
        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(
                "SELECT task_id, status FROM tasks "
                "WHERE status IN ('running', 'pending_approval') ORDER BY created_at"
            ).fetchall()
        return [{"task_id": row[0], "status": row[1]} for row in rows]

    def count_active_tasks(self) -> int:
        """Count durable work still consuming admission capacity."""
        with closing(sqlite3.connect(self.database_path)) as connection:
            row = connection.execute(
                "SELECT COUNT(*) FROM tasks WHERE status IN ('queued', 'running', 'pending_approval')"
            ).fetchone()
        return int(row[0])

    def claim_next_queued_task(self) -> dict[str, Any] | None:
        """Atomically claim the oldest queued task for one in-process worker."""
        timestamp = datetime.now(UTC).isoformat()
        with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                "SELECT task_id, request_json FROM tasks WHERE status = 'queued' "
                "AND request_json IS NOT NULL ORDER BY created_at, task_id LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            cursor = connection.execute(
                "UPDATE tasks SET updated_at = ?, status = 'running' WHERE task_id = ? AND status = 'queued'",
                (timestamp, row[0]),
            )
            if cursor.rowcount != 1:
                return None
        try:
            request = json.loads(row[1])
        except (TypeError, json.JSONDecodeError):
            request = None
        return {"task_id": row[0], "request": request}


class TaskStateStore:
    """Append-only shared task memory with a compact context view for agents."""

    def __init__(
        self,
        database_path: str | Path,
        compactor: Callable[[list[dict[str, Any]]], dict[str, Any]] | None = None,
        compaction_interval: int = DEFAULT_EVENT_COMPACTION_INTERVAL,
    ) -> None:
        if compaction_interval < 1:
            raise ValueError("compaction_interval must be at least 1")
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._compaction_lock = threading.Lock()
        self.compactor = compactor
        self.compaction_interval = compaction_interval
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS task_state (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    task_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    detail_json TEXT NOT NULL
                )"""
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_task_state_task ON task_state(task_id, sequence)")
            connection.execute("CREATE TRIGGER IF NOT EXISTS task_state_no_update BEFORE UPDATE ON task_state BEGIN SELECT RAISE(ABORT, 'task state is append-only'); END")
            connection.execute("CREATE TRIGGER IF NOT EXISTS task_state_no_delete BEFORE DELETE ON task_state BEGIN SELECT RAISE(ABORT, 'task state is append-only'); END")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS task_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    agent TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    content TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )""")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_task_events_task ON task_events(task_id, sequence)")
            connection.execute("CREATE TRIGGER IF NOT EXISTS task_events_no_update BEFORE UPDATE ON task_events BEGIN SELECT RAISE(ABORT, 'task events are append-only'); END")
            connection.execute("CREATE TRIGGER IF NOT EXISTS task_events_no_delete BEFORE DELETE ON task_events BEGIN SELECT RAISE(ABORT, 'task events are append-only'); END")

    def log_event(
        self,
        task_id: str,
        agent: str,
        event_type: str,
        content: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append one durable, attributed event to a task's shared history."""
        if not task_id or not agent or not event_type or not isinstance(content, str):
            raise ValueError("task_id, agent, event_type, and string content are required")
        timestamp = datetime.now(UTC).isoformat()
        event_metadata = dict(metadata or {})
        failure_class = classify_failure(event_type, content, event_metadata)
        if failure_class:
            event_metadata["failure_class"] = failure_class
        encoded_metadata = json.dumps(event_metadata, sort_keys=True, ensure_ascii=False)
        with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
            cursor = connection.execute(
                "INSERT INTO task_events(task_id, timestamp, agent, event_type, content, metadata_json) VALUES (?, ?, ?, ?, ?, ?)",
                (task_id, timestamp, agent, event_type, content, encoded_metadata),
            )
            sequence = cursor.lastrowid
        event = {
            "sequence": sequence, "task_id": task_id, "timestamp": timestamp,
            "agent": agent, "event_type": event_type, "content": content,
            "metadata": json.loads(encoded_metadata),
        }
        if event_type != "compaction_summary":
            self.compact_task_event_history_if_due(task_id)
        return event

    def compact_task_event_history_if_due(self, task_id: str) -> bool:
        """Summarize a configured batch of raw events and persist the structured result."""
        if self.compactor is None:
            return False
        with self._compaction_lock:
            with closing(sqlite3.connect(self.database_path)) as connection:
                previous = connection.execute(
                    "SELECT sequence, metadata_json, content FROM task_events WHERE task_id = ? AND event_type = 'compaction_summary' ORDER BY sequence DESC LIMIT 1",
                    (task_id,),
                ).fetchone()
                since_sequence = int(json.loads(previous[1]).get("through_sequence", previous[0])) if previous else 0
                failure = connection.execute(
                    "SELECT 1 FROM task_events WHERE task_id = ? AND sequence > ? "
                    "AND event_type = 'compaction_failure' LIMIT 1",
                    (task_id, since_sequence),
                ).fetchone()
                if failure:
                    return False
                rows = connection.execute(
                    "SELECT sequence, timestamp, agent, event_type, content, metadata_json FROM task_events WHERE task_id = ? AND sequence > ? AND event_type != 'compaction_summary' ORDER BY sequence",
                    (task_id, since_sequence),
                ).fetchall()
            if len(rows) < self.compaction_interval:
                return False
            events = [
                {"sequence": row[0], "timestamp": row[1], "agent": row[2], "event_type": row[3],
                 "content": row[4], "metadata": json.loads(row[5])}
                for row in rows
            ]
            if previous:
                events.insert(0, {
                    "sequence": previous[0], "timestamp": "", "agent": "compactor",
                    "event_type": "prior_compaction_summary", "content": previous[2], "metadata": {},
                })
            try:
                summary = self.compactor(events)
                if not isinstance(summary, dict) or set(summary) != {"tried", "confirmed", "open"}:
                    raise ValueError("compactor must return tried, confirmed, and open sections")
                for section in ("tried", "confirmed", "open"):
                    if not isinstance(summary[section], list) or any(not isinstance(item, str) for item in summary[section]):
                        raise ValueError(f"compaction section {section} must be a list of strings")
                summary = {section: summary[section][:30] for section in ("tried", "confirmed", "open")}
            except Exception as exc:
                # Compaction is an optional context optimization. A failed
                # summarizer must not turn a successfully persisted observation
                # or verification result into a failed investigation task.
                # Keep the original append-only events and fall back to the
                # orchestrator's bounded raw-event handoff for this task.
                timestamp = datetime.now(UTC).isoformat()
                metadata = {
                    "failure_type": type(exc).__name__,
                    "through_sequence": events[-1]["sequence"],
                }
                with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
                    connection.execute(
                        "INSERT INTO task_events(task_id, timestamp, agent, event_type, content, metadata_json) "
                        "VALUES (?, ?, 'compactor', 'compaction_failure', ?, ?)",
                        (
                            task_id,
                            timestamp,
                            "Optional task-history compaction failed; original events remain available.",
                            json.dumps(metadata, sort_keys=True),
                        ),
                    )
                return False
            timestamp = datetime.now(UTC).isoformat()
            metadata = {"through_sequence": events[-1]["sequence"], "event_count": len(events)}
            with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
                connection.execute(
                    "INSERT INTO task_events(task_id, timestamp, agent, event_type, content, metadata_json) VALUES (?, ?, 'compactor', 'compaction_summary', ?, ?)",
                    (task_id, timestamp, json.dumps(summary, ensure_ascii=False, sort_keys=True), json.dumps(metadata, sort_keys=True)),
                )
            return True

    def get_agent_context(self, task_id: str) -> list[dict[str, Any]]:
        """Return the latest compaction summary and only the raw events after it."""
        with closing(sqlite3.connect(self.database_path)) as connection:
            summary = connection.execute(
                "SELECT sequence, timestamp, agent, event_type, content, metadata_json FROM task_events WHERE task_id = ? AND event_type = 'compaction_summary' ORDER BY sequence DESC LIMIT 1",
                (task_id,),
            ).fetchone()
        if summary is None:
            return self.get_task_state(task_id)
        through_sequence = int(json.loads(summary[5]).get("through_sequence", summary[0]))
        summary_event = {
            "sequence": summary[0], "task_id": task_id, "timestamp": summary[1], "agent": summary[2],
            "event_type": summary[3], "content": summary[4], "metadata": json.loads(summary[5]),
        }
        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(
                "SELECT sequence, timestamp, agent, event_type, content, metadata_json FROM task_events WHERE task_id = ? AND sequence > ? AND event_type != 'compaction_summary' ORDER BY sequence",
                (task_id, through_sequence),
            ).fetchall()
        raw_events = [
            {"sequence": row[0], "task_id": task_id, "timestamp": row[1], "agent": row[2],
             "event_type": row[3], "content": row[4], "metadata": json.loads(row[5])}
            for row in rows
        ]
        return [summary_event, *raw_events]

    def get_task_state(
        self, task_id: str, since: int | str | None = None, limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return task history, optionally after a sequence number or timestamp."""
        if not task_id:
            raise ValueError("task_id is required")
        if limit is not None and not 1 <= limit <= 10_000:
            raise ValueError("limit must be between 1 and 10000")
        with closing(sqlite3.connect(self.database_path)) as connection:
            query = "SELECT sequence, timestamp, agent, event_type, content, metadata_json FROM task_events WHERE task_id = ?"
            parameters: tuple[Any, ...] = (task_id,)
            if isinstance(since, int):
                query += " AND sequence > ?"
                parameters += (since,)
            elif since is not None:
                query += " AND timestamp > ?"
                parameters += (since,)
            query += " ORDER BY sequence DESC"
            if limit is not None:
                query += " LIMIT ?"
                parameters += (limit,)
            rows = connection.execute(query, parameters).fetchall()
        return [
            {"sequence": row[0], "task_id": task_id, "timestamp": row[1], "agent": row[2],
             "event_type": row[3], "content": row[4], "metadata": json.loads(row[5])}
            for row in reversed(rows)
        ]

    def build_failure_report(self, task_id: str | None = None, since: str | None = None, example_limit: int = 20) -> dict[str, Any]:
        """Summarize classified failures for one task or across stored task history."""
        if not 1 <= example_limit <= 200:
            raise ValueError("example_limit must be between 1 and 200")
        clauses: list[str] = []
        parameters: list[Any] = []
        if task_id is not None:
            if not task_id:
                raise ValueError("task_id must not be empty")
            clauses.append("task_id = ?")
            parameters.append(task_id)
        if since is not None:
            clauses.append("timestamp >= ?")
            parameters.append(since)
        query = "SELECT sequence, task_id, timestamp, agent, event_type, content, metadata_json FROM task_events"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY sequence DESC"
        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(query, parameters).fetchall()
        counts: dict[str, int] = {}
        task_counts: dict[str, int] = {}
        examples: list[dict[str, Any]] = []
        for row in rows:
            metadata = json.loads(row[6])
            failure_class = classify_failure(row[4], row[5], metadata)
            if not failure_class:
                continue
            counts[failure_class] = counts.get(failure_class, 0) + 1
            task_counts[row[1]] = task_counts.get(row[1], 0) + 1
            if len(examples) < example_limit:
                examples.append({
                    "sequence": row[0], "task_id": row[1], "timestamp": row[2],
                    "agent": row[3], "event_type": row[4], "failure_class": failure_class,
                    "content": row[5][:240],
                })
        return {
            "task_id": task_id,
            "since": since,
            "total_failures": sum(counts.values()),
            "by_class": dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))),
            "by_task": dict(sorted(task_counts.items(), key=lambda item: (-item[1], item[0]))),
            "examples": examples,
        }

    def append_task_state_event(self, task_id: str, kind: str, detail: dict[str, Any]) -> dict[str, Any]:
        if not task_id or not kind:
            raise ValueError("task_id and kind are required")
        from datetime import UTC, datetime

        event = {
            "event_id": str(uuid.uuid4()),
            "task_id": task_id,
            "timestamp": datetime.now(UTC).isoformat(),
            "kind": kind,
            "detail": detail,
        }
        with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                "INSERT INTO task_state(event_id, task_id, timestamp, kind, detail_json) VALUES (?, ?, ?, ?, ?)",
                (event["event_id"], task_id, event["timestamp"], kind, json.dumps(detail, sort_keys=True)),
            )
        if kind != "compaction":
            self.compact_task_state_if_due(task_id)
        return event

    def list_recent_task_state_events(self, task_id: str, limit: int = 100) -> list[dict[str, Any]]:
        if not task_id or not 1 <= limit <= 10_000:
            raise ValueError("task_id is required and limit must be between 1 and 10000")
        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(
                "SELECT event_id, timestamp, kind, detail_json FROM task_state WHERE task_id = ? ORDER BY sequence DESC LIMIT ?",
                (task_id, limit),
            ).fetchall()
        return [
            {"event_id": row[0], "task_id": task_id, "timestamp": row[1], "kind": row[2], "detail": json.loads(row[3])}
            for row in reversed(rows)
        ]

    def count_task_state_events_by_kind(self, task_id: str, kind: str) -> int:
        with closing(sqlite3.connect(self.database_path)) as connection:
            row = connection.execute(
                "SELECT COUNT(*) FROM task_state WHERE task_id = ? AND kind = ?", (task_id, kind)
            ).fetchone()
        return int(row[0])

    def reserve_step(self, task_id: str, agent: str, maximum: int) -> int | None:
        """Atomically count and append a step reservation for concurrent dispatches."""
        from datetime import UTC, datetime

        with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            count = connection.execute(
                "SELECT COUNT(*) FROM task_state WHERE task_id = ? AND kind = 'agent_started'", (task_id,)
            ).fetchone()[0]
            if count >= maximum:
                return None
            timestamp = datetime.now(UTC).isoformat()
            detail = {"agent": agent, "step": count + 1}
            connection.execute(
                "INSERT INTO task_state(event_id, task_id, timestamp, kind, detail_json) VALUES (?, ?, ?, 'agent_started', ?)",
                (str(uuid.uuid4()), task_id, timestamp, json.dumps(detail, sort_keys=True)),
            )
        self.compact_task_state_if_due(task_id)
        return int(count) + 1

    def compact_task_state_if_due(self, task_id: str) -> bool:
        """Fold each 12 new events into a bounded deterministic state snapshot."""
        with self._lock, closing(sqlite3.connect(self.database_path)) as connection, connection:
            previous = connection.execute(
                "SELECT sequence, detail_json FROM task_state WHERE task_id = ? AND kind = 'compaction' ORDER BY sequence DESC LIMIT 1",
                (task_id,),
            ).fetchone()
            last_sequence = previous[0] if previous else 0
            rows = connection.execute(
                "SELECT sequence, kind, detail_json FROM task_state WHERE task_id = ? AND sequence > ? ORDER BY sequence",
                (task_id, last_sequence),
            ).fetchall()
            if len(rows) < STATE_COMPACT_INTERVAL:
                return False
            prior = json.loads(previous[1]) if previous else {}
            categories: dict[str, list[dict[str, str]]] = {
                key: list(prior.get(key, [])) for key in ("attempted", "confirmed", "hypotheses", "ruled_out")
            }
            category_for_kind = {
                "agent_started": "attempted", "tool_call": "attempted",
                "tool_result": "confirmed", "agent_result": "confirmed",
                "hypothesis": "hypotheses", "ruled_out": "ruled_out",
            }
            for _, kind, encoded in rows:
                category = category_for_kind.get(kind)
                if category is None:
                    continue
                detail = json.dumps(json.loads(encoded), sort_keys=True, ensure_ascii=False)
                if len(detail) > 400:
                    detail = detail[:400] + "…[truncated]"
                categories[category].append({"kind": kind, "detail": detail})
                categories[category] = categories[category][-STATE_COMPACT_ITEMS:]
            event_id = str(uuid.uuid4())
            from datetime import UTC, datetime

            timestamp = datetime.now(UTC).isoformat()
            detail = {"through_sequence": rows[-1][0], **categories}
            connection.execute(
                "INSERT INTO task_state(event_id, task_id, timestamp, kind, detail_json) VALUES (?, ?, ?, 'compaction', ?)",
                (event_id, task_id, timestamp, json.dumps(detail, sort_keys=True)),
            )
            return True

    def render_task_state_summary(self, task_id: str, max_events: int = STATE_SUMMARY_EVENTS) -> str:
        """Render recent structured facts as bounded, explicitly untrusted context."""
        events = self.list_recent_task_state_events(task_id, limit=max_events)
        if not events:
            return ""
        compact = []
        for event in events:
            detail = json.dumps(event["detail"], sort_keys=True, ensure_ascii=False)
            if len(detail) > STATE_DETAIL_CHARS:
                detail = detail[:STATE_DETAIL_CHARS] + "…[detail truncated]"
            compact.append({"kind": event["kind"], "detail": detail})
        return json.dumps(compact, sort_keys=True, ensure_ascii=False)
