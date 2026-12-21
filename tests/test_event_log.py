import tempfile
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from framework.orchestrator import EventLogger
import framework.orchestrator.event_log as event_log_module


class EventLoggerTests(unittest.TestCase):
    def test_persists_and_filters_audit_events(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = EventLogger(Path(directory) / "events.db")
            log.log("orchestrator", "ok", {"chosen": "recon"}, latency_ms=4, task_id="task-1")
            log.log("agent:recon", "error", {"reason": "offline"}, task_id="task-2")

            events = log.list_recent_events(task_id="task-1")
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].detail["chosen"], "recon")
            self.assertEqual(events[0].status, "ok")

    def test_incremental_export_returns_each_new_event_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = EventLogger(Path(directory) / "events.db")
            first = log.log("agent", "ok", {"event": "started"}, task_id="task-1")
            log.log("agent", "ok", {"event": "other"}, task_id="task-2")
            last = log.log("agent", "ok", {"event": "finished"}, task_id="task-1")

            batch = log.export_events_after(0, task_id="task-1")
            next_batch = log.export_events_after(batch[-1]["sequence"], task_id="task-1")
            cursor, backlog = log.snapshot_events_for_stream("task-1")

        self.assertEqual([event["event_hash"] for event in batch], [first.event_hash, last.event_hash])
        self.assertEqual([event["detail"]["event"] for event in batch], ["started", "finished"])
        self.assertEqual(next_batch, [])
        self.assertEqual(cursor, 3)
        self.assertEqual([event["event_hash"] for event in backlog], [first.event_hash, last.event_hash])

    def test_startup_does_not_load_the_full_event_history_when_hashes_exist(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "events.db"
            logger = EventLogger(database)
            logger.log("orchestrator", "ok", {"event": "ready"})
            statements = []
            connect = event_log_module.sqlite3.connect

            def tracked_connect(*args, **kwargs):
                connection = connect(*args, **kwargs)
                connection.set_trace_callback(statements.append)
                return connection

            with patch("framework.orchestrator.event_log.sqlite3.connect", side_effect=tracked_connect):
                EventLogger(database)

        self.assertFalse(any(
            "SELECT id, timestamp, component" in sql or "SELECT 1 FROM events WHERE" in sql
            for sql in statements
        ))

    def test_startup_migrates_legacy_events_without_hash_columns(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "events.db"
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("""
                    CREATE TABLE events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        component TEXT NOT NULL,
                        status TEXT NOT NULL,
                        detail_json TEXT NOT NULL,
                        latency_ms INTEGER NOT NULL,
                        task_id TEXT
                    )
                """)
                connection.execute(
                    "INSERT INTO events(timestamp, component, status, detail_json, latency_ms, task_id) "
                    "VALUES ('2026-01-01T00:00:00+00:00', 'agent', 'ok', '{}', 0, NULL)"
                )

            logger = EventLogger(database)

            self.assertTrue(logger.verify_event_hash_chain())


if __name__ == "__main__":
    unittest.main()

