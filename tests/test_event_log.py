import tempfile
import unittest
from pathlib import Path

from framework.orchestrator import EventLogger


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


if __name__ == "__main__":
    unittest.main()

