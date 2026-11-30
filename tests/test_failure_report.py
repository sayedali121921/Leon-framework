import tempfile
import unittest
from pathlib import Path

from framework.orchestrator.task_state import TaskStateStore


class FailureReportTests(unittest.TestCase):
    def test_classifies_failures_and_reports_task_and_history_totals(self):
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStateStore(Path(directory) / "events.db")
            store.log_event("task-a", "agent", "command_rejected", "proposed tool is outside the allowlist", {"tool": "unknown"})
            store.log_event("task-a", "watchdog", "watchdog_triggered", "repeated command returned no new information")
            store.log_event("task-a", "verifier", "verification_result", "file does not exist", {"passed": False})
            store.log_event("task-a", "orchestrator", "route_decision", "invalid route fell back", {
                "agent": "general", "requested_agent": "made_up", "invalid_route": True,
            })
            store.log_event("task-b", "coder", "agent_result", "", {
                "status": "error", "error": "model timed out", "failure_class": "timeout",
            })
            store.log_event("task-b", "orchestrator", "fallback_chain_exhausted", "No configured agent succeeded")
            store.log_event("task-b", "agent", "verification_result", "socket connected", {"passed": True})
            store.log_event("task-b", "agent", "command_result", '{"error":"parser crashed"}')

            one_task = store.build_failure_report("task-a")
            all_tasks = store.build_failure_report()

        self.assertEqual(one_task["total_failures"], 4)
        self.assertEqual(one_task["by_class"], {
            "hallucinated_command": 1,
            "looping": 1,
            "verification_failed": 1,
            "wrong_agent_routed": 1,
        })
        self.assertEqual(all_tasks["total_failures"], 7)
        self.assertEqual(all_tasks["by_task"], {"task-a": 4, "task-b": 3})
        self.assertEqual(all_tasks["by_class"]["timeout"], 1)
        self.assertEqual(all_tasks["by_class"]["fallback_chain_exhausted"], 1)
        self.assertEqual(all_tasks["by_class"]["tool_error"], 1)
        self.assertEqual(len(all_tasks["examples"]), 7)

    def test_normal_events_are_not_reported_as_failures_and_since_filter_works(self):
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStateStore(Path(directory) / "events.db")
            passed = store.log_event("task", "agent", "verification_result", "pass", {"passed": True})
            failed = store.log_event("task", "agent", "verification_result", "failed", {"passed": False})

            report = store.build_failure_report(since=failed["timestamp"])
            all_events = store.get_task_state("task")

        self.assertEqual(report["total_failures"], 1)
        self.assertEqual(all_events[0]["metadata"], {"passed": True})
        self.assertEqual(all_events[1]["metadata"]["failure_class"], "verification_failed")
        self.assertGreaterEqual(failed["timestamp"], passed["timestamp"])

    def test_rejects_unbounded_example_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStateStore(Path(directory) / "events.db")
            with self.assertRaises(ValueError):
                store.build_failure_report(example_limit=0)


if __name__ == "__main__":
    unittest.main()
