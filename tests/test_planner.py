import tempfile
import unittest
from pathlib import Path

from framework.adapters import StaticBackend
from framework.agents import make_role_agent
from framework.orchestrator import EventLogger, Orchestrator


class PlannerTests(unittest.TestCase):
    def test_manual_pipeline_passes_each_output_to_the_next_agent(self) -> None:
        recon_model = StaticBackend("port 443 open")
        writer_model = StaticBackend("report complete")
        orchestrator = Orchestrator()
        orchestrator.register(make_role_agent("recon", recon_model))
        orchestrator.register(make_role_agent("report_writer", writer_model))

        results = orchestrator.pipeline("scan input", ["recon", "report_writer"])

        self.assertEqual([item["agent"] for item in results], ["recon", "report_writer"])
        self.assertIn("port 443 open", writer_model.calls[0]["prompt"])

    def test_pipeline_writes_a_summary_audit_event(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            orchestrator = Orchestrator(logger=logger)
            orchestrator.register(make_role_agent("recon", StaticBackend("findings")))
            orchestrator.pipeline("scan", ["recon"], task_id="pipeline-1")
            events = logger.recent(task_id="pipeline-1")
        self.assertTrue(any(event.detail.get("pipeline") == ["recon"] for event in events))

    def test_later_agent_reads_persisted_summary_of_prior_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            first = StaticBackend("confirmed evidence")
            second = StaticBackend("report complete")
            orchestrator = Orchestrator(logger=logger)
            orchestrator.register(make_role_agent("recon", first))
            orchestrator.register(make_role_agent("report_writer", second))

            orchestrator.pipeline("review supplied scan", ["recon", "report_writer"], task_id="stateful")

        self.assertIn("Shared task state", second.calls[0]["prompt"])
        self.assertIn("confirmed evidence", second.calls[0]["prompt"])

    def test_rejects_an_empty_pipeline(self) -> None:
        with self.assertRaises(ValueError):
            Orchestrator().pipeline("scan", [])


if __name__ == "__main__":
    unittest.main()
