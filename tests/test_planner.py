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
        self.assertEqual(writer_model.calls[0]["prompt"], "port 443 open")

    def test_pipeline_writes_a_summary_audit_event(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            orchestrator = Orchestrator(logger=logger)
            orchestrator.register(make_role_agent("recon", StaticBackend("findings")))
            orchestrator.pipeline("scan", ["recon"], task_id="pipeline-1")
            events = logger.recent(task_id="pipeline-1")
        self.assertTrue(any(event.detail.get("pipeline") == ["recon"] for event in events))

    def test_rejects_an_empty_pipeline(self) -> None:
        with self.assertRaises(ValueError):
            Orchestrator().pipeline("scan", [])


if __name__ == "__main__":
    unittest.main()
