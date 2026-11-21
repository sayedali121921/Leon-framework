import unittest

from framework.adapters import StaticBackend
from framework.agents import make_role_agent
from framework.orchestrator import Orchestrator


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


if __name__ == "__main__":
    unittest.main()

