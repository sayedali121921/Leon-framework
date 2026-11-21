import tempfile
import unittest
from pathlib import Path

from framework.adapters import InMemoryRAG, StaticBackend
from framework.agents import make_role_agent
from framework.orchestrator import EventLogger


class AgentTests(unittest.TestCase):
    def test_includes_snapshot_metadata_and_writes_audit_event(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            agent = make_role_agent(
                "threat_intel",
                StaticBackend("contextualized"),
                rag=InMemoryRAG(["ATT&CK technique data"], version="mitre-2026.1"),
                logger=logger,
            )
            result = agent.run("technique", task_id="task-7")

            self.assertEqual(result["status"], "ok")
            self.assertEqual(result["rag_snapshot"]["version"], "mitre-2026.1")
            self.assertEqual(logger.recent(task_id="task-7")[0].component, "agent:threat_intel")


if __name__ == "__main__":
    unittest.main()

