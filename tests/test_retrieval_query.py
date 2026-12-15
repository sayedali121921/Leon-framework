import json
import tempfile
import unittest
from pathlib import Path

from framework.adapters import InMemoryRAG, StaticBackend
from framework.agents import RoleAgent, create_role_agent
from framework.agents.base_agent import nmap_evidence_retrieval_query
from framework.orchestrator import EventLogger, Orchestrator
from framework.orchestrator.orchestrator import _nmap_evidence_retrieval_query


class CaptureRAG(InMemoryRAG):
    def __init__(self) -> None:
        super().__init__([])
        self.queries: list[str] = []

    def query(self, text: str, k: int = 5) -> list[str]:
        self.queries.append(text)
        return []


class FixtureEvidenceRAG(CaptureRAG):
    def __init__(self, document: str) -> None:
        super().__init__()
        self.documents = [document]

    def query(self, text: str, k: int = 5) -> list[str]:
        self.queries.append(text)
        return self.documents[:k]


class RetrievalQueryTests(unittest.TestCase):
    @staticmethod
    def _scan_event(*, product: str = "Apache httpd", version: str = "2.4.49", state: str = "open"):
        result = {
            "returncode": 0,
            "timed_out": False,
            "parsed_output": {
                "hosts": [{
                    "ports": [{
                        "port": 80, "state": state, "service": "http",
                        "product": product, "version": version,
                    }],
                }],
            },
        }
        return {
            "event_type": "command_result",
            "content": json.dumps(result),
            "metadata": {"tool": "nmap"},
        }

    def test_follow_up_query_uses_only_normalized_open_service_facts(self) -> None:
        events = [
            {"event_type": "agent_result", "content": "Unrelated model hypothesis about AWS RDS."},
            self._scan_event(),
        ]

        query = _nmap_evidence_retrieval_query(events)

        self.assertEqual(query, "Apache httpd 2.4.49")

    def test_closed_ports_and_failed_scans_do_not_supply_retrieval_evidence(self) -> None:
        self.assertIsNone(_nmap_evidence_retrieval_query([self._scan_event(state="closed")]))
        failed = self._scan_event()
        failed["content"] = json.dumps({"returncode": 1, "timed_out": False})
        self.assertIsNone(_nmap_evidence_retrieval_query([failed]))
        later_non_nmap = {**self._scan_event(), "metadata": {"tool": "gobuster"}}
        self.assertIsNone(_nmap_evidence_retrieval_query([self._scan_event(), later_non_nmap]))

    def test_orchestrator_passes_evidence_query_and_audits_its_hash(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            rag = CaptureRAG()
            backend = StaticBackend("Evidence reviewed.")
            orchestrator = Orchestrator(logger=logger)
            orchestrator.register_agent(create_role_agent("general", backend, rag=rag, logger=logger))
            orchestrator.state.log_event(
                "evidence-query", "nmap", "command_result", json.dumps({
                    "returncode": 0,
                    "timed_out": False,
                    "parsed_output": {"hosts": [{"ports": [{
                        "port": 80, "state": "open", "service": "http",
                        "product": "Apache httpd", "version": "",
                    }]}]},
                }), {"tool": "nmap"},
            )

            result = orchestrator.dispatch_task(
                "Long objective containing many unrelated instructions.",
                "general",
                task_id="evidence-query",
            )
            agent_event = next(
                event for event in logger.list_recent_events(task_id="evidence-query")
                if event.component == "agent:general"
            )

        self.assertEqual(rag.queries, ["Apache httpd"])
        self.assertEqual(result["retrieval_query_source"], "prior_tool_evidence")
        self.assertEqual(len(result["retrieval_query_sha256"]), 64)
        self.assertEqual(agent_event.detail["retrieval_query_source"], "prior_tool_evidence")
        self.assertEqual(agent_event.detail["retrieval_query_sha256"], result["retrieval_query_sha256"])

    def test_nmap_recon_defers_rag_until_a_scan_observation_exists(self) -> None:
        rag = CaptureRAG()
        agent = RoleAgent(
            "recon", "Interpret authorized scan output.", StaticBackend("Ready for scan evidence."),
            rag=rag, allowed_tools=("nmap",), tool_registry={"nmap": {
                "definition": {"type": "function", "function": {
                    "name": "nmap", "description": "fixture tool", "parameters": {"type": "object"},
                }},
            }},
        )

        result = agent.run(
            "Make one Nmap call for the authorized target.", allowed_tools=("nmap",),
        )

        self.assertEqual(result["status"], "ok")
        self.assertEqual(rag.queries, [])
        self.assertEqual(result["retrieval_query_source"], "deferred_until_scan_evidence")
        self.assertNotIn("citation_validation", result)

    def test_live_ctf_analyst_defers_generic_rag_until_scan_evidence_exists(self) -> None:
        rag = CaptureRAG()
        agent = RoleAgent(
            "ctf_analyst", "Investigate the authorized challenge with registered tools.",
            StaticBackend("Ready to examine recorded scan output."), rag=rag,
            allowed_tools=("nmap",), tool_registry={"nmap": {
                "definition": {"type": "function", "function": {
                    "name": "nmap", "description": "fixture tool", "parameters": {"type": "object"},
                }},
            }},
        )

        result = agent.run(
            "Target/scope: 192.168.56.105/32\nTask: Find all flags in this boot-to-root machine.",
            allowed_tools=("nmap",),
        )

        self.assertEqual(result["status"], "ok")
        self.assertEqual(rag.queries, [])
        self.assertEqual(result["retrieval_query_source"], "deferred_until_scan_evidence")
        self.assertNotIn("citation_validation", result)

    def test_live_ctf_analyst_retrieves_after_successful_scan_result(self) -> None:
        events: list[str] = []

        class SequentialModel:
            model_name = "fixture-model"

            def __init__(self):
                self.calls: list[dict[str, object]] = []

            def generate(self, prompt, system="", tools=None, keep_alive="5m"):
                events.append("model")
                self.calls.append({"prompt": prompt, "tools": tools or []})
                if len(self.calls) == 1:
                    return {"content": "", "tool_calls": [{"function": {
                        "name": "nmap", "arguments": {"target": "192.168.56.105"},
                    }}]}
                return {"content": "Scan reviewed with local context [archive-source:fixture-1]."}

        class ScanDispatcher:
            sandbox = None

            def invoke(self, tool_name, payload, allowed_tools, task_id=None):
                events.append("scan")
                return {
                    "tool": tool_name,
                    "returncode": 0,
                    "timed_out": False,
                    "output_limited": False,
                    "parsed_output": {"hosts": [{"ports": [{
                        "port": 80, "state": "open", "service": "http",
                        "product": "Apache httpd", "version": "2.4.49",
                    }]}]},
                }

        class RecordingRAG(FixtureEvidenceRAG):
            def query(self, text: str, k: int = 5) -> list[str]:
                events.append("rag")
                return super().query(text, k)

        rag = RecordingRAG("Apache guidance [archive-source:fixture-1].")
        model = SequentialModel()
        agent = RoleAgent(
            "ctf_analyst", "Investigate the authorized challenge with registered tools.",
            model, rag=rag, allowed_tools=("nmap",), tool_dispatcher=ScanDispatcher(),
            tool_registry={"nmap": {
                "definition": {"type": "function", "function": {
                    "name": "nmap", "description": "fixture tool", "parameters": {
                        "type": "object", "properties": {"target": {"type": "string"}},
                    },
                }},
            }},
        )

        result = agent.run(
            "Target/scope: 192.168.56.105/32\nTask: Investigate this authorized lab target.",
            allowed_tools=("nmap",),
        )

        self.assertEqual(events, ["model", "scan", "rag", "model"])
        self.assertEqual(rag.queries, ["Apache httpd 2.4.49"])
        self.assertIn("Apache guidance", str(model.calls[1]["prompt"]))
        self.assertEqual(result["retrieval_query_source"], "post_tool_evidence")
        self.assertEqual(result["citation_validation"]["status"], "valid")
        self.assertEqual(
            nmap_evidence_retrieval_query({"tool": "nmap", "result": {
                "returncode": 1, "parsed_output": {"hosts": []},
            }}),
            None,
        )

    def test_safe_recon_without_scan_output_does_not_retrieve_general_records(self) -> None:
        rag = CaptureRAG()
        agent = RoleAgent("recon", "Interpret supplied scan results.", StaticBackend("No scan data was supplied."), rag=rag)

        result = agent.run(
            "Target/scope: 192.0.2.11/32\nTask: No scan results or service observations were supplied."
        )

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["retrieval_query_source"], "deferred_until_scan_evidence")
        self.assertEqual(rag.queries, [])

    def test_scan_fact_query_resolves_exact_citation_from_retrieved_record(self) -> None:
        citation = "[archive-source:ApacheDocs:apache/httpd.md#apache-httpd-24@0123456789abcdef0123456789abcdef01234567]"
        rag = FixtureEvidenceRAG(f"Source citation: {citation}\nEvidence: Apache HTTP Server reference.")
        backend = StaticBackend(f"Apache HTTP Server reference supports this context. {citation}")
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            orchestrator = Orchestrator(logger=logger)
            orchestrator.register_agent(create_role_agent("general", backend, rag=rag, logger=logger))
            scan = self._scan_event(version="")
            orchestrator.state.log_event(
                "citation-query", "nmap", "command_result", scan["content"], scan["metadata"],
            )

            result = orchestrator.dispatch_task(
                "Investigate the normalized service observation.",
                "general",
                task_id="citation-query",
            )

        self.assertEqual(rag.queries, ["Apache httpd"])
        self.assertEqual(result["citation_validation"]["status"], "valid")
        self.assertNotIn("review_required", result)


if __name__ == "__main__":
    unittest.main()
