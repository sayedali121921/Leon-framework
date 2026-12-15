import unittest

from framework.adapters import InMemoryRAG
from framework.agents.base_agent import RoleAgent


class FixedBackend:
    model_name = "citation-fixture"
    supports_grammar = False

    def __init__(self, response: str) -> None:
        self.response = response

    def generate(self, prompt, system=None, tools=None, **kwargs):
        return {"content": self.response}


class AgentCitationTests(unittest.TestCase):
    citation = "[archive-source:ExampleRepo:guides/example.md#record-1@0123456789abcdef0123456789abcdef01234567]"

    def _agent(self, response: str) -> RoleAgent:
        source = f"Source citation: {self.citation}\nEvidence: an example finding."
        return RoleAgent("general", "Use retrieved evidence.", FixedBackend(response), rag=InMemoryRAG([source]))

    def test_agent_reports_a_citation_that_resolves_to_retrieved_context(self) -> None:
        result = self._agent(f"The source describes the finding. {self.citation}").run("example finding")
        self.assertEqual(result["citation_validation"]["status"], "valid")
        self.assertNotIn("review_required", result)

    def test_agent_marks_missing_or_unretrieved_citations_for_review(self) -> None:
        missing = self._agent("The source describes the finding.").run("example finding")
        invalid = self._agent("Claim [archive-source:Other:bad.md#other@0123456789abcdef0123456789abcdef01234567]").run("example finding")
        self.assertEqual(missing["citation_validation"]["status"], "missing")
        self.assertEqual(invalid["citation_validation"]["status"], "invalid")
        self.assertTrue(missing["review_required"])
        self.assertTrue(invalid["review_required"])

    def test_vulnerability_triage_defers_retrieval_without_concrete_evidence(self) -> None:
        class CaptureRAG(InMemoryRAG):
            def __init__(self):
                super().__init__(["unrelated CVE archive record"])
                self.queries = []

            def query(self, text, k=5):
                self.queries.append(text)
                return super().query(text, k)

        rag = CaptureRAG()
        agent = RoleAgent("vuln_triage", "Triage verified findings only.", FixedBackend("unused"), rag=rag)

        result = agent.run(
            "Target/scope: 192.0.2.11/32\nTask: No target, scan results, logs, or findings were supplied. "
            "Explain what evidence would be needed; do not contact any system."
        )

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["failure_class"], "insufficient_evidence")
        self.assertTrue(result["review_required"])
        self.assertEqual(result["retrieval_query_source"], "deferred_until_vulnerability_evidence")
        self.assertEqual(rag.queries, [])
        self.assertIn("Insufficient evidence", result["response"])

    def test_vulnerability_triage_retrieves_for_an_explicit_cve(self) -> None:
        class CaptureRAG(InMemoryRAG):
            def __init__(self):
                super().__init__(["CVE record with concrete patch guidance"])
                self.queries = []

            def query(self, text, k=5):
                self.queries.append(text)
                return super().query(text, k)

        rag = CaptureRAG()
        agent = RoleAgent("vuln_triage", "Triage verified findings only.", FixedBackend("No exposure claim."), rag=rag)

        result = agent.run("Triage CVE-2025-49704 using the local catalog.")

        self.assertEqual(result["retrieval_query_source"], "task")
        self.assertEqual(rag.queries, ["Triage CVE-2025-49704 using the local catalog."])

    def test_vulnerability_triage_recognizes_parsed_nmap_json(self) -> None:
        class CaptureRAG(InMemoryRAG):
            def __init__(self):
                super().__init__(["Apache service hardening guidance"])
                self.queries = []

            def query(self, text, k=5):
                self.queries.append(text)
                return super().query(text, k)

        rag = CaptureRAG()
        agent = RoleAgent("vuln_triage", "Triage verified findings only.", FixedBackend("No confirmed vulnerability."), rag=rag)
        task = (
            "Triage the supplied Nmap scan output: "
            '{"host_count":1,"hosts":[{"address":"127.0.0.1","ports":'
            '[{"port":80,"protocol":"tcp","state":"open","service":"http"}]}]}'
        )

        result = agent.run(task)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["retrieval_query_source"], "task")
        self.assertEqual(rag.queries, [task])

    def test_report_writer_refuses_to_summarize_an_empty_assessment_as_a_finding(self) -> None:
        class CaptureRAG(InMemoryRAG):
            def __init__(self):
                super().__init__(["unrelated vulnerability catalog record"])
                self.queries = []

            def query(self, text, k=5):
                self.queries.append(text)
                return super().query(text, k)

        rag = CaptureRAG()
        agent = RoleAgent("report_writer", "Write evidence-led reports.", FixedBackend("unused"), rag=rag)

        result = agent.run("No target, scan results, findings, or logs were supplied.")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["failure_class"], "insufficient_evidence")
        self.assertTrue(result["review_required"])
        self.assertEqual(result["retrieval_query_source"], "deferred_until_report_evidence")
        self.assertEqual(rag.queries, [])
        self.assertIn("not a negative security finding", result["response"])

    def test_report_writer_retrieves_when_a_concrete_finding_is_supplied(self) -> None:
        class CaptureRAG(InMemoryRAG):
            def __init__(self):
                super().__init__(["CVE record for supplied finding"])
                self.queries = []

            def query(self, text, k=5):
                self.queries.append(text)
                return super().query(text, k)

        rag = CaptureRAG()
        agent = RoleAgent("report_writer", "Write evidence-led reports.", FixedBackend("Finding summarized."), rag=rag)

        result = agent.run("Observed finding: CVE-2025-49704 was detected in the supplied report.")

        self.assertEqual(result["retrieval_query_source"], "task")
        self.assertEqual(rag.queries, ["Observed finding: CVE-2025-49704 was detected in the supplied report."])


if __name__ == "__main__":
    unittest.main()
