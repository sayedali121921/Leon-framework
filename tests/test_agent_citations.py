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


if __name__ == "__main__":
    unittest.main()
