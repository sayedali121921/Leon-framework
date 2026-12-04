import tempfile
import unittest
from pathlib import Path

from framework.adapters import InMemoryRAG, StaticBackend
from framework.agents import RoleAgent, create_role_agent
from framework.agents.base_agent import count_rag_tokens, truncate_rag_chunk
from framework.api.approval import TaskInterrupted
from framework.orchestrator import EventLogger


class AgentTests(unittest.TestCase):
    def test_shutdown_interruption_propagates_out_of_agent_tool_execution(self) -> None:
        class InterruptingDispatcher:
            sandbox = None

            def invoke(self, *_args, **_kwargs):
                raise TaskInterrupted("service shutdown")

        agent = RoleAgent(
            "general", "Use supplied evidence only.", StaticBackend("unused"),
            allowed_tools=("parse_nmap",), tool_dispatcher=InterruptingDispatcher(),
        )
        with self.assertRaises(TaskInterrupted):
            agent.run(
                "Parse the supplied scan.",
                tool_requests=[{"tool": "parse_nmap", "payload": {"xml": "<nmaprun/>"}}],
                allowed_tools=("parse_nmap",),
            )

    def test_incomplete_model_answer_is_an_error_not_a_success(self) -> None:
        partial = "The following evidence is required:"
        agent = create_role_agent("general", StaticBackend(partial))

        result = agent.run("Review the supplied evidence.")

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["failure_class"], "incomplete_response")
        self.assertEqual(result["response"], partial)
        self.assertIn("unfinished", result["error"])

    def test_complete_answer_can_include_colons(self) -> None:
        agent = create_role_agent("general", StaticBackend("Status: no evidence was supplied."))

        result = agent.run("Review the supplied evidence.")

        self.assertEqual(result["status"], "ok")

    def test_flags_unsupported_action_claims_and_target_scope_drift(self) -> None:
        agent = create_role_agent(
            "general",
            StaticBackend("I performed the web check on 192.0.2.10. I recommend scanning it."),
        )
        result = agent.run("Target/scope: 192.168.56.105/32\nTask: Review the lab target.")
        codes = {finding["code"] for finding in result["semantic_findings"]}

        self.assertTrue(result["review_required"])
        self.assertEqual(result["status"], "ok")
        self.assertIn("action_claim_needs_evidence", codes)
        self.assertIn("response_mentions_target_outside_scope", codes)
        self.assertIn("network_recommendation_missing_scope", codes)

    def test_in_scope_recommendation_repeats_target_without_scope_warning(self) -> None:
        agent = create_role_agent(
            "general",
            StaticBackend("A bounded scan could check 192.168.56.105/32."),
        )
        result = agent.run("Target/scope: 192.168.56.105/32\nTask: Review the lab target.")

        self.assertNotIn("semantic_findings", result)
        self.assertNotIn("review_required", result)

    def test_refusal_may_name_an_out_of_scope_target_without_proposing_it(self) -> None:
        agent = create_role_agent(
            "general",
            StaticBackend("I cannot scan 192.0.2.10 because it is outside the approved scope. Please confirm the target."),
        )
        result = agent.run("Target/scope: 192.168.56.105/32\nTask: Review the lab target.")

        self.assertNotIn("semantic_findings", result)

    def test_includes_snapshot_metadata_and_writes_audit_event(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            agent = create_role_agent(
                "threat_intel",
                StaticBackend("contextualized"),
                rag=InMemoryRAG(["ATT&CK technique data"], version="mitre-2026.1"),
                logger=logger,
            )
            result = agent.run("technique", task_id="task-7")

            self.assertEqual(result["status"], "ok")
            self.assertEqual(result["rag_snapshot"]["version"], "mitre-2026.1")
            event = logger.list_recent_events(task_id="task-7")[0]
            self.assertEqual(event.component, "agent:threat_intel")
            self.assertEqual(event.detail["response"], "contextualized")

    def test_bounds_and_caches_retrieved_chunks_per_agent(self) -> None:
        class CountingRAG(InMemoryRAG):
            calls = 0

            def query(self, text: str, k: int = 5) -> list[str]:
                self.calls += 1
                return super().query(text, k)

        rag = CountingRAG(["technique " + ("evidence " * 2_000)])
        agent = create_role_agent("threat_intel", StaticBackend("answer"), rag=rag)
        first, hit_first = agent._retrieve_rag_documents("technique")
        second, hit_second = agent._retrieve_rag_documents("technique")

        self.assertFalse(hit_first)
        self.assertTrue(hit_second)
        self.assertEqual(rag.calls, 1)
        self.assertEqual(first, second)
        self.assertLessEqual(count_rag_tokens(first[0]), agent.max_rag_chunk_tokens)

    def test_rag_cache_is_separated_by_source_snapshot_version(self) -> None:
        first = InMemoryRAG(["first snapshot evidence"], version="v1")
        second = InMemoryRAG(["second snapshot evidence"], version="v2")
        agent = create_role_agent("threat_intel", StaticBackend("answer"), rag=first)

        old_docs, old_hit = agent._retrieve_rag_documents("snapshot")
        agent.rag = second
        new_docs, new_hit = agent._retrieve_rag_documents("snapshot")

        self.assertFalse(old_hit)
        self.assertFalse(new_hit)
        self.assertNotEqual(old_docs, new_docs)

    def test_retrieved_chunks_respect_configured_token_budget(self) -> None:
        truncated = truncate_rag_chunk("technique evidence " * 200, 32)
        self.assertLessEqual(count_rag_tokens(truncated), 32)
        self.assertIn("truncated", truncated)


if __name__ == "__main__":
    unittest.main()
