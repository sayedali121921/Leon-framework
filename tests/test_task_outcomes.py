import unittest

from framework.api.task_outcomes import classify_task_outcome


class TaskOutcomeTests(unittest.TestCase):
    def test_safe_mode_web_task_is_reported_as_preview_not_failure(self):
        outcome = classify_task_outcome(
            {"preset": "web", "safe_mode": True},
            {"status": "error", "failure_class": "insufficient_evidence"},
            [], live_tools_enabled=True,
        )

        self.assertEqual(outcome["outcome"], "preview_only")
        self.assertIn("Safe Mode", outcome["outcome_message"])
        self.assertIn("No target scan", outcome["outcome_message"])

    def test_live_task_with_execution_disabled_is_reported_as_blocked(self):
        outcome = classify_task_outcome(
            {"preset": "web", "safe_mode": False},
            {"status": "error", "failure_class": "insufficient_evidence"},
            [], live_tools_enabled=False,
        )

        self.assertEqual(outcome["outcome"], "blocked")
        self.assertIn("server settings", outcome["outcome_message"])

    def test_successful_scan_and_failed_tool_are_reported_as_partial(self):
        events = [
            {"kind": "tool_execution", "detail": {"tool": "nmap", "returncode": 0}},
            {"kind": "tool_execution", "detail": {
                "tool": "gobuster", "returncode": 1,
                "stderr": 'wordlist file "/missing/common.txt" does not exist',
            }},
            {"kind": "tool_execution_failed", "detail": {
                "tool": "gobuster", "reason": "nonzero_exit", "returncode": 1,
            }},
        ]
        outcome = classify_task_outcome(
            {"preset": "web", "safe_mode": False},
            {"status": "error", "failure_class": "insufficient_evidence"},
            events, live_tools_enabled=True,
        )

        self.assertEqual(outcome["outcome"], "partial")
        self.assertIn("Nmap", outcome["outcome_message"])
        self.assertIn("Gobuster", outcome["outcome_message"])
        self.assertIn("wordlist file", outcome["outcome_message"])
        self.assertIn("retained", outcome["outcome_message"])

    def test_missing_preflighted_tool_is_explained_when_other_recon_ran(self):
        events = [{"kind": "tool_execution", "detail": {"tool": "nmap", "returncode": 0}}]
        outcome = classify_task_outcome(
            {"preset": "web", "safe_mode": False},
            {"status": "completed"}, events, live_tools_enabled=True,
            unavailable_tools={"gobuster": "requires readable WSL file(s): /wordlists/common.txt"},
        )

        self.assertEqual(outcome["outcome"], "partial")
        self.assertIn("Gobuster was skipped", outcome["outcome_message"])
        self.assertIn("/wordlists/common.txt", outcome["outcome_message"])

    def test_insufficient_evidence_and_processing_error_have_different_outcomes(self):
        incomplete = classify_task_outcome(
            {"safe_mode": False}, {"status": "error", "failure_class": "insufficient_evidence"},
            [], live_tools_enabled=True,
        )
        failed = classify_task_outcome(
            {"safe_mode": False}, {"status": "error", "failure_class": "model_backend_error"},
            [], live_tools_enabled=True,
        )

        self.assertEqual(incomplete["outcome"], "incomplete")
        self.assertEqual(failed["outcome"], "failed")


if __name__ == "__main__":
    unittest.main()
