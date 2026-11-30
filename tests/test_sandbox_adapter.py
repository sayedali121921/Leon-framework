import sys
import tempfile
import unittest
from pathlib import Path

from framework.adapters import PythonFallbackSandbox, SandboxViolation
from framework.orchestrator import EventLogger


class PythonFallbackSandboxTests(unittest.TestCase):
    def test_executes_argv_and_audits_the_tool(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = EventLogger(Path(directory) / "events.db")
            result = PythonFallbackSandbox(log).execute([sys.executable, "-c", "print('safe output')"])
            self.assertEqual(result.strip(), "safe output")
            self.assertEqual(log.list_recent_events()[0].component, "sandbox")

    def test_rejects_a_shell_string(self) -> None:
        with self.assertRaises(SandboxViolation):
            PythonFallbackSandbox().execute("echo should-not-run")  # type: ignore[arg-type]

    def test_audit_does_not_store_command_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = EventLogger(Path(directory) / "events.db")
            PythonFallbackSandbox(log).execute([sys.executable, "-c", "print('private-payload')"])
            detail = log.list_recent_events()[0].detail
            self.assertNotIn("command", detail)
            self.assertNotIn("private-payload", str(detail))


if __name__ == "__main__":
    unittest.main()
