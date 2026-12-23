import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from framework.orchestrator import DeterministicVerifier, TaskStateStore


class _StatusHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(202)
        self.end_headers()
        self.wfile.write(b"accepted")

    def log_message(self, format, *args):
        pass


class DeterministicVerifierTests(unittest.TestCase):
    def test_file_verification_rejects_paths_outside_configured_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / "workspace"
            workspace.mkdir()
            outside = root / "private.txt"
            outside.write_text("private", encoding="utf-8")
            verifier = DeterministicVerifier(file_roots=[workspace])

            with self.assertRaisesRegex(ValueError, "outside the configured workspace"):
                verifier.verify_claim("file_exists", "task", "agent", "check", path=outside)

    def test_model_success_claim_does_not_override_missing_file_check(self):
        with tempfile.TemporaryDirectory() as directory:
            state = TaskStateStore(Path(directory) / "state.db")
            verifier = DeterministicVerifier(state)
            missing = Path(directory) / "claimed.txt"
            result = verifier.verify_claim(
                "file_exists", "task-verify", "agent", "The file was created successfully", path=missing,
            )
            events = state.get_task_state("task-verify")

        self.assertFalse(result.passed)
        self.assertEqual(result.observed, False)
        self.assertEqual(events[-1]["event_type"], "verification_result")
        self.assertFalse(events[-1]["metadata"]["passed"])
        self.assertIn("created successfully", events[-1]["metadata"]["model_claim"])

    def test_port_http_and_flag_checks_use_actual_values(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _StatusHandler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            verifier = DeterministicVerifier()
            port = verifier.verify_port_is_open("127.0.0.1", server.server_port)
            status = verifier.verify_http_status(f"http://127.0.0.1:{server.server_port}/", 202)
            flag = verifier.verify_flag_format("flag{known_value}", r"flag\{[^{}]+\}")
        finally:
            server.shutdown()
            worker.join(timeout=2)
            server.server_close()

        self.assertTrue(port.passed)
        self.assertTrue(status.passed)
        self.assertEqual(status.observed, 202)
        self.assertTrue(flag.passed)

    def test_flag_format_rejects_backtracking_regex_features(self):
        for pattern in (r"(a+)+$", r"a*a*a*a*b", r"(a|aa)+", r"(a)\1"):
            with self.subTest(pattern=pattern):
                with self.assertRaises(ValueError):
                    DeterministicVerifier.verify_flag_format("a" * 256 + "!", pattern)

    def test_flag_format_bounds_pattern_length_and_keeps_common_ctf_format(self):
        valid = DeterministicVerifier.verify_flag_format(
            "flag{known_value}", r"flag\{[a-z_]+\}"
        )
        self.assertTrue(valid.passed)
        with self.assertRaisesRegex(ValueError, "256 characters"):
            DeterministicVerifier.verify_flag_format("flag{}", "a" * 257)


if __name__ == "__main__":
    unittest.main()
