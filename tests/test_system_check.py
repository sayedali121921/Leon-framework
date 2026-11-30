import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest.mock import patch

from framework.system_check import SystemCheckResult, SystemReport, install_embedding_binding, run_system_check


class SystemCheckTests(unittest.TestCase):
    def test_reports_order_and_blocks_missing_hard_requirements(self):
        with tempfile.TemporaryDirectory() as directory:
            updates = []
            with patch("framework.system_check.detect_gpu_and_vram", return_value=(None, None)), \
                    patch("framework.system_check.get_system_memory_gb", return_value=7.5), \
                    patch("framework.system_check.get_cpu_instruction_flags", return_value=set()), \
                    patch("framework.system_check._check_binary_version", return_value=(False, "binary missing")), \
                    patch("framework.system_check._probe_embedding_binding", return_value=(False, "binding missing", 1)), \
                    patch("framework.config.load_config", return_value=SimpleNamespace(models={}, model_paths={}, model_hashes={})), \
                    patch("framework.system_check._get_free_disk_bytes", return_value=4_000_000_000):
                report = run_system_check(directory, progress=updates.append)
            self.assertEqual([item.key for item in report.checks], ["gpu", "ram", "cpu", "llama_server", "llama_swap", "embedding_binding", "models", "disk"])
            self.assertEqual([item.status for item in updates[:8]], ["checking"] * 8)
            self.assertEqual([item.key for item in updates[8:]], [item.key for item in report.checks])
            self.assertEqual([item.status for item in updates[8:]], [item.status for item in report.checks])
            self.assertEqual(report.checks[0].status, "warning")
            self.assertEqual(report.checks[1].status, "warning")
            self.assertFalse(report.continue_enabled)
            self.assertTrue((Path(directory) / "logs" / "setup.log").is_file())

    def test_illegal_instruction_in_fast_wheel_retries_generic_wheel(self):
        calls = []
        probes = iter([
            (False, "illegal instruction (0xc000001d)", -1073741795),
            (True, "generic runtime ready", 0),
        ])

        def runner(command, **kwargs):
            calls.append(command)
            return CompletedProcess(command, 0, "installed", "")

        with tempfile.TemporaryDirectory() as directory, patch.dict("os.environ", {}, clear=False):
            with patch("framework.system_check.get_cpu_instruction_flags", return_value={"avx2"}), \
                    patch("framework.system_check._probe_embedding_binding", side_effect=lambda: next(probes)), \
                    patch("framework.system_check.os.environ", {"CYBER_AGENT_LLAMA_AVX2_WHEEL": "https://example.invalid/avx2"}):
                ok, message, degraded = install_embedding_binding(directory, runner=runner, force_avx2=True)
            log_contents = Path(directory, "logs", "setup.log").read_text(encoding="utf-8")
        self.assertTrue(ok)
        self.assertFalse(degraded)
        self.assertEqual(message, "generic runtime ready")
        self.assertEqual(len(calls), 3)
        self.assertIn("llama-cpp-python", calls[1])
        self.assertIn("llama-cpp-python", calls[2])
        self.assertIn("generic", log_contents)

    def test_generic_wheel_failure_can_select_explicit_hash_degraded_mode(self):
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            if "llama-cpp-python" not in command:
                return CompletedProcess(command, 0, "dependencies installed", "")
            return CompletedProcess(command, 1, "", "no compatible wheel")

        with tempfile.TemporaryDirectory() as directory, patch("framework.system_check.get_cpu_instruction_flags", return_value=set()):
            ok, message, degraded = install_embedding_binding(directory, runner=runner)
        self.assertFalse(ok)
        self.assertTrue(degraded)
        self.assertIn("search/retrieval quality will be reduced", message)
        self.assertEqual(len([command for command in calls if "llama-cpp-python" in command]), 1)

    def test_failed_avx2_and_generic_runtime_checks_select_explicit_hash_fallback(self):
        calls = []
        probes = iter([
            (False, "illegal instruction", 0xC000001D),
            (False, "generic runtime import failed", 1),
        ])

        def runner(command, **kwargs):
            calls.append(command)
            return CompletedProcess(command, 0, "installed", "")

        with tempfile.TemporaryDirectory() as directory, \
                patch("framework.system_check.get_cpu_instruction_flags", return_value={"avx2"}), \
                patch("framework.system_check._probe_embedding_binding", side_effect=lambda: next(probes)), \
                patch("framework.system_check.os.environ", {"CYBER_AGENT_LLAMA_AVX2_WHEEL": "https://example.invalid/avx2"}):
            ok, message, degraded = install_embedding_binding(directory, runner=runner, force_avx2=True)
        self.assertFalse(ok)
        self.assertTrue(degraded)
        self.assertIn("search/retrieval quality will be reduced", message)
        self.assertEqual(len([command for command in calls if "llama-cpp-python" in command]), 2)


if __name__ == "__main__":
    unittest.main()
