import tempfile
import unittest
import zipfile
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest.mock import patch

from framework.system_check import (
    GPUDevice,
    SystemCheckResult,
    SystemReport,
    detect_gpu_hardware,
    install_embedding_binding,
    _read_llama_runtime_selection,
    _write_llama_runtime_selection,
    _extract_verified_zip,
    app_data_dir,
    app_log_dir,
    run_system_check,
    select_llama_server_variant,
)


class SystemCheckTests(unittest.TestCase):
    def test_verified_zip_extraction_rejects_paths_outside_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "runtime.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("../outside.txt", "unsafe")

            with self.assertRaisesRegex(RuntimeError, "llama-swap archive contains an unsafe path"):
                _extract_verified_zip(archive, root / "bin", "llama-swap")

            self.assertFalse((root / "outside.txt").exists())

    def test_default_application_data_and_logs_use_platformdirs(self):
        with patch("framework.paths.user_data_dir", return_value="/home/operator/.local/share/CyberAgentFramework"), \
                patch("framework.paths.user_log_dir", return_value="/home/operator/.local/state/CyberAgentFramework/log"):
            self.assertEqual(app_data_dir(), Path("/home/operator/.local/share/CyberAgentFramework"))
            self.assertEqual(app_log_dir(), Path("/home/operator/.local/state/CyberAgentFramework/log"))

    def test_reports_order_and_blocks_missing_hard_requirements(self):
        with tempfile.TemporaryDirectory() as directory:
            updates = []
            with patch("framework.system_check.detect_gpu_hardware", return_value=GPUDevice("none", None, None)), \
                    patch("framework.system_check.is_vulkan_available", return_value=False), \
                    patch("framework.system_check.get_system_memory_gb", return_value=7.5), \
                    patch("framework.system_check.get_cpu_instruction_flags", return_value=set()), \
                    patch("framework.system_check._check_binary_version", return_value=(False, "binary missing")), \
                    patch("framework.system_check._probe_embedding_binding", return_value=(False, "binding missing", 1)), \
                    patch("framework.config.load_config", return_value=SimpleNamespace(models={}, model_paths={}, model_hashes={})), \
                    patch("framework.system_check._get_free_disk_bytes", return_value=4_000_000_000):
                report = run_system_check(directory, progress=updates.append)
            self.assertEqual([item.key for item in report.checks], ["gpu", "llama_backend", "ram", "cpu", "llama_server", "llama_swap", "embedding_binding", "models", "disk"])
            self.assertEqual([item.status for item in updates[:9]], ["checking"] * 9)
            self.assertEqual([item.key for item in updates[9:]], [item.key for item in report.checks])
            self.assertEqual([item.status for item in updates[9:]], [item.status for item in report.checks])
            self.assertEqual(report.checks[0].status, "warning")
            self.assertEqual(report.checks[1].status, "warning")
            self.assertIn("slower", report.checks[1].message)
            self.assertFalse(report.continue_enabled)
            self.assertTrue((Path(directory) / "logs" / "setup.log").is_file())

    def test_detects_nvidia_from_nvidia_smi_and_selects_cuda(self):
        result = CompletedProcess(
            ["nvidia-smi"], 0, "NVIDIA GeForce RTX 4060, 8192\n", "",
        )
        with patch("framework.system_check.shutil.which", return_value="nvidia-smi"), \
                patch("framework.system_check.subprocess.run", return_value=result) as run:
            gpu = detect_gpu_hardware()
        self.assertEqual(gpu, GPUDevice("nvidia", "NVIDIA GeForce RTX 4060", 8.0))
        self.assertEqual(select_llama_server_variant(gpu, vulkan_available=False), "cuda")
        run.assert_called_once()

    def test_detects_amd_from_video_controllers_and_selects_vulkan(self):
        result = CompletedProcess(
            ["powershell.exe"], 0,
            '{"Name":"Radeon RX 580 Series","AdapterCompatibility":"Advanced Micro Devices, Inc."}',
            "",
        )
        with patch("framework.system_check.shutil.which", return_value=None), \
                patch("framework.system_check.subprocess.run", return_value=result), \
                patch("framework.onboarding.read_gpu_memory_capacity_gb", return_value=8.0):
            gpu = detect_gpu_hardware()
        self.assertEqual(gpu.vendor, "amd")
        self.assertEqual(gpu.name, "Radeon RX 580 Series")
        self.assertEqual(gpu.vram_gb, 8.0)
        self.assertEqual(select_llama_server_variant(gpu, vulkan_available=True), "vulkan")
        self.assertEqual(select_llama_server_variant(gpu, vulkan_available=False), "cpu")

    def test_amd_vram_uses_selected_adapter_when_windows_reports_hybrid_graphics(self):
        result = CompletedProcess(
            ["powershell.exe"], 0,
            '[{"Name":"Intel UHD Graphics 630","AdapterCompatibility":"Intel Corporation"},'
            '{"Name":"Radeon RX 580 Series","AdapterCompatibility":"Advanced Micro Devices, Inc."}]',
            "",
        )
        with patch("framework.system_check.shutil.which", return_value=None), \
                patch("framework.system_check.subprocess.run", return_value=result), \
                patch("framework.onboarding.read_gpu_memory_capacity_gb", return_value=8.0) as read_capacity:
            gpu = detect_gpu_hardware()
        self.assertEqual(gpu, GPUDevice("amd", "Radeon RX 580 Series", 8.0))
        read_capacity.assert_called_once_with("Radeon RX 580 Series")

    def test_no_gpu_selects_cpu_even_when_vulkan_is_available(self):
        result = CompletedProcess(["powershell.exe"], 0, "", "")
        with patch("framework.system_check.shutil.which", return_value=None), \
                patch("framework.system_check.subprocess.run", return_value=result):
            gpu = detect_gpu_hardware()
        self.assertEqual(gpu, GPUDevice("none", None, None))
        self.assertEqual(select_llama_server_variant(gpu, vulkan_available=True), "cpu")

    def test_ambiguous_detection_uses_vulkan_when_available(self):
        result = CompletedProcess(["powershell.exe"], 1, "", "WMI unavailable")
        with patch("framework.system_check.shutil.which", return_value=None), \
                patch("framework.system_check.subprocess.run", return_value=result):
            gpu = detect_gpu_hardware()
        self.assertEqual(gpu.vendor, "unknown")
        self.assertEqual(select_llama_server_variant(gpu, vulkan_available=True), "vulkan")
        self.assertEqual(select_llama_server_variant(gpu, vulkan_available=False), "cpu")

    def test_backend_selection_is_persisted_and_logged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selection_path = _write_llama_runtime_selection(
                root, GPUDevice("amd", "Radeon RX 580 Series", None), "vulkan"
            )
            selection = _read_llama_runtime_selection(root)
            setup_log = (root / "logs" / "setup.log").read_text(encoding="utf-8")
        self.assertEqual(selection_path.name, "llama-runtime.json")
        self.assertEqual(selection["variant"], "vulkan")
        self.assertEqual(selection["gpu_vendor"], "amd")
        self.assertIn('"check": "llama_server_variant"', setup_log)
        self.assertIn("VULKAN", setup_log)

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
