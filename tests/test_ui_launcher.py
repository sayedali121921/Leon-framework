import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from framework.interface.connection import APIConnection
from framework.system_check import SystemCheckResult
from ui.launcher import SetupBridge, main


class UILauncherTests(unittest.TestCase):
    def test_desktop_gui_rejects_remote_backend(self):
        fake_webview = SimpleNamespace()
        with patch("ui.launcher.load_connection", return_value=APIConnection("http://192.0.2.20:8000", "secret")), \
                patch.dict("sys.modules", {"webview": fake_webview}):
            with self.assertRaisesRegex(RuntimeError, "must connect to a backend on this computer"):
                main()

    def test_source_run_skips_system_check_entirely(self):
        with tempfile.TemporaryDirectory() as directory:
            bridge = SetupBridge(APIConnection("http://127.0.0.1:8000", "token"), False, Path(directory))
            with patch("ui.launcher.run_system_check") as check:
                result = bridge.get_client_config()
            check.assert_not_called()
            self.assertNotIn("show_setup", result)

    def test_packaged_run_shows_setup_until_completion(self):
        report = SimpleNamespace(
            checks=(SimpleNamespace(key="llama_server", status="fail"),),
            continue_enabled=False,
            as_dict=lambda: {"checks": [{"key": "llama_server", "status": "fail"}], "continue_enabled": False},
        )
        with tempfile.TemporaryDirectory() as directory:
            bridge = SetupBridge(APIConnection("http://127.0.0.1:8000", "token"), True, Path(directory))
            with patch("ui.launcher.run_system_check", return_value=report):
                result = bridge.get_client_config()
            self.assertTrue(result["show_setup"])

    def test_check_progress_is_sent_to_the_visible_setup_screen(self):
        window = SimpleNamespace(evaluate_js=Mock())
        with tempfile.TemporaryDirectory() as directory:
            bridge = SetupBridge(APIConnection("http://127.0.0.1:8000", "token"), True, Path(directory))
            bridge.attach_window(window)
            bridge._check_progress(SystemCheckResult("cpu", "CPU instruction support", "checking", "Checking…"))
        script = window.evaluate_js.call_args.args[0]
        self.assertIn("window.setupCheckUpdate", script)
        self.assertIn('"key": "cpu"', script)
        self.assertIn('"status": "checking"', script)

    def test_start_runtime_regenerates_stale_swap_config_before_launch(self):
        import yaml

        config_dir = Path(__file__).parents[1] / "framework" / "config"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary_dir = root / "bin"
            config_path = root / "config" / "llama-swap.yaml"
            binary_dir.mkdir(parents=True)
            config_path.parent.mkdir(parents=True)
            (binary_dir / "llama-swap.exe").touch()
            (binary_dir / "llama-server.exe").touch()
            (root / "config" / "llama-runtime.json").write_text(
                json.dumps({"variant": "vulkan"}), encoding="utf-8"
            )
            config_path.write_text("models: {stale: {cmd: stale}}\n", encoding="utf-8")
            process = Mock()
            process.poll.return_value = None

            def launch(command, **_kwargs):
                self.assertEqual(command[0], str(binary_dir / "llama-swap.exe"))
                generated = yaml.safe_load(config_path.read_text(encoding="utf-8"))
                groups = generated["routing"]["router"]["settings"]["groups"]
                self.assertEqual(set(groups), {"models"})
                self.assertTrue(groups["models"]["swap"])
                self.assertTrue(groups["models"]["exclusive"])
                return process

            response = MagicMock()
            response.__enter__.return_value.status = 200
            with patch.dict("os.environ", {"CYBER_AGENT_CONFIG_DIR": str(config_dir)}), \
                    patch("ui.launcher.subprocess.Popen", side_effect=launch) as popen, \
                    patch("ui.launcher.urlopen", return_value=response):
                bridge = SetupBridge(APIConnection("http://127.0.0.1:8000", "token"), False, root)
                bridge.start_runtime()

            popen.assert_called_once()
            self.assertTrue(config_path.read_text(encoding="utf-8").startswith(
                "# Project Leon llama.cpp backend: vulkan\n"
            ))

    def test_start_runtime_rechecks_health_for_an_existing_process(self):
        process = Mock()
        process.poll.return_value = None
        response = MagicMock()
        response.__enter__.return_value.status = 200
        with tempfile.TemporaryDirectory() as directory, \
                patch("ui.launcher.urlopen", return_value=response) as urlopen:
            bridge = SetupBridge(APIConnection("http://127.0.0.1:8000", "token"), False, Path(directory))
            bridge.swap_process = process
            bridge.swap_api_url = "http://127.0.0.1:8080"
            bridge.runtime_error = "llama-swap did not become ready"

            bridge.start_runtime()

            urlopen.assert_called_once()
            self.assertIsNone(bridge.runtime_error)

    def test_shell_uses_shared_backend_page_and_bridge(self):
        class Event:
            def __iadd__(self, handler):
                self.handler = handler
                return self

        fake_window = SimpleNamespace(events=SimpleNamespace(closed=Event()))
        fake_webview = SimpleNamespace(create_window=Mock(return_value=fake_window), start=Mock(return_value=0))
        with patch("ui.launcher.load_connection", return_value=APIConnection("http://127.0.0.1:8000", "secret")), \
                patch("ui.launcher._health", return_value=True), \
                patch("sys.frozen", False, create=True), \
                patch.dict("sys.modules", {"webview": fake_webview}):
            self.assertEqual(main(), 0)
        args, kwargs = fake_webview.create_window.call_args
        self.assertEqual(args[1], "http://127.0.0.1:8000/")
        self.assertEqual(kwargs["min_size"], (360, 480))
        self.assertIsInstance(kwargs["js_api"], SetupBridge)
        fake_webview.start.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
