import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from framework.tools.registry import (
    ToolRegistryError, discover_tool_registry, list_wsl_distros, load_tool_registry,
)


class ToolRegistryTests(unittest.TestCase):
    def test_loads_registered_tools_and_resolves_their_binaries(self):
        with patch.object(Path, "is_file", return_value=True):
            tools = load_tool_registry(
                platform="linux", binary_resolver=lambda path: path,
                required_file_resolver=lambda _path: True,
            )

        self.assertEqual(set(tools), {"nmap", "gobuster", "nikto", "hydra", "hydra_wp_login"})
        self.assertTrue(all(tool.execution_backend == "linux" for tool in tools.values()))
        self.assertEqual(tools["nmap"].risk_level, "recon")
        self.assertTrue(tools["nmap"].idempotent)
        self.assertFalse(tools["nmap"].requires_approval)
        self.assertEqual(tools["nmap"].output_parser, "parse_nmap_xml")
        self.assertEqual(
            tools["nmap"].argument_template,
            ["-sT", "-Pn", "-n", "-sV", "-oX", "-", "-p", "22,80,443,8080,31337", "{target}"],
        )
        self.assertEqual(tools["hydra"].risk_level, "exploitation")
        self.assertFalse(tools["hydra"].idempotent)
        self.assertTrue(tools["hydra"].requires_approval)
        wp_login = tools["hydra_wp_login"]
        self.assertEqual(wp_login.risk_level, "exploitation")
        self.assertFalse(wp_login.idempotent)
        self.assertTrue(wp_login.requires_approval)
        self.assertEqual(wp_login.timeout_seconds, 30)
        self.assertEqual(wp_login.argument_template[-2:], [
            "http-post-form",
            "/wp-login.php:log=^USER^&pwd=^PASS^&wp-submit=Log+In&redirect_to=%2Fwp-admin%2F&testcookie=1:F=ERROR",
        ])

    def test_rejects_a_malformed_registry_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.yaml"
            path.write_text(
                "tools:\n"
                "  - name: nmap\n"
                "    binary_path: nmap\n"
                "    argument_template: []\n"
                "    timeout_seconds: 0\n"
                "    idempotent: true\n"
                "    risk_level: recon\n"
                "    requires_approval: false\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ToolRegistryError, "invalid tool registry"):
                load_tool_registry(path, platform="linux", binary_resolver=lambda _name: sys.executable)

    def test_rejects_an_unknown_argument_template_placeholder(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.yaml"
            path.write_text(
                "tools:\n"
                "  - name: nmap\n"
                "    binary_path: nmap\n"
                "    argument_template: ['{shell}']\n"
                "    timeout_seconds: 30\n"
                "    idempotent: true\n"
                "    risk_level: recon\n"
                "    requires_approval: false\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ToolRegistryError, "invalid tool registry"):
                load_tool_registry(path, platform="linux", binary_resolver=lambda _name: sys.executable)

    def test_rejects_an_unavailable_binary_with_a_clear_error(self):
        with self.assertRaisesRegex(ToolRegistryError, "nmap.*not found"):
            load_tool_registry(platform="linux", binary_resolver=lambda _name: None)

    def test_discovery_keeps_available_tools_and_reports_each_missing_binary(self):
        def resolve(binary_path):
            return binary_path if binary_path == "/usr/bin/nmap" else None

        with patch.object(Path, "is_file", return_value=True):
            result = discover_tool_registry(platform="linux", binary_resolver=resolve)

        self.assertEqual(set(result.available), {"nmap"})
        self.assertEqual(set(result.unavailable), {"gobuster", "nikto", "hydra", "hydra_wp_login"})
        self.assertIn("not found", result.unavailable["gobuster"])

    def test_selects_and_validates_windows_wsl_invocation(self):
        tools = load_tool_registry(
            platform="windows",
            wsl_binary_resolver=lambda distro, path: path if distro == "kali-linux" else None,
            wsl_distro_resolver=lambda: ["Ubuntu", "kali-linux"],
            wsl_file_resolver=lambda _distro, _path: True,
        )

        self.assertEqual(tools["nmap"].binary_path, "/usr/bin/nmap")
        self.assertEqual(tools["nmap"].execution_backend, "wsl")
        self.assertEqual(tools["nmap"].execution_distro, "kali-linux")

    def test_rejects_missing_windows_wsl_binary(self):
        with self.assertRaisesRegex(ToolRegistryError, "WSL binary.*not found"):
            load_tool_registry(
                platform="windows",
                wsl_binary_resolver=lambda _distro, _path: None,
                wsl_distro_resolver=lambda: ["Ubuntu"],
            )

    def test_windows_discovery_falls_back_to_an_installed_wsl_distribution(self):
        checked = []

        def resolve(distro, binary_path):
            checked.append((distro, binary_path))
            return binary_path if distro == "Ubuntu" else None

        result = discover_tool_registry(
            platform="windows",
            wsl_distro_resolver=lambda: ["Ubuntu"],
            wsl_binary_resolver=resolve,
            wsl_file_resolver=lambda _distro, _path: True,
        )

        self.assertEqual(result.available["nmap"].execution_distro, "Ubuntu")
        self.assertEqual(result.available["nmap"].execution_backend, "wsl")
        self.assertFalse(result.unavailable)
        self.assertTrue(all(distro == "Ubuntu" for distro, _ in checked))

    def test_discovery_reports_missing_tool_prerequisite_without_hiding_other_tools(self):
        with patch.object(Path, "is_file", return_value=True):
            result = discover_tool_registry(
                platform="linux",
                binary_resolver=lambda path: path,
                required_file_resolver=lambda _path: False,
            )

        self.assertEqual(set(result.available), {"nmap", "nikto", "hydra", "hydra_wp_login"})
        self.assertIn("gobuster", result.unavailable)
        self.assertIn("/usr/share/dirb/wordlists/common.txt", result.unavailable["gobuster"])

    def test_wsl_discovery_checks_tool_prerequisites_per_distro(self):
        result = discover_tool_registry(
            platform="windows",
            wsl_distro_resolver=lambda: ["Ubuntu"],
            wsl_binary_resolver=lambda _distro, path: path,
            wsl_file_resolver=lambda _distro, path: path != "/usr/share/dirb/wordlists/common.txt",
        )

        self.assertNotIn("gobuster", result.available)
        self.assertIn("gobuster", result.unavailable)
        self.assertIn("readable WSL file", result.unavailable["gobuster"])
        self.assertIn("nikto", result.available)

    def test_lists_wsl_distros_from_utf16_output_and_prefers_kali(self):
        process_runner = lambda *_args, **_kwargs: subprocess.CompletedProcess(
            [], 0, "Ubuntu\r\nkali-linux\r\nDebian\r\n".encode("utf-16-le"), b"",
        )
        with patch(
            "framework.tools.registry.shutil.which", return_value="wsl.exe",
        ):
            distros = list_wsl_distros(process_runner=process_runner)

        self.assertEqual(distros, ["kali-linux", "Ubuntu", "Debian"])


if __name__ == "__main__":
    unittest.main()
