import sys
import tempfile
import unittest
from pathlib import Path

from framework.tools.registry import ToolRegistryError, load_tool_registry


class ToolRegistryTests(unittest.TestCase):
    def test_loads_registered_tools_and_resolves_their_binaries(self):
        tools = load_tool_registry(binary_resolver=lambda _name: sys.executable)

        self.assertEqual(set(tools), {"nmap", "gobuster", "nikto", "hydra"})
        self.assertTrue(all(Path(tool.binary_path).is_file() for tool in tools.values()))
        self.assertEqual(tools["nmap"].risk_level, "recon")
        self.assertTrue(tools["nmap"].idempotent)
        self.assertFalse(tools["nmap"].requires_approval)
        self.assertEqual(tools["nmap"].output_parser, "parse_nmap_xml")
        self.assertEqual(tools["hydra"].risk_level, "exploitation")
        self.assertFalse(tools["hydra"].idempotent)
        self.assertTrue(tools["hydra"].requires_approval)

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
                load_tool_registry(path, binary_resolver=lambda _name: sys.executable)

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
                load_tool_registry(path, binary_resolver=lambda _name: sys.executable)

    def test_rejects_an_unavailable_binary_with_a_clear_error(self):
        with self.assertRaisesRegex(ToolRegistryError, "nmap.*not found"):
            load_tool_registry(binary_resolver=lambda _name: None)


if __name__ == "__main__":
    unittest.main()
