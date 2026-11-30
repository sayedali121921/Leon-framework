import unittest
import struct
import tempfile
from pathlib import Path
from unittest.mock import patch

from framework.adapters import PythonFallbackSandbox
from framework.tools import ToolAccessDenied, ToolDispatcher
from framework.tools.parsers import ParseError, _load_native_parser_extension, parse_pcap
from framework.tools.parser_worker import _resolve_approved_input_file


_cyber_core = _load_native_parser_extension()


NMAP_XML = """<nmaprun><host><status state=\"up\"/><address addr=\"10.0.0.7\"/>\
<ports><port protocol=\"tcp\" portid=\"443\"><state state=\"open\"/>\
<service name=\"https\"/></port></ports></host></nmaprun>"""


class ToolDispatcherTests(unittest.TestCase):
    def test_runs_allowed_parser_in_sandbox_child(self) -> None:
        result = ToolDispatcher(PythonFallbackSandbox()).invoke("parse_nmap", {"xml": NMAP_XML}, ["parse_nmap"])
        self.assertEqual(result["hosts"][0]["ports"][0]["service"], "https")

    def test_blocks_ungranted_capability(self) -> None:
        with self.assertRaises(ToolAccessDenied):
            ToolDispatcher(PythonFallbackSandbox()).invoke("parse_nmap", {"xml": NMAP_XML}, [])

    def test_rejects_worker_argv_outside_configured_binary_and_flag_allowlist(self) -> None:
        class CountingSandbox:
            calls = 0

            def execute(self, cmd, timeout=10, max_mem_mb=256, input_data=None):
                self.calls += 1
                return "{}"

        sandbox = CountingSandbox()
        dispatcher = ToolDispatcher(sandbox, command_allowlist={
            "parse_nmap": {
                "binary": "python",
                "argv_template": ["-m", "unapproved.module", "--tool", "{tool}"],
                "payload_fields": ["xml"],
            },
        })
        with self.assertRaises(ToolAccessDenied):
            dispatcher.invoke("parse_nmap", {"xml": NMAP_XML}, ["parse_nmap"])
        self.assertEqual(sandbox.calls, 0)

    def test_rejects_parser_output_that_fails_deterministic_verification(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid result shape"):
            ToolDispatcher._verify_parser_result("parse_pcap", {"packet_count": -1, "captured_bytes": 3})

    def test_file_tool_paths_must_stay_under_the_configured_input_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "inputs"
            root.mkdir()
            (root / "events.log").write_text("ERROR example\n", encoding="utf-8")
            dispatcher = ToolDispatcher(PythonFallbackSandbox(), root)
            self.assertEqual(
                dispatcher._validate_and_resolve_tool_input_path({"path": "events.log"}),
                (root / "events.log").resolve(),
            )
            for path in (str(root / "events.log"), "../events.log", "missing.log"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    dispatcher._validate_and_resolve_tool_input_path({"path": path})
            with self.assertRaises(ValueError):
                _resolve_approved_input_file("../events.log", root)

    def test_dispatches_relative_log_file_from_approved_input_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "inputs"
            root.mkdir()
            (root / "events.log").write_text("ERROR failed login\nINFO startup\n", encoding="utf-8")
            result = ToolDispatcher(PythonFallbackSandbox(), root).invoke(
                "parse_log", {"path": "events.log"}, ["parse_log"]
            )
        self.assertEqual(result["line_count"], 2)
        self.assertEqual(result["levels"]["ERROR"], 1)

    def test_streaming_pcap_fallback_counts_packet_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.pcap"
            capture.write_bytes(
                b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 0, 0, 3, 3) + b"abc"
            )
            with patch("framework.tools.parsers._load_native_parser_extension", return_value=None):
                result = parse_pcap(capture)
        self.assertEqual(result["parser"], "python")
        self.assertEqual(result["packet_count"], 1)
        self.assertEqual(result["captured_bytes"], 3)

    def test_pcap_fallback_rejects_truncated_payload_and_invalid_lengths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            truncated = root / "truncated.pcap"
            truncated.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 0, 0, 3, 3) + b"ab")
            with patch("framework.tools.parsers._load_native_parser_extension", return_value=None):
                with self.assertRaisesRegex(ParseError, "truncated"):
                    parse_pcap(truncated)
            invalid = root / "invalid.pcap"
            invalid.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 0, 0, 3, 2) + b"abc")
            with patch("framework.tools.parsers._load_native_parser_extension", return_value=None):
                with self.assertRaisesRegex(ParseError, "captured length"):
                    parse_pcap(invalid)

    @unittest.skipUnless(_cyber_core is not None, "optional native extension is unavailable")
    def test_native_pcap_parser_rejects_truncated_payload_and_invalid_lengths(self) -> None:
        cyber_core = _cyber_core
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            valid = root / "valid.pcap"
            valid.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 0, 0, 3, 3) + b"abc")
            self.assertEqual(cyber_core.parse_pcap(str(valid))["packet_count"], 1)
            truncated = root / "truncated.pcap"
            truncated.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 0, 0, 3, 3) + b"ab")
            with self.assertRaisesRegex(RuntimeError, "truncated"):
                cyber_core.parse_pcap(str(truncated))
            invalid = root / "invalid.pcap"
            invalid.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 0, 0, 3, 2) + b"abc")
            with self.assertRaisesRegex(RuntimeError, "captured length"):
                cyber_core.parse_pcap(str(invalid))


if __name__ == "__main__":
    unittest.main()
