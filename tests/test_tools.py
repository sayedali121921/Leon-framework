import unittest
import struct
import tempfile
from pathlib import Path

from framework.adapters import PythonFallbackSandbox
from framework.tools import ToolAccessDenied, ToolDispatcher
from framework.tools.parsers import parse_pcap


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

    def test_streaming_pcap_fallback_counts_packet_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.pcap"
            capture.write_bytes(
                b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 0, 0, 3, 3) + b"abc"
            )
            result = parse_pcap(capture)
        self.assertEqual(result["parser"], "python")
        self.assertEqual(result["packet_count"], 1)
        self.assertEqual(result["captured_bytes"], 3)


if __name__ == "__main__":
    unittest.main()
