import unittest

from framework.adapters import PythonFallbackSandbox
from framework.tools import ToolAccessDenied, ToolDispatcher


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


if __name__ == "__main__":
    unittest.main()

