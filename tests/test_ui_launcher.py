import sys
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ui.launcher import main


class UILauncherTests(unittest.TestCase):
    def test_starts_streamlit_with_loopback_binding(self) -> None:
        cli = types.ModuleType("streamlit.web.cli")
        cli.main = Mock(return_value=0)
        web = types.ModuleType("streamlit.web")
        web.__path__ = []
        web.cli = cli
        streamlit = types.ModuleType("streamlit")
        streamlit.__path__ = []
        with patch.dict(sys.modules, {"streamlit": streamlit, "streamlit.web": web, "streamlit.web.cli": cli}):
            with patch.object(sys, "argv", ["cyber-agent-ui"]):
                self.assertEqual(main(), 0)
                self.assertEqual(sys.argv[1:3], ["run", str((Path(__file__).parents[1] / "ui" / "app.py").resolve())])
                self.assertIn("--server.address=127.0.0.1", sys.argv)
        cli.main.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
