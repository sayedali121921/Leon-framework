import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from framework.cli import main


class CliConfigTests(unittest.TestCase):
    def test_rag_refresh_and_rollback_load_the_requested_config_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            config_dir = Path(directory) / "custom-config"
            config = SimpleNamespace(
                rag_sources={"catalog": SimpleNamespace(path=Path(directory) / "store", collection="catalog")},
                data_dir=Path(directory),
            )
            commands = [
                ["refresh-rag", "--config-dir", str(config_dir), "--source", "catalog", "--file", "input.jsonl", "--version", "v1"],
                ["rollback-rag", "--config-dir", str(config_dir), "--source", "catalog", "--version", "v1"],
            ]
            with patch("framework.cli.load_config", return_value=config) as load_config, \
                    patch("framework.rag_refresh.refresh_chroma_snapshot", return_value={}), \
                    patch("framework.rag_refresh.rollback_chroma_snapshot", return_value={}), \
                    patch("framework.cli.EventLogger"):
                for arguments in commands:
                    with patch("sys.argv", ["cyber-agent", *arguments]):
                        main()

        self.assertEqual([call.args[0] for call in load_config.call_args_list], [config_dir, config_dir])


if __name__ == "__main__":
    unittest.main()
