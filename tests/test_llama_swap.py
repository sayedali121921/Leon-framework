import tempfile
import unittest
from pathlib import Path

from framework.config import load_config
from framework.llama_swap import render_swap_config


class LlamaSwapConfigTests(unittest.TestCase):
    def test_local_roster_generates_context_gpu_and_group_settings(self):
        config = load_config(Path(__file__).parents[1] / "framework" / "config")
        rendered = render_swap_config(config, r"C:\Local App\bin\llama-server.exe")
        models = rendered["models"]
        groups = rendered["routing"]["router"]["settings"]["groups"]

        self.assertIn("--model \"C:/Users/user/models/Qwen3-1.7B-Q4_K_M.gguf\"", models["leon-qwen3-1.7b"]["cmd"])
        self.assertIn("-c 8192 -ngl 99", models["leon-whiterabbitneo-7b"]["cmd"])
        self.assertEqual(models["leon-qwen3-1.7b"]["ttl"], 0)
        self.assertEqual(groups["core"]["members"], ["leon-qwen3-1.7b"])
        self.assertFalse(groups["core"]["swap"])
        self.assertTrue(groups["core"]["persistent"])
        self.assertTrue(groups["heavy"]["swap"])
        self.assertFalse(groups["heavy"]["exclusive"])
        self.assertIn("leon-qwen3-4b-thinking", groups["heavy"]["members"])

    def test_config_refuses_missing_local_model_file(self):
        config = load_config(Path(__file__).parents[1] / "framework" / "config")
        with tempfile.TemporaryDirectory() as directory:
            config.model_paths["orchestrator"] = Path(directory) / "missing.gguf"
            with self.assertRaisesRegex(ValueError, "does not exist"):
                render_swap_config(config, "llama-server")


if __name__ == "__main__":
    unittest.main()
