import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from framework.config import load_config
from framework.llama_swap import render_swap_config, write_swap_config


class LlamaSwapConfigTests(unittest.TestCase):
    def test_local_roster_generates_context_gpu_and_group_settings(self):
        with patch.dict("os.environ", {"CYBER_AGENT_MODELS_DIR": "/var/lib/project-leon/models"}):
            config = load_config(Path(__file__).parents[1] / "framework" / "config")
        rendered = render_swap_config(config, "/usr/local/bin/llama-server", total_ram_gb=16)
        models = rendered["models"]
        groups = rendered["routing"]["router"]["settings"]["groups"]

        self.assertIn("\"/usr/local/bin/llama-server\" --model \"/var/lib/project-leon/models/Qwen3-1.7B-Q4_K_M.gguf\"", models["leon-qwen3-1.7b"]["cmd"])
        self.assertIn("-c 8192 -ngl 99", models["leon-whiterabbitneo-7b"]["cmd"])
        self.assertIn("--reasoning-budget 64", models["leon-qwen3-4b-thinking"]["cmd"])
        self.assertEqual(models["leon-qwen3-1.7b"]["ttl"], 600)
        self.assertEqual(
            groups["core"]["members"],
            ["leon-qwen3-4b-instruct"],
        )
        self.assertFalse(groups["core"]["swap"])
        self.assertTrue(groups["core"]["persistent"])
        self.assertTrue(groups["heavy"]["swap"])
        self.assertFalse(groups["heavy"]["exclusive"])
        self.assertIn("leon-qwen3-1.7b", groups["heavy"]["members"])
        self.assertIn("leon-qwen3-4b-thinking", groups["heavy"]["members"])

    def test_high_memory_profile_keeps_cleaner_resident(self):
        config = load_config(Path(__file__).parents[1] / "framework" / "config")
        rendered = render_swap_config(config, "llama-server", total_ram_gb=32)
        groups = rendered["routing"]["router"]["settings"]["groups"]

        self.assertIn("leon-qwen3-1.7b", groups["core"]["members"])
        self.assertEqual(rendered["models"]["leon-qwen3-1.7b"]["ttl"], 0)
        self.assertNotIn("leon-qwen3-1.7b", groups["heavy"]["members"])

    def test_config_can_be_generated_before_models_are_downloaded(self):
        config = load_config(Path(__file__).parents[1] / "framework" / "config")
        with tempfile.TemporaryDirectory() as directory:
            config.model_paths["cleaner"] = Path(directory) / "missing.gguf"
            rendered = render_swap_config(config, "llama-server")
        cleaner_model = config.models["cleaner"]
        self.assertIn("missing.gguf", rendered["models"][cleaner_model]["cmd"])

    def test_generated_config_records_selected_runtime_backend(self):
        config = load_config(Path(__file__).parents[1] / "framework" / "config")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "llama-swap.yaml"
            write_swap_config(config, "llama-server", destination, runtime_backend="vulkan")
            content = destination.read_text(encoding="utf-8")
        self.assertTrue(content.startswith("# Project Leon llama.cpp backend: vulkan\n"))

    def test_generated_config_rejects_unknown_runtime_backend(self):
        config = load_config(Path(__file__).parents[1] / "framework" / "config")
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "unsupported llama.cpp runtime backend"):
                write_swap_config(config, "llama-server", Path(directory) / "llama-swap.yaml", runtime_backend="rocm")


if __name__ == "__main__":
    unittest.main()
