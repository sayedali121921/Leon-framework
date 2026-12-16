import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from framework.config import load_config
from framework.llama_swap import render_swap_config, write_swap_config


class LlamaSwapConfigTests(unittest.TestCase):
    def test_local_roster_uses_single_model_residency_on_small_hosts(self):
        with patch.dict("os.environ", {"CYBER_AGENT_MODELS_DIR": "/var/lib/project-leon/models"}):
            config = load_config(Path(__file__).parents[1] / "framework" / "config")
        rendered = render_swap_config(config, "/usr/local/bin/llama-server", total_ram_gb=16)
        models = rendered["models"]
        groups = rendered["routing"]["router"]["settings"]["groups"]

        self.assertIn("\"/usr/local/bin/llama-server\" --model \"/var/lib/project-leon/models/Qwen3-1.7B-Q4_K_M.gguf\"", models["leon-qwen3-1.7b"]["cmd"])
        self.assertIn("-c 8192 -ngl 99", models["leon-whiterabbitneo-7b"]["cmd"])
        self.assertIn("--reasoning-budget 64", models["leon-whiterabbitneo-7b"]["cmd"])
        self.assertIn("--reasoning-budget 64", models["leon-qwen3-4b-thinking"]["cmd"])
        self.assertTrue(all(model["ttl"] == 600 for model in models.values()))
        self.assertEqual(set(groups), {"models"})
        self.assertTrue(groups["models"]["swap"])
        self.assertTrue(groups["models"]["exclusive"])
        self.assertNotIn("persistent", groups["models"])
        self.assertEqual(set(groups["models"]["members"]), set(models))

    def test_high_host_ram_does_not_assume_gpu_memory_capacity(self):
        config = load_config(Path(__file__).parents[1] / "framework" / "config")
        rendered = render_swap_config(config, "llama-server", total_ram_gb=32)
        groups = rendered["routing"]["router"]["settings"]["groups"]

        self.assertEqual(set(groups), {"models"})
        self.assertTrue(groups["models"]["exclusive"])
        self.assertTrue(groups["models"]["swap"])
        self.assertEqual(set(groups["models"]["members"]), set(rendered["models"]))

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
