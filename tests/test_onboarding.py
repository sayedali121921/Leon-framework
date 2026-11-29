import tempfile
import unittest
from pathlib import Path

from framework.config import load_config
from framework.onboarding import MODEL_PRESETS, choose_tier, render_profile, write_profile


class OnboardingTests(unittest.TestCase):
    def test_hardware_tier_selection_uses_vram_thresholds(self) -> None:
        self.assertEqual(choose_tier(0), 6)
        self.assertEqual(choose_tier(5.9), 6)
        self.assertEqual(choose_tier(8), 8)
        self.assertEqual(choose_tier(15.9), 8)
        self.assertEqual(choose_tier(16), 16)

    def test_profiles_define_models_and_role_sized_contexts(self) -> None:
        for tier, preset in MODEL_PRESETS.items():
            with self.subTest(tier=tier):
                profile = render_profile(tier)
                self.assertIn(f"# Automatically generated for the {tier} GB VRAM tier.", profile)
                self.assertIn("orchestrator: 4096", profile)
                self.assertIn("reasoner:", profile)
                self.assertEqual(set(preset["models"]), set(preset["contexts"]))

    def test_generated_external_profile_merges_with_packaged_base(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            profile_path = write_profile(temporary, 6)
            config = load_config(temporary, "local")

        self.assertEqual(profile_path.name, "local.yaml")
        self.assertEqual(config.models["orchestrator"], MODEL_PRESETS[6]["models"]["orchestrator"])
        self.assertEqual(config.model_contexts["orchestrator"], 4096)
        self.assertIn("recon", config.agents)
        self.assertTrue(config.data_dir.is_absolute())

    def test_rejects_unsupported_tier(self) -> None:
        with self.assertRaises(ValueError):
            render_profile(12)


if __name__ == "__main__":
    unittest.main()
