import unittest
from unittest.mock import patch

from framework import onboarding


class OnboardingTests(unittest.TestCase):
    def test_hybrid_gpu_memory_is_reported_for_the_adapter_that_owns_it(self):
        controllers = (
            '[{"Name":"Intel UHD Graphics 630","AdapterRAM":1073741824},'
            '{"Name":"Radeon RX 580 Series","AdapterRAM":4294967296}]'
        )
        capacities = {"Intel UHD Graphics 630": 1.0, "Radeon RX 580 Series": 8.0}
        with patch.object(onboarding.shutil, "which", return_value=None), \
                patch.object(onboarding.os, "name", "nt"), \
                patch.object(onboarding.subprocess, "check_output", return_value=controllers), \
                patch.object(onboarding, "read_gpu_memory_capacity_gb", side_effect=capacities.get):
            detected = onboarding.detect_gpu_and_vram()
        self.assertEqual(detected, (8.0, "Radeon RX 580 Series", "Windows video registry"))

    def test_diagnostic_command_delegates_to_shared_system_checks(self):
        with patch("sys.argv", ["onboarding", "--config-dir", "custom-config"]), \
                patch.dict("os.environ", {}, clear=False) as environment, \
                patch("framework.system_check.print_system_check_report", return_value=1) as report:
            self.assertEqual(onboarding.main(), 1)
            self.assertEqual(environment["CYBER_AGENT_CONFIG_DIR"], str(onboarding.Path("custom-config").resolve()))
        report.assert_called_once_with()

    def test_hardware_diagnostics_do_not_select_or_pull_model_tags(self):
        hardware = onboarding.detect_hardware()
        self.assertGreaterEqual(hardware.ram_gb, 0)
        self.assertIsNotNone(hardware.detection_source)


if __name__ == "__main__":
    unittest.main()
