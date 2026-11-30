import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from framework.tools.scope import TargetScopeError, load_target_scope


class TargetScopeConfigTests(unittest.TestCase):
    def test_loads_configured_cidrs_from_yaml(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scope.yaml"
            path.write_text("allowed_cidrs:\n  - 192.168.56.0/24\n", encoding="utf-8")

            scope = load_target_scope(path)

        scope.validate_target("192.168.56.10")
        with self.assertRaisesRegex(TargetScopeError, "outside"):
            scope.validate_target("192.168.57.10")

    def test_rejects_malformed_configured_cidr(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scope.yaml"
            path.write_text("allowed_cidrs:\n  - 192.168.56.999/24\n", encoding="utf-8")

            with self.assertRaisesRegex(TargetScopeError, "invalid target-scope config"):
                load_target_scope(path)

    def test_empty_default_scope_is_fail_closed(self):
        scope = load_target_scope()

        with self.assertRaisesRegex(TargetScopeError, "no target CIDRs"):
            scope.validate_target("127.0.0.1")

    def test_environment_path_loads_machine_specific_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scope.yaml"
            path.write_text("allowed_cidrs:\n  - 192.0.2.10/32\n", encoding="utf-8")
            with patch.dict("os.environ", {"CYBER_AGENT_TARGET_SCOPE_FILE": str(path)}):
                scope = load_target_scope()

        scope.validate_target("192.0.2.10")
        with self.assertRaisesRegex(TargetScopeError, "outside"):
            scope.validate_target("192.168.56.105")


if __name__ == "__main__":
    unittest.main()
