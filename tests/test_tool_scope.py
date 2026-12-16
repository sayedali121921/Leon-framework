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

    def test_empty_scope_is_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scope.yaml"
            path.write_text("allowed_cidrs: []\n", encoding="utf-8")
            scope = load_target_scope(path)

        with self.assertRaisesRegex(TargetScopeError, "no target CIDRs"):
            scope.validate_target("127.0.0.1")

    def test_scope_source_precedence_environment_then_local_then_placeholder(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            local_dir = root / "working"
            local_dir.mkdir()
            env_path = root / "environment.yaml"
            local_path = local_dir / "scope.local.yaml"
            env_path.write_text("allowed_cidrs:\n  - 192.0.2.10/32\n", encoding="utf-8")
            local_path.write_text("allowed_cidrs:\n  - 192.168.57.0/24\n", encoding="utf-8")

            with patch("framework.tools.scope.Path.cwd", return_value=local_dir):
                with patch.dict("os.environ", {"CYBER_AGENT_SCOPE_FILE": str(env_path)}):
                    self.assertEqual(load_target_scope().allowed_cidrs, ["192.0.2.10/32"])
                with patch.dict("os.environ", {}, clear=True):
                    self.assertEqual(load_target_scope().allowed_cidrs, ["192.168.57.0/24"])

            with patch("framework.tools.scope.Path.cwd", return_value=root):
                with patch.dict("os.environ", {}, clear=True):
                    placeholder = load_target_scope()
            self.assertEqual(placeholder.allowed_cidrs, [])

    def test_packaged_scope_placeholder_contains_no_targets(self):
        from framework.tools.scope import DEFAULT_TARGET_SCOPE_PATH

        self.assertEqual(load_target_scope(DEFAULT_TARGET_SCOPE_PATH).allowed_cidrs, [])

if __name__ == "__main__":
    unittest.main()
