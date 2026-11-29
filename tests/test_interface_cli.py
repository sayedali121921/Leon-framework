import unittest

from click.testing import CliRunner

from framework.interface.cli import agentctl


class InterfaceCliTests(unittest.TestCase):
    def test_run_requires_safe_nonempty_target_before_connecting(self):
        runner = CliRunner()
        missing = runner.invoke(agentctl, ["run", "--task", "inspect", "--target", "*"])
        empty = runner.invoke(agentctl, ["run", "--task", "inspect", "--target", " "])
        self.assertNotEqual(missing.exit_code, 0)
        self.assertNotEqual(empty.exit_code, 0)
        self.assertIn("unrestricted", missing.output)
        self.assertIn("target or scope is required", empty.output)

    def test_task_description_is_required_and_never_sent_blank(self):
        result = CliRunner().invoke(agentctl, ["run", "--task", " ", "--target", "lab.local"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("task description cannot be empty", result.output)


if __name__ == "__main__":
    unittest.main()
