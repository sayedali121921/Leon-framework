import base64
import json
import subprocess
import unittest
from unittest.mock import Mock, patch

from framework.tools.linux_sandbox import LinuxSandboxError, LinuxSandboxRunner


class LinuxSandboxRunnerTests(unittest.TestCase):
    @staticmethod
    def response(*, output_limited=False):
        return {
            "returncode": 7,
            "stdout_b64": base64.b64encode(b"partial output").decode("ascii"),
            "stderr_b64": base64.b64encode(b"tool warning").decode("ascii"),
            "timed_out": False,
            "output_limited": output_limited,
        }

    def test_invokes_root_helper_without_a_shell_and_decodes_result(self):
        process_runner = Mock(return_value=subprocess.CompletedProcess(
            [], 0, json.dumps(self.response()), "",
        ))
        runner = LinuxSandboxRunner(process_runner=process_runner)

        with patch("framework.tools.linux_sandbox.shutil.which", return_value="/usr/bin/sudo"):
            result = runner.run_tool(
                task_id="linux-task",
                tool_name="nmap",
                arguments=["-sT", "192.0.2.10"],
                timeout_seconds=20,
                allowed_cidrs=["192.0.2.0/24"],
                binary_path="/usr/bin/nmap",
            )

        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout, "partial output")
        self.assertEqual(result.stderr, "tool warning")
        call = process_runner.call_args
        self.assertEqual(call.args[0], [
            "sudo", "-n", "--", "/usr/local/libexec/leon-framework-sandbox-runner",
        ])
        self.assertFalse(call.kwargs["shell"])
        payload = json.loads(call.kwargs["input"])
        self.assertEqual(payload["binary_path"], "/usr/bin/nmap")
        self.assertEqual(payload["allowed_cidrs"], ["192.0.2.0/24"])

    def test_propagates_output_limit(self):
        process_runner = Mock(return_value=subprocess.CompletedProcess(
            [], 0, json.dumps(self.response(output_limited=True)), "",
        ))
        runner = LinuxSandboxRunner(process_runner=process_runner)
        with patch("framework.tools.linux_sandbox.shutil.which", return_value="/usr/bin/sudo"):
            result = runner.run_tool(
                task_id="linux-output-limit",
                tool_name="nmap",
                arguments=["--version"],
                timeout_seconds=20,
                allowed_cidrs=[],
                binary_path="/usr/bin/nmap",
            )
        self.assertTrue(result.output_limited)

    def test_missing_noninteractive_privilege_is_reported_as_setup_error(self):
        runner = LinuxSandboxRunner(process_runner=Mock(return_value=subprocess.CompletedProcess(
            [], 1, "", "sudo: a password is required",
        )))
        with patch("framework.tools.linux_sandbox.shutil.which", return_value="/usr/bin/sudo"):
            with self.assertRaisesRegex(LinuxSandboxError, "guided sandbox setup"):
                runner.run_tool(
                    task_id="linux-no-sudo",
                    tool_name="nmap",
                    arguments=["--version"],
                    timeout_seconds=20,
                    allowed_cidrs=[],
                    binary_path="/usr/bin/nmap",
                )

    def test_rejects_wsl_distro_selection_and_missing_sudo_without_starting(self):
        process_runner = Mock()
        runner = LinuxSandboxRunner(process_runner=process_runner)
        with self.assertRaisesRegex(ValueError, "cannot be selected"):
            runner.run_tool(
                task_id="linux-no-distro",
                tool_name="nmap",
                arguments=["--version"],
                timeout_seconds=20,
                allowed_cidrs=[],
                binary_path="/usr/bin/nmap",
                distro="kali-linux",
            )
        with patch("framework.tools.linux_sandbox.shutil.which", return_value=None):
            with self.assertRaisesRegex(LinuxSandboxError, "sudo executable"):
                runner.run_tool(
                    task_id="linux-no-sudo-bin",
                    tool_name="nmap",
                    arguments=["--version"],
                    timeout_seconds=20,
                    allowed_cidrs=[],
                    binary_path="/usr/bin/nmap",
                )
        process_runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
