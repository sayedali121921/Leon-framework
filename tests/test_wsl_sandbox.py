import base64
import json
import os
import subprocess
import unittest
import uuid
from unittest.mock import Mock, patch

from framework.tools.wsl_sandbox import WSLSandboxError, WSLSandboxRunner


class WSLSandboxRunnerTests(unittest.TestCase):
    def test_sends_scope_and_task_metadata_and_decodes_tool_output(self):
        response = {
            "returncode": 7,
            "stdout_b64": base64.b64encode(b"tool output").decode("ascii"),
            "stderr_b64": base64.b64encode(b"tool warning").decode("ascii"),
            "timed_out": False,
        }
        process_runner = Mock(return_value=subprocess.CompletedProcess(
            ["wsl.exe"], 0, json.dumps(response), "",
        ))
        runner = WSLSandboxRunner(wsl_executable="wsl-test", process_runner=process_runner)

        with patch("framework.tools.wsl_sandbox.shutil.which", return_value="wsl-test"):
            completed = runner.run_tool(
                task_id="task-23",
                tool_name="nmap",
                arguments=["-oX", "-", "192.168.56.10"],
                timeout_seconds=30,
                allowed_cidrs=["192.168.56.0/24"],
            )

        self.assertEqual(completed.returncode, 7)
        self.assertEqual(completed.stdout, "tool output")
        self.assertEqual(completed.stderr, "tool warning")
        call = process_runner.call_args
        self.assertEqual(call.args[0], [
            "wsl-test", "-d", "kali-linux", "-u", "root", "--",
            "/usr/bin/python3", "-I", "/usr/local/libexec/leon-framework-sandbox-runner",
        ])
        payload = json.loads(call.kwargs["input"])
        self.assertEqual(payload["allowed_cidrs"], ["192.168.56.0/24"])
        self.assertEqual(payload["task_id"], "task-23")
        self.assertFalse(call.kwargs["shell"])

    def test_reports_timeout_from_the_sandbox_helper(self):
        response = {
            "returncode": -9,
            "stdout_b64": base64.b64encode(b"partial").decode("ascii"),
            "stderr_b64": "",
            "timed_out": True,
        }
        runner = WSLSandboxRunner(
            process_runner=Mock(return_value=subprocess.CompletedProcess([], 0, json.dumps(response), "")),
        )
        with patch("framework.tools.wsl_sandbox.shutil.which", return_value="wsl.exe"):
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                runner.run_tool(
                    task_id="task-timeout",
                    tool_name="nmap",
                    arguments=["127.0.0.1"],
                    timeout_seconds=2,
                    allowed_cidrs=[],
                )
        self.assertEqual(caught.exception.output, "partial")

    def test_reports_missing_wsl_helper_failure(self):
        runner = WSLSandboxRunner(process_runner=Mock(return_value=subprocess.CompletedProcess(
            [], 1, "", "sandbox account is missing",
        )))
        with patch("framework.tools.wsl_sandbox.shutil.which", return_value="wsl.exe"):
            with self.assertRaisesRegex(WSLSandboxError, "sandbox account is missing"):
                runner.run_tool(
                    task_id="task-missing",
                    tool_name="nmap",
                    arguments=["127.0.0.1"],
                    timeout_seconds=2,
                    allowed_cidrs=[],
                )

    def test_generated_code_is_sent_as_task_file_content(self):
        response = {
            "returncode": 0,
            "stdout_b64": base64.b64encode(b"generated result").decode("ascii"),
            "stderr_b64": "",
            "timed_out": False,
        }
        process_runner = Mock(return_value=subprocess.CompletedProcess(
            [], 0, json.dumps(response), "",
        ))
        runner = WSLSandboxRunner(process_runner=process_runner)
        with patch("framework.tools.wsl_sandbox.shutil.which", return_value="wsl.exe"):
            result = runner.run_generated_code(
                task_id="task-code",
                script_name="probe.py",
                source="print('hello')",
                timeout_seconds=9,
                allowed_cidrs=["192.168.56.0/24"],
            )

        self.assertEqual(result.stdout, "generated result")
        payload = json.loads(process_runner.call_args.kwargs["input"])
        self.assertEqual(payload["tool"], "python3")
        self.assertEqual(payload["generated_code"]["script_name"], "probe.py")
        self.assertEqual(
            base64.b64decode(payload["generated_code"]["source_b64"]).decode(),
            "print('hello')",
        )

    def test_generated_code_name_cannot_escape_workspace(self):
        process_runner = Mock()
        runner = WSLSandboxRunner(process_runner=process_runner)
        with self.assertRaisesRegex(ValueError, "simple .py filename"):
            runner.run_generated_code(
                task_id="task-code",
                script_name="../outside.py",
                source="pass",
                timeout_seconds=9,
                allowed_cidrs=[],
            )
        process_runner.assert_not_called()


@unittest.skipUnless(
    os.environ.get("LEON_WSL_SANDBOX_INTEGRATION") == "1",
    "requires the provisioned Kali WSL sandbox",
)
class WSLSandboxIntegrationTests(unittest.TestCase):
    def test_tool_cannot_read_a_host_file_outside_its_task_directory(self):
        runner = WSLSandboxRunner()
        task_id = f"sandbox-test-{uuid.uuid4().hex}"
        try:
            completed = runner.run_tool(
                task_id=task_id,
                tool_name="cat",
                arguments=["/etc/hostname"],
                timeout_seconds=5,
                allowed_cidrs=["127.0.0.1/32"],
            )
        finally:
            runner.run_tool(
                task_id=task_id,
                tool_name="cat",
                arguments=["/etc/hostname"],
                timeout_seconds=5,
                allowed_cidrs=[],
            )

        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "")
        self.assertIn("No such file", completed.stderr)

    def test_generated_code_cannot_read_outside_the_task_filesystem(self):
        runner = WSLSandboxRunner()
        task_id = f"sandbox-code-{uuid.uuid4().hex}"
        source = (
            "from pathlib import Path\n"
            "try:\n"
            "    Path('/etc/hostname').read_text()\n"
            "except FileNotFoundError:\n"
            "    print('outside denied')\n"
            "else:\n"
            "    raise SystemExit('outside file was readable')\n"
        )
        try:
            completed = runner.run_generated_code(
                task_id=task_id,
                script_name="isolation_probe.py",
                source=source,
                timeout_seconds=5,
                allowed_cidrs=[],
            )
        finally:
            runner.run_tool(
                task_id=task_id,
                tool_name="cat",
                arguments=["/etc/hostname"],
                timeout_seconds=5,
                allowed_cidrs=[],
            )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("outside denied", completed.stdout)

    def test_nftables_limits_sandbox_network_to_the_configured_cidr(self):
        runner = WSLSandboxRunner()
        task_id = f"sandbox-net-{uuid.uuid4().hex}"
        probe = (
            "import socket,threading; "
            "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); "
            "s.bind(('127.0.0.1',0)); s.listen(1); p=s.getsockname()[1]; "
            "threading.Thread(target=lambda:s.accept()[0].close(),daemon=True).start(); "
            "c=socket.socket(); c.settimeout(0.3); "
            "exec(\"try:\\n c.connect(('127.0.0.1',p)); print('connected')\\n"
            "except OSError:\\n print('blocked')\")"
        )
        try:
            allowed = runner.run_tool(
                task_id=task_id,
                tool_name="python3",
                arguments=["-c", probe],
                timeout_seconds=5,
                allowed_cidrs=["127.0.0.1/32"],
            )
            excluded = runner.run_tool(
                task_id=task_id,
                tool_name="python3",
                arguments=["-c", probe],
                timeout_seconds=5,
                allowed_cidrs=["192.0.2.0/24"],
            )
        finally:
            runner.run_tool(
                task_id=task_id,
                tool_name="cat",
                arguments=["/etc/hostname"],
                timeout_seconds=5,
                allowed_cidrs=[],
            )

        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertIn("connected", allowed.stdout)
        self.assertEqual(excluded.returncode, 0, excluded.stderr)
        self.assertIn("blocked", excluded.stdout)


if __name__ == "__main__":
    unittest.main()
