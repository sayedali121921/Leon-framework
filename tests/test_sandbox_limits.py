import os
import subprocess
import unittest
import tempfile
from pathlib import Path
import uuid

from framework.tools.sandbox_limits import (
    cgroup_attach_preexec, configure_cgroup_limits, cgroup_limit_values,
    create_tool_cgroup, initialize_cgroup_root, remove_tool_cgroup,
    new_tool_cgroup_name, resource_limited_command,
)


class SandboxLimitTests(unittest.TestCase):
    def test_wraps_tool_argv_with_bounded_resources(self):
        command = ["/usr/bin/nmap", "-sV", "192.0.2.8"]

        wrapped = resource_limited_command(command, cpu_seconds=300)

        self.assertEqual(wrapped, [
            "/usr/bin/prlimit", "--as=1073741824", "--cpu=300", "--nproc=32", "--",
            *command,
        ])

    def test_rejects_invalid_resource_limits(self):
        for cpu_seconds in (0, 601, True):
            with self.subTest(cpu_seconds=cpu_seconds), self.assertRaises(ValueError):
                resource_limited_command(["/usr/bin/nmap"], cpu_seconds=cpu_seconds)

    def test_cgroup_names_are_unique_and_safe(self):
        names = {new_tool_cgroup_name() for _ in range(100)}

        self.assertEqual(len(names), 100)
        self.assertTrue(all(len(name) == 37 and name.startswith("tool-") for name in names))

    def test_configures_separate_aggregate_and_per_tool_cgroup_caps(self):
        expected_tool = {
            "memory.max": "2147483648", "cpu.max": "200000 100000", "pids.max": "32",
        }
        expected_aggregate = {
            "memory.max": "4294967296", "cpu.max": "400000 100000", "pids.max": "64",
        }
        self.assertEqual(cgroup_limit_values(aggregate=False), expected_tool)
        self.assertEqual(cgroup_limit_values(aggregate=True), expected_aggregate)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for name in expected_tool:
                (path / name).write_text("max", encoding="ascii")
            configure_cgroup_limits(path, aggregate=False)

            self.assertEqual({name: (path / name).read_text(encoding="ascii") for name in expected_tool}, expected_tool)

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                         "real cgroup enforcement requires Linux root")
    def test_real_tool_cgroup_limits_a_child_process(self):
        root = initialize_cgroup_root()
        path = create_tool_cgroup(root, "tool-" + uuid.uuid4().hex)
        try:
            result = subprocess.run(
                ["/bin/cat", "/proc/self/cgroup"], capture_output=True, text=True,
                check=True, preexec_fn=cgroup_attach_preexec(path),
            )
            self.assertIn(path.name, result.stdout)
            self.assertEqual((path / "memory.max").read_text(encoding="ascii"), "2147483648")
            self.assertEqual((path / "cpu.max").read_text(encoding="ascii"), "200000 100000")
            self.assertEqual((path / "pids.max").read_text(encoding="ascii"), "32")
        finally:
            remove_tool_cgroup(path)


if __name__ == "__main__":
    unittest.main()
