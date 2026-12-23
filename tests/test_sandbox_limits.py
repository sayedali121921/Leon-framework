import unittest

from framework.tools.sandbox_limits import resource_limited_command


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


if __name__ == "__main__":
    unittest.main()
