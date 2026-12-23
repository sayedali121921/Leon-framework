from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import unittest


HAS_NATIVE_EXTENSION = importlib.util.find_spec("cyber_core") is not None


class NativeSandboxTests(unittest.TestCase):
    @unittest.skipUnless(
        os.name == "posix" and HAS_NATIVE_EXTENSION,
        "requires the POSIX native extension",
    )
    def test_timeout_covers_blocked_stdin_delivery(self) -> None:
        script = """
import sys
import cyber_core

try:
    cyber_core.RlimitSandbox().execute(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        1,
        64,
        "x" * 1048576,
    )
except RuntimeError as exc:
    if "wall-clock timeout" not in str(exc):
        raise
else:
    raise AssertionError("sandbox did not time out")
"""
        completed = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
