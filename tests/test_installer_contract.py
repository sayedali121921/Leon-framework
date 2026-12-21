from pathlib import Path
import unittest


class InstallerContractTests(unittest.TestCase):
    def test_windows_installer_uses_the_package_python_version_range(self) -> None:
        script = (Path(__file__).parents[1] / "install.ps1").read_text(encoding="utf-8")

        self.assertEqual(
            script.count("sys.version_info >= (3,11) and sys.version_info < (3,14)"),
            2,
        )


if __name__ == "__main__":
    unittest.main()
