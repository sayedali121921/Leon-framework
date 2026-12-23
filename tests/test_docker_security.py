import unittest
from pathlib import Path


class DockerSecurityTests(unittest.TestCase):
    def test_image_and_compose_run_as_a_non_root_user(self):
        root = Path(__file__).parents[1]
        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        compose = (root / "docker-compose.yml").read_text(encoding="utf-8")

        self.assertRegex(dockerfile, r"(?m)^USER\s+(?!0(?:\s|$))\S+")
        self.assertRegex(compose, r'(?m)^\s+user:\s+"\$\{CYBER_AGENT_UID:-1000\}:\$\{CYBER_AGENT_GID:-1000\}"\s*$')
        self.assertIn("./data:/app/data", compose)


if __name__ == "__main__":
    unittest.main()
