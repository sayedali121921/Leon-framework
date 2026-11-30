import unittest

from framework.adapters import StaticBackend
from framework.agents import create_role_agent
from framework.eval import run_regression_suite


class EvalTests(unittest.TestCase):
    def test_scores_keyword_cases_and_marks_missing_agents(self) -> None:
        agent = create_role_agent("recon", StaticBackend("443 open"))
        results = run_regression_suite(
            {"recon": agent},
            {"recon": [{"input": "scan", "expected_keywords": ["443"]}], "missing": []},
        )
        self.assertEqual(results, {"recon": "1/1", "missing": "missing"})


if __name__ == "__main__":
    unittest.main()

