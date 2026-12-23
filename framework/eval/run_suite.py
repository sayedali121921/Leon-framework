"""Versioned keyword-based regression harness for configured agents."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from framework.agents import RoleAgent
from framework.orchestrator import EventLogger


@dataclass(frozen=True)
class EvalScore:
    agent: str
    passed: int
    total: int

    @property
    def score(self) -> str:
        return f"{self.passed}/{self.total}"


def load_golden_sets(directory: str | Path) -> dict[str, list[dict[str, Any]]]:
    sets: dict[str, list[dict[str, Any]]] = {}
    for path in sorted(Path(directory).glob("*.json")):
        cases = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(cases, list):
            raise ValueError(f"golden set must be a list: {path}")
        for index, case in enumerate(cases, start=1):
            if not isinstance(case, dict):
                raise ValueError(f"golden case {index} must be an object: {path}")
            prompt = case.get("input")
            if not isinstance(prompt, str) or not prompt.strip():
                raise ValueError(f"golden case {index} input must be non-empty text: {path}")
            expected = case.get("expected_keywords")
            if (
                not isinstance(expected, list)
                or not expected
                or any(not isinstance(keyword, str) or not keyword.strip() for keyword in expected)
            ):
                raise ValueError(f"golden case {index} expected_keywords must be a non-empty list of text: {path}")
        sets[path.stem] = cases
    return sets


def eval_agent(agent: RoleAgent, test_cases: list[dict[str, Any]], logger: EventLogger | None = None) -> EvalScore:
    passed = 0
    for case in test_cases:
        result = agent.run(str(case["input"]))
        expected = [str(keyword).lower() for keyword in case.get("expected_keywords", [])]
        prompt = str(case["input"]).lower()
        if (
            expected
            and not any(keyword in prompt for keyword in expected)
            and result["status"] == "ok"
            and all(keyword in result["response"].lower() for keyword in expected)
        ):
            passed += 1
    score = EvalScore(agent.name, passed, len(test_cases))
    if logger:
        status = "ok" if score.total > 0 and score.passed == score.total else "error"
        logger.log("eval", status, {"agent": agent.name, "score": score.score})
    return score


def run_regression_suite(
    agents: dict[str, RoleAgent], test_cases: dict[str, list[dict[str, Any]]], logger: EventLogger | None = None,
) -> dict[str, str]:
    results: dict[str, str] = {}
    for name, cases in test_cases.items():
        if name not in agents:
            if logger:
                logger.log("eval", "error", {"agent": name, "reason": "agent_not_registered"})
            results[name] = "missing"
            continue
        results[name] = eval_agent(agents[name], cases, logger).score
    return results
