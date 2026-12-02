"""Regression coverage for parallel outcomes through the real task API."""

import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from framework.adapters import ModelBackendError, StaticBackend
from framework.agents import create_role_agent
from framework.api import create_app
from framework.orchestrator import EventLogger, Orchestrator, TaskStore
from framework.tools.scope import TargetScope


class FailedBackend(StaticBackend):
    def generate(self, *args, **kwargs):
        raise ModelBackendError(self.response)


@pytest.mark.parametrize("failed", [(True, False), (False, True), (True, True), (False, False)])
def test_parallel_api_preserves_every_outcome(tmp_path, failed):
    logger = EventLogger(tmp_path / "events.db")
    orchestrator = Orchestrator(logger=logger)
    names = ["recon", "log_analyst"]
    for name, fails in zip(names, failed):
        backend = FailedBackend(f"{name} unavailable") if fails else StaticBackend(f"{name} answer")
        orchestrator.register_agent(create_role_agent(name, backend))
    with patch.dict("os.environ", {"CYBER_AGENT_ENABLE_LIVE_TOOLS": "0"}):
        app = create_app(orchestrator, TaskStore(tmp_path / "tasks.db"),
                         expected_token="fixture", verification_scope=TargetScope())
    headers = {"X-Token": "fixture"}
    with TestClient(app) as client:
        submitted = client.post("/task", headers=headers, json={
            "task": "Review supplied evidence", "target": "local fixture", "agents": names,
        })
        assert submitted.status_code == 202
        task_id = submitted.json()["task_id"]
        deadline = time.monotonic() + 5
        while True:
            record = client.get(f"/task/{task_id}", headers=headers).json()
            if record["status"] in {"completed", "error"} or time.monotonic() >= deadline:
                break
            time.sleep(0.01)

    assert record["status"] == ("error" if any(failed) else "completed")
    result = record["result"]
    assert result["status"] == ("error" if any(failed) else "ok")
    assert result["parallel_agents"] == names
    assert [step["agent"] for step in result["steps"]] == names
    for step, name, fails in zip(result["steps"], names, failed):
        assert step["status"] == ("error" if fails else "ok")
        if fails:
            assert step["error"] == f"{name} unavailable"
        else:
            assert step["response"] == f"{name} answer"
    if any(failed):
        assert result["review_required"] is True
        assert result["failed_agents"] == [name for name, fails in zip(names, failed) if fails]
        assert result["error"]
    else:
        assert result["agent"] == names[-1]
        assert result["response"] == "log_analyst answer"
        assert "error" not in result
