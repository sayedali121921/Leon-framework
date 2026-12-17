"""Operator rejection must survive agents, fallbacks and API execution."""

import sys
import time
import json
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient

from framework.adapters import StaticBackend
from framework.agents import create_role_agent
from framework.api import create_app
from framework.api.approval import TaskRejected
from framework.orchestrator import EventLogger, Orchestrator, TaskStore
from framework.tools.execution import RegisteredToolExecutor
from framework.tools.live_dispatcher import LiveToolDispatcher
from framework.tools.registry import RegisteredTool
from framework.tools.scope import TargetScope


@pytest.mark.parametrize("model_requested", [False, True])
def test_agent_propagates_rejection_without_retry(model_requested):
    rejection = TaskRejected("operator declined")
    dispatcher = Mock()
    dispatcher.invoke.side_effect = rejection
    model = StaticBackend({"content": "", "tool_calls": [{
        "function": {"name": "parse_nmap", "arguments": {"xml": "fixture"}},
    }]})
    agent = create_role_agent("recon", model, allowed_tools=("parse_nmap",),
                              idempotent_tools=("parse_nmap",), tool_dispatcher=dispatcher)
    requests = None if model_requested else [{"tool": "parse_nmap", "payload": {"xml": "fixture"}}]
    with pytest.raises(TaskRejected) as caught:
        agent.run("Review fixture", tool_requests=requests)
    assert caught.value is rejection
    assert dispatcher.invoke.call_count == 1
    assert len(model.calls) == int(model_requested)


@pytest.mark.parametrize("mode", ["direct", "pipeline", "parallel", "adaptive"])
def test_api_rejects_real_agent_checkpoint_without_fallback_or_execution(tmp_path, mode):
    logger = EventLogger(tmp_path / "events.db")
    store = TaskStore(tmp_path / "tasks.db")
    planner_model = StaticBackend(json.dumps({
        "complete": True,
        "tasks": [{"agent": "recon", "task": "Use the configured tool to inspect the authorized fixture."}],
    })) if mode == "adaptive" else None
    orchestrator = Orchestrator(
        logger=logger, fallback_chains={"recon": ["general"]}, router_model=planner_model,
    )
    model = StaticBackend({"content": "", "tool_calls": [{
        "function": {"name": "fixture_tool", "arguments": {"target": "127.0.0.1"}},
    }]})
    tool = RegisteredTool(name="fixture_tool", binary_path=sys.executable,
                          argument_template=["{target}"], timeout_seconds=1,
                          idempotent=False, risk_level="exploitation", requires_approval=True)
    definition = {"definition": {"type": "function", "function": {
        "name": "fixture_tool", "description": "Approval fixture only",
        "parameters": {"type": "object", "properties": {"target": {"type": "string"}},
                       "required": ["target"]},
    }}}
    recon = create_role_agent("recon", model, logger=logger, allowed_tools=("fixture_tool",),
                              idempotent_tools=(), tool_registry={"fixture_tool": definition})
    fallback_model = StaticBackend("must not run")
    report_model = StaticBackend("independent analysis")
    for agent in (recon, create_role_agent("general", fallback_model),
                  create_role_agent("report_writer", report_model)):
        orchestrator.register_agent(agent)
    scope = TargetScope(allowed_cidrs=["127.0.0.1/32"])
    with patch.dict("os.environ", {"CYBER_AGENT_ENABLE_LIVE_TOOLS": "0"}):
        app = create_app(orchestrator, store, expected_token="fixture", verification_scope=scope,
                         pipelines={"review": ["recon", "report_writer"]})
    app.state.approval_gate.timeout_seconds = 5
    sandbox = Mock()
    executor = RegisteredToolExecutor({tool.name: tool}, orchestrator.state, execution_enabled=True,
                                      sandbox_runner=sandbox, target_scope=scope,
                                      approval_gate=app.state.approval_gate)
    recon.tool_dispatcher = LiveToolDispatcher(executor, {tool.name: tool})
    selection = {"direct": {"agent": "recon"}, "pipeline": {"pipeline": "review"},
                 "parallel": {"agents": ["recon", "report_writer"]},
                 "adaptive": {"planning_mode": "adaptive"}}[mode]
    headers = {"X-Token": "fixture"}
    with TestClient(app) as client:
        submitted = client.post("/task", headers=headers, json={
            "task": "Review fixture", "target": "127.0.0.1", "safe_mode": False, **selection,
        })
        assert submitted.status_code == 202
        task_id = submitted.json()["task_id"]

        def wait_for(statuses):
            deadline = time.monotonic() + 5
            while True:
                record = client.get(f"/task/{task_id}", headers=headers).json()
                if record["status"] in statuses:
                    return record
                assert time.monotonic() < deadline, record
                time.sleep(0.01)

        wait_for({"pending_approval"})
        rejected = client.post(f"/reject/{task_id}", headers=headers)
        assert rejected.status_code == 200
        assert rejected.json() == {"task_id": task_id, "status": "rejected"}
        record = wait_for({"completed", "error", "rejected", "timed_out"})

    assert record["status"] == "rejected"
    assert record["result"] == {
        "status": "rejected",
        "error": "human approval was rejected",
        "outcome": "blocked",
        "outcome_message": "Stopped because the requested tool was not approved.",
    }
    sandbox.run_tool.assert_not_called()
    assert not fallback_model.calls
    if mode == "pipeline":
        assert not report_model.calls
    assert len(model.calls) == 1
    assert not app.state.approval_gate.list_pending_approvals()
    events = orchestrator.state.get_task_state(task_id)
    assert not any(event["event_type"] in {"tool_retry", "fallback_chain_exhausted"} for event in events)
    assert not any(event["event_type"] == "verification_result" for event in events)
    assert not any(event["component"] == "api" and event["status"] == "error"
                   for event in logger.export_events(task_id=task_id))
