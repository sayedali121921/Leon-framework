"""Shared isolation for tests that exercise optional live-tool configuration."""

import pytest


@pytest.fixture(autouse=True)
def clear_live_tool_environment(monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_ENABLE_LIVE_TOOLS", raising=False)
    monkeypatch.delenv("CYBER_AGENT_SCOPE_FILE", raising=False)
