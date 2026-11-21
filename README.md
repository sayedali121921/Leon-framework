# Cyber-Agent Framework

An auditable, local-first orchestration framework for defensive cybersecurity
analysis. Python coordinates agents, Ollama, RAG, evaluations, and the API;
the optional C++ extension accelerates safe parsing and POSIX resource-limited
tool execution.

## Safety boundary

This project deliberately does not implement hidden activity, autonomous
offensive actions, or remediation. Every routing, agent, RAG, tool, sandbox,
and refresh event is recorded in SQLite. Tools are fixed capabilities and
never accept arbitrary shell commands from a model.

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,ollama,rag,ui]"
$env:CYBER_AGENT_TOKEN = "replace-with-a-long-random-token"
cyber-agent api --profile local
```

The API intentionally binds to `127.0.0.1` by default. Use a specific private
or VPN address from `hardened.yaml`; binding to `0.0.0.0` is rejected.

## Layout

`framework/` contains the application. `core_cpp/` is an optional native
module. `eval/golden_sets/` contains versioned regression cases. Static RAG
snapshots live under `data/rag_snapshots/`; query execution never refreshes
them over the network.

