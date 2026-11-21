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

Run the local interface with `streamlit run ui/app.py` from a source checkout,
or `cyber-agent-ui` after installing the `ui` extra.

The API intentionally binds to `127.0.0.1` by default. Use a specific private
or VPN address from `hardened.yaml`; binding to `0.0.0.0` is rejected.

`POST /task` accepts a task plus either an optional specialist `agent` or a
named configured `pipeline`. `GET /task/{task_id}/status` and
`GET /task/{task_id}` provide polling and the persisted result. All endpoints
require the `X-Token` header.

## Layout

`framework/` contains the application. `core_cpp/` is an optional native
module. `eval/golden_sets/` contains versioned regression cases. Static RAG
snapshots live under `data/rag_snapshots/`; query execution never refreshes
them over the network.

## Native core

On a POSIX host with CMake, a C++17 compiler, and `pybind11` installed, run
`pip install ".[native]"` to build `cyber_core` automatically. It provides
the `RLIMIT_AS`/`RLIMIT_CPU` sandbox plus streaming PCAP, Nmap XML, and log
parsers. A normal install remains functional without these prerequisites and
uses the pure-Python fallbacks. Set `CYBER_AGENT_REQUIRE_NATIVE=1` in CI or a
hardened deployment to fail installation if that native build cannot succeed.
