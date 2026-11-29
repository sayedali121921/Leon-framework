# Project Leon Framework

Project Leon is a local-first, multi-agent cybersecurity framework for authorized CTF challenges, isolated labs, and security analysis. A small orchestrator routes work to specialist local language models, while SQLite state, scoped tools, local retrieval, watchdogs, verification, and human approval make each run inspectable.

The runtime is configured for local Ollama or a loopback llama.cpp server. Ollama inference is pinned to a local endpoint; remote model endpoints are rejected. API clients may connect over loopback or a private/SSH path to the same host, but model prompts are still processed on that host.

## Current capability boundary

The project includes routing, specialist agents, pipelines, task recovery, compaction, audit logging, approval checkpoints, local RAG, and a pywebview GUI with TUI and CLI clients. The shipped CTF analyst can reason over challenge descriptions, source code, local files, and supplied tool output.

The current runnable tool registry contains only offline parsers: Nmap XML, logs, and PCAP. It does not yet launch network scans, exploit code, or arbitrary shell commands. Treat CTF/lab support today as analysis and planning over supplied evidence; do not infer that an active test was run from a model response. Active lab tools remain a project capability gap and require a fixed-purpose adapter, scoped target policy, deterministic verification, watchdog limits, audit events, and an approval path before they are added.

## Architecture

```text
GUI (pywebview) / TUI (SSH) / CLI
                  │
          Local REST + WebSocket API
                  │
       Router → specialist registry
          ├── local Ollama / llama.cpp
          ├── local RAG snapshots
          ├── SQLite task and event state
          └── allowlisted parser workers
```

Agent definitions, model aliases, templates, fallback chains, retrieval scope, tool grants, and pipelines are configured under `framework/config/`. The repo entry point is for advanced users and does not run the packaged first-run wizard. The packaged desktop setup screen checks hardware and required local runtime/model files before opening the task UI.

## Local development

Requirements: Python 3.11+, a local Ollama service with the configured models, and optional Chroma/llama-cpp dependencies for local RAG.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,ollama,rag,ui,tui]"
```

The source CLI and API are available through the package scripts after installation. To run the desktop shell from source:

```powershell
python -m ui.launcher
```

For API use, set a local random token and start the service:

```powershell
$env:CYBER_AGENT_TOKEN = "use-a-long-random-token-here"
cyber-agent api --profile local
```

The default model endpoint is `http://127.0.0.1:11434`. Configure a different local port with `CYBER_AGENT_OLLAMA_URL`; non-local inference endpoints are rejected. The API defaults to loopback. A specific private bind can be configured when using the TUI over SSH; public and wildcard binds are rejected.

## CTF and lab analysis

Use the `ctf_challenge_review` pipeline or route directly to `ctf_analyst`. The analyst uses the configured coder model. Current packaged onboarding pulls a tiered Qwen Coder model; it does not yet install the WhiteRabbitNeo model in the project vision. The `pwn`, `web`, `crypto`, and `forensics` presets supply task context; provide challenge files and output under `data/inputs/` for the parser tools that accept files.

Do not submit targets outside an authorized competition or isolated lab. Current built-in tools parse evidence and do not contact the target. The GUI requires a concrete target/scope label and blocks wildcard scopes.

## Interfaces

- GUI: `python -m ui.launcher` or the packaged desktop build. The first-run system check is packaged-only; source users manage their own environment.
- TUI: `agenttui`; intended for SSH sessions to the host running the local API.
- CLI: `agentctl` for scriptable submissions and JSON results.
- API: FastAPI REST and WebSocket endpoints on the configured local/private interface.

All clients use the same task store and event feed.

## Reliability and safety controls

- SQLite task state and append-only audit events persist across model swaps and restarts.
- Watchdog step/repetition limits, confidence routing, fallback chains, and bounded context reduce runaway loops.
- Tool calls are checked against per-agent grants and a fixed command allowlist; workers use argv-only execution and bounded input paths.
- Safe Mode withholds all tool schemas for a task; turn it off only when the configured offline parsers are needed. The CLI requires an explicit `--allow-tools` flag.
- Tool results are tagged as untrusted data. Deterministic checks validate parser output; model claims do not replace checks.
- Human approval checkpoints are available through the API and clients.
- RAG queries use local snapshots; refresh is an explicit operator action.
- Model inference uses a local Ollama or loopback llama.cpp endpoint. No external model API is supported by the runtime.

These controls do not make the parser worker a full OS sandbox. See `docs/THREAT_MODEL.md` and `docs/ENGINEERING_READINESS.md` for tested limits and missing capabilities.

## Configuration and data

- `framework/config/base.yaml`: default model aliases, model contexts, retrieval sources, and pipelines.
- `framework/config/local.yaml`: packaged local model aliases and service profile.
- `framework/config/agents.yaml`: agent registry and fixed tool definitions.
- `framework/config/agent_templates/`: agent role prompts.
- `data/`: local databases, inputs, and RAG snapshots. Keep task records and snapshots out of version control.

Refresh a RAG snapshot from a local JSONL source with `cyber-agent refresh-rag --profile local --source <name> --file <path> --version <label>`.

## Verification

```powershell
python -m unittest discover -s tests -v
cyber-agent eval --profile local
```

The suite exercises routing, state recovery, watchdogs, approvals, tool restrictions, system setup, and local-only model configuration. Host GPU placement, model quality, and real CTF performance require measurement on the target machine.

## Project status

This repository has the reliability and local routing foundation, and now includes an explicit CTF analysis role. The installer model tiers also differ from the target model stack: they use a 1.7B router and Qwen Coder aliases rather than the 4B Qwen orchestrator and WhiteRabbitNeo specialist. The project is not yet the complete execution-focused system described in the vision: there is no llama-swap integration, no active network/pentest tool adapter, no competition flag verifier, and no release build recipe for a standalone packaged `.exe`. The readiness checklist tracks these gaps rather than presenting them as completed features.
