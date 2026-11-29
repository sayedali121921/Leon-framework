# Cyber-Agent Framework

Cyber-Agent Framework is a local-first, auditable way to coordinate several
defensive cybersecurity specialists without hard-coding a workflow for every
question. It is designed for security labs, small internal teams, and people
who want to experiment with Ollama-hosted models while retaining a clear record
of what the system decided, retrieved, and executed.

The project deliberately stays on the defensive side of the line. It can
summarize scans, inspect logs, prioritize vulnerabilities, contextualize
indicators, review code, and turn findings into reports. It does **not** hide
activity, execute arbitrary commands from a model, exploit targets, patch
systems, block traffic, or take autonomous remediation actions.

## Why it exists

Security work often needs more than one kind of reasoning. A scan summary is
not a vulnerability assessment; a vulnerability assessment is not an executive
report. This framework lets a small routing model choose the appropriate
specialist, or lets an operator run a named sequence such as:

```text
scan input → recon → vuln_triage → report_writer
```

Every routing decision, confidence score, RAG snapshot reference, agent run,
tool invocation, sandbox violation, and API error is recorded in local SQLite
storage. The goal is a useful local assistant that is inspectable by default.

## Features

- Config-driven model, RAG, agent, and pipeline catalogues.
- Ollama adapter behind a model-backend interface.
- Local ChromaDB snapshots only; normal analysis never calls a live threat-intel
  or CVE API.
- Six defensive specialists: `recon`, `log_analyst`, `vuln_triage`,
  `threat_intel`, `report_writer`, and `code_auditor`.
- Automatic routing with confidence-based fallback to `general`.
- Named sequential pipelines with full per-stage audit events.
- Capability-scoped parser tools that run only through the sandbox boundary.
- Pure-Python fallbacks plus an optional pybind11/C++ core for POSIX resource
  limits and high-volume parsers.
- Token-protected FastAPI control API, local Streamlit interface, CLI, SQLite
  task history, and golden-set regression tests.

## Repository map

```text
project_leon/
├── core_cpp/                 Optional pybind11 native core
│   ├── sandbox/              POSIX rlimit sandbox implementation
│   └── parsers/              PCAP, Nmap XML, and large-log parsers
├── framework/                Installable Python package
│   ├── adapters/             Ollama, Chroma, and sandbox interfaces
│   ├── agents/               Role prompts and agent wrapper
│   ├── api/                  Authenticated FastAPI application
│   ├── config/               Base and deployment-profile YAML files
│   ├── eval/                 Golden-set regression harness
│   ├── orchestrator/         Router, pipelines, events, and task store
│   └── tools/                Capability dispatcher and parser worker
├── ui/                       Streamlit interface
├── tests/                    Offline unit and regression tests
├── docs/                     Architecture, operations, and threat model
├── data/                     Local-only databases and RAG snapshots
└── .github/workflows/        Continuous-integration checks
```

## Quick start

### 1. Prerequisites

- Python 3.11 or newer.
- [Ollama](https://ollama.com/) running locally for real model inference.
- Optional: ChromaDB for persisted RAG snapshots, Streamlit for the UI, and a
  C++17 compiler/CMake/pybind11 for the native extension.

### 2. Install

```powershell
git clone <your-github-url>
cd project_leon

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev,ollama,rag,ui]"
```

On Linux or macOS, activate with `source .venv/bin/activate` instead. To build
the optional native module, install `.[native]`, then set
`CYBER_AGENT_BUILD_NATIVE=1` and `CYBER_AGENT_REQUIRE_NATIVE=1` before running
`python setup.py build_ext --inplace`. Normal wheel builds remain pure Python
and portable; the native build is an explicit platform-specific step.

### 3. Configure models

The default model aliases are in `framework/config/base.yaml`; the agent and
tool registry is in `framework/config/agents.yaml`, with role templates under
`framework/config/agent_templates/`. Add or change an agent there by assigning
its model alias, template, fallback chain, RAG scope, and tools. Edit model
names in `base.yaml` to match models available from your local Ollama server,
then pull them as needed:

```powershell
ollama pull <model-name-from-base.yaml>
```

### 4. Set the API token and run locally

```powershell
$env:CYBER_AGENT_TOKEN = "use-a-long-random-token-here"
cyber-agent api --profile local
```

The local profile binds only to `127.0.0.1:8000`. The hardened profile enables
rate limiting and expects the optional native sandbox to be installed:

```powershell
cyber-agent api --profile hardened
```

Use only a loopback, private-network, or Tailscale address. Wildcard and public
bind addresses are rejected at startup.

## Using the API

All endpoints require `X-Token`. Submit one specialist task, let the router
choose, or invoke a named pipeline from `base.yaml`.

```powershell
$headers = @{ "X-Token" = $env:CYBER_AGENT_TOKEN }
$body = @{ task = "Summarize this Nmap output: ..." } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/task" `
  -Headers $headers -ContentType "application/json" -Body $body
```

Run a specialist directly:

```powershell
$body = @{ task = "Review this configuration for security issues: ..."; agent = "code_auditor" } | ConvertTo-Json
```

Run the configured scan workflow:

```powershell
$body = @{ task = "Summarize this scan and prepare a report: ..."; pipeline = "scan_triage_report" } | ConvertTo-Json
```

The response includes a `task_id`. Poll with `GET /task/{task_id}/status` and
retrieve the stored result with `GET /task/{task_id}`. `GET /status` lists
available agents, pipelines, and loaded Ollama models.

## Local UI

Start the interface from the source tree:

```powershell
streamlit run ui/app.py
```

Or, after installing the `ui` extra, use `cyber-agent-ui`. The UI supports
automatic routing, direct specialist runs, configured pipelines, and temporary
model/RAG selection for a direct specialist run. Its checked-in Streamlit
configuration binds to `127.0.0.1`; keep it local unless you add an authenticated
reverse proxy.

## Docker Compose

Compose binds the API to a fixed private container address and publishes it on
host loopback. Set `CYBER_AGENT_TOKEN` before starting it. The container uses
Ollama on the host through `host.docker.internal:11434`; Ollama must be running
on the host and allow connections from the Docker bridge network. If that
network conflicts with your environment, change the subnet and
`CYBER_AGENT_BIND_HOST` together in `docker-compose.yml`.

## RAG snapshots

RAG retrieval uses **only static local snapshots** during analysis. To refresh
a source, prepare a local JSONL file with `id`, `document`, and optional
`metadata` fields, then run an explicit refresh:

```powershell
cyber-agent refresh-rag --profile local --source mitre_attack `
  --file .\incoming\mitre.jsonl --version mitre-2026.1
```

The refresh writes `snapshot.json` containing its version, timestamp, source
path, collection, and record count. It indexes into a new collection and swaps
the manifest only after indexing succeeds, so failed refreshes leave the active
snapshot unchanged. Previous versioned collections are retained in the Chroma
directory. Keep source files and provenance outside version control unless
they are explicitly safe to publish.

Log and PCAP files used by parser tools must be placed under `data/inputs/` and
referenced by relative path. Parser inputs are limited to 128 MiB. The parser
worker runs as the service account, so only place files there that are approved
for analysis.

## Evaluation and tests

Golden tests live in `framework/eval/golden_sets/`, one file per specialist.
Run them after changing a model, prompt, pipeline, or RAG snapshot:

```powershell
cyber-agent eval --profile local
python -m unittest discover -s tests -v
```

CI runs the offline suite on Python 3.11, 3.12, and 3.13, builds the optional
native extension on Linux, and verifies the wheel contains runtime
configuration, golden sets, and the UI package.

## Security model

- Models do not receive arbitrary shell access. Parser capabilities are
  explicitly declared per agent and dispatched through one sandbox interface.
  File parser tools are confined to relative paths under `data/inputs/`.
- The Python sandbox enforces argv-only execution and wall-clock timeouts
  everywhere; POSIX hosts additionally receive memory and CPU limits. The
  native sandbox is recommended for hardened Linux deployments, but neither
  backend is a full OS isolation boundary.
- Secrets are environment variables, never source files. `CYBER_AGENT_TOKEN`
  is required by the API and `.env`/token files are ignored by Git.
- Event logs are append-only SQLite records under `data/`. Do not expose this
  directory publicly; it may contain task content and operational metadata.

Read `docs/THREAT_MODEL.md` for known limitations and
`docs/OPERATIONS.md` for deployment and maintenance guidance.

## Contributing

Keep changes small and auditable. Before committing, run the relevant tests,
avoid secrets and generated artifacts, and use a focused Conventional Commit
message. The repository deliberately favors visible, reviewable behavior over
hidden automation.

## License

No license has been selected yet. Add one before publishing the repository for
public reuse.
