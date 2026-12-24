# Project Leon Framework

Project Leon is an **experimental** local framework for cybersecurity analysis in **authorized labs and CTFs only**. After local models and runtimes are installed, inference and task data can remain on the operator's machine.

> **Authorized labs and CTFs only.** Use this project only on systems and data you own or are explicitly authorized to assess. Registered live tools are opt-in, scoped, and subject to approval controls. No accepted end-to-end CTF investigation has been demonstrated.

## Table of contents

- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Model stack](#model-stack)
- [Hardware](#hardware)
- [Installation](#installation)
- [Usage](#usage)
- [Safety features](#safety-features)
- [Configuration and local data](#configuration-and-local-data)
- [Known limitations and verification status](#known-limitations-and-verification-status)
- [Troubleshooting](#troubleshooting)
- [Contributing and development](#contributing-and-development)
- [License](#license)
- [Credits](#credits)

## What it does

- Routes analysis tasks to configured local specialist agents and pipelines.
- Keeps shared task state and append-only event records in SQLite.
- Checks structured tool results in code instead of accepting model claims as proof.
- Retrieves from configured local Chroma collections when those stores are available.
- Provides GUI, terminal UI, and CLI clients backed by one authenticated local API.

The default parser tools analyze supplied evidence. Live registered-tool execution is separate and opt-in. The local models are small and can make mistakes. They are useful for execution-heavy, pattern-based analysis, but are not a substitute for human expertise on novel problems. This repository has no benchmark evidence that it is faster or better than skilled human CTF teams.

## Architecture

```text
GUI (pywebview) ─┐
TUI (Textual) ───┼──> Authenticated REST + WebSocket API
CLI (agentctl) ──┘                 │
                                   v
                         Orchestrator / router
                                   │
                 YAML agent registry and local models
                    ├── llama-swap proxy
                    │      └── llama.cpp llama-server → pinned GGUFs
                    ├── shared SQLite task state and audit events
                    ├── scoped local RAG collections (Chroma)
                    └── fixed parser tools → child parser worker
```

The design compensates for small-model limits with explicit task state, bounded routing, watchdogs, output schemas, and deterministic checks. Models help propose and summarize analysis; code enforces tool boundaries and validates supported parser results.

**llama-swap status:** the project contains code to generate a llama-swap config and packaged setup code to install the pinned proxy and start it. The generated config defines a persistent core group and a swappable heavy group. Runtime group eviction has **not** been verified on real hardware, so the configuration is present but operational eviction is unconfirmed.

The parser worker is a child process running with the service user's permissions. It is not a VM, container, or full OS sandbox. See [the threat model](docs/THREAT_MODEL.md).

## Model stack

These rows reflect the aliases in `framework/config/local.yaml` after aligning the orchestrator to the project's chosen Qwen3-4B-Instruct-2507 model. Approximate parameter counts are model sizes, not disk or RAM requirements. The listed GGUF repos are upstream download locations; local files are checked against hashes configured in the YAML. HF `main` branches are mutable unless you separately pin a repository revision.

| Role / alias | Model and upstream GGUF repo | Approx. size | Configured residency | Role |
|---|---|---:|---|---|
| Orchestrator (`orchestrator`) | Qwen3-4B-Instruct-2507 — [`bartowski/Qwen_Qwen3-4B-Instruct-2507-GGUF`](https://huggingface.co/bartowski/Qwen_Qwen3-4B-Instruct-2507-GGUF) | 4B | Core/resident | Fast route selection and structured orchestration. Shares the same model ID and file as `fast`/`general`. |
| General/fast (`general`, `fast`) | Qwen3-4B-Instruct-2507 — same repo above | 4B | Core/resident because the model ID is shared with the orchestrator | General analysis and fast specialist work. |
| Planner/reasoner (`reasoner`) | Qwen3-4B-Thinking-2507 — [`bartowski/Qwen_Qwen3-4B-Thinking-2507-GGUF`](https://huggingface.co/bartowski/Qwen_Qwen3-4B-Thinking-2507-GGUF) | 4B | Heavy/swappable | Multi-step analysis for planner, triage, and log roles. |
| CTF/code specialist (`coder`) | WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B — [`bartowski/WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B-GGUF`](https://huggingface.co/bartowski/WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B-GGUF) | 7B | Heavy/swappable | Configured for supplied challenge/code analysis; it has no executable tool grant in the current registry. |
| Cleaner/compaction (`cleaner`) | Qwen3-1.7B — [`bartowski/Qwen_Qwen3-1.7B-GGUF`](https://huggingface.co/bartowski/Qwen_Qwen3-1.7B-GGUF) | 1.7B | Core/resident | Small model used for task-state compaction. |
| Embeddings (`nomic_embedding`, auxiliary) | Nomic Embed v1.5 — [`nomic-ai/nomic-embed-text-v1.5-GGUF`](https://huggingface.co/nomic-ai/nomic-embed-text-v1.5-GGUF) | 0.1B | Loaded directly by the embedding adapter, outside llama-swap | Local document/query embeddings for RAG. |

`local.yaml` also records a hash and local path for an abliterated Llama 3.1 8B file as `general_fallback`. The code that builds the runtime currently loads the `models` aliases; this auxiliary entry is not an active model fallback in the runtime. Its source repository is unresolved between candidate repos, so the file's provenance and corresponding download are not established by the config. Foundation-Sec-8B is not present in the active config or routing.

The local GGUFs are SHA256-checked against local YAML values. This detects file mismatch but does not authenticate the publisher or pin the upstream HF revision. The packaged llama.cpp and llama-swap artifacts are pinned by release and archive hash in setup code.

## Hardware

The project's stated target is **8 GB VRAM and 16 GB system RAM**. Treat that as a target configuration, not a verified minimum or a measured guarantee. CPU inference may be possible with compatible llama.cpp binaries, but will be substantially slower; the packaged Windows llama.cpp installer currently requires AVX2. No fresh-machine GPU placement or full-roster memory benchmark has been reported.

The Nomic embedding installer probes native support and can retry with a generic `llama-cpp-python` CPU wheel after an illegal-instruction failure (`0xC000001D`). If that also fails, the explicit degraded hash-embedding mode is used and labeled as reduced-quality retrieval. This fallback has been tested by simulated failure in tests, not on physical hardware with incompatible CPU instructions.

## Installation

### Beginner track (not yet available)

A packaged Windows `.exe` is **not currently built or published**. Although packaged first-run setup code exists, this repository has no executable release build recipe and a fresh-machine installation has not been verified. There is no executable download link to provide yet.

### Advanced track: run from source

This path requires Python 3.11, 3.12, or 3.13; Python 3.14 and later are not supported (`pyproject.toml` requires `>=3.11,<3.14`). It also requires Git, a local llama.cpp `llama-server`, llama-swap, and the GGUF files listed above. Downloading models and runtimes requires network access; inference itself is configured for local endpoints.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m pip install -e ".[rag,tui]"
# Optional desktop UI dependencies:
python -m pip install -e ".[ui]"
```

Clone the repository from its hosting service, then run these commands from the checkout root.

Replace `-3.12` with an installed supported interpreter selector (`-3.11`, `-3.12`, or `-3.13`). The `dev` extra includes pytest and Textual so the development suite can run the TUI tests. The `rag` extra installs Chroma and llama-cpp-python. Install only the extras needed for the features you use.

Download the configured Q4_K_M GGUFs with the Hugging Face CLI. First install its Python package, then download to a model folder:

```powershell
python -m pip install huggingface_hub
# Optional: choose a different model directory. By default the profile uses
# platformdirs' per-user application data directory plus `models/`.
# $env:CYBER_AGENT_MODELS_DIR = Join-Path $HOME "models"
$ModelDir = python -c "from framework.paths import models_dir; print(models_dir())"
New-Item -ItemType Directory -Force -Path $ModelDir | Out-Null
hf download bartowski/Qwen_Qwen3-4B-Instruct-2507-GGUF Qwen_Qwen3-4B-Instruct-2507-Q4_K_M.gguf --local-dir $ModelDir
hf download bartowski/Qwen_Qwen3-4B-Thinking-2507-GGUF Qwen_Qwen3-4B-Thinking-2507-Q4_K_M.gguf --local-dir $ModelDir
hf download bartowski/WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B-GGUF WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B-Q4_K_M.gguf --local-dir $ModelDir
hf download bartowski/Qwen_Qwen3-1.7B-GGUF Qwen_Qwen3-1.7B-Q4_K_M.gguf --local-dir $ModelDir
hf download nomic-ai/nomic-embed-text-v1.5-GGUF nomic-embed-text-v1.5.Q4_K_M.gguf --local-dir $ModelDir
```

The checked-in local profile stores model filenames without machine-specific directory paths. An explicit `models_dir` in configuration takes precedence; otherwise filenames resolve under `CYBER_AGENT_MODELS_DIR` when set, or under the platformdirs user data directory's `models/` folder by default. The profile expects the basenames listed in `framework/config/local.yaml`; for the 1.7B model, rename the downloaded `Qwen_Qwen3-1.7B-Q4_K_M.gguf` to `Qwen3-1.7B-Q4_K_M.gguf` or update the basename while preserving the configured SHA256. Do not treat the unresolved `general_fallback` file as a reproducible download until its source is resolved.

The local profile expects the llama-swap proxy at `http://127.0.0.1:8080`. The packaged first-run setup generates `config/llama-swap.yaml` in the platformdirs user data directory from `local.yaml` and starts pinned binaries. For a source installation, install compatible llama.cpp/llama-swap binaries yourself and generate a config from the configured model directory:

```powershell
$env:LEON_LLAMA_SERVER = Read-Host "Absolute path to llama-server.exe"
@'
import os
from pathlib import Path
from framework.config import load_config
from framework.llama_swap import write_swap_config

config = load_config(Path("framework/config"), "local")
write_swap_config(config, Path(os.environ["LEON_LLAMA_SERVER"]), Path(r"config\llama-swap.yaml"))
'@ | python -
```

Point the llama-swap process at that generated YAML using the option supported by the installed pinned release, then start the local API:

```powershell
$env:CYBER_AGENT_TOKEN = "replace-with-a-long-random-local-token"
python main.py api --profile local
```

The API defaults to `127.0.0.1:8000`. Source mode does not run the beginner setup wizard. `CYBER_AGENT_CONFIG_DIR` can point the API at a directory containing `base.yaml`, `local.yaml`, and `agents.yaml`; `python main.py --config custom.yaml` is **not** a supported command. `python main.py --check-system` runs the one-off system diagnostic separately.

## Usage

All three clients connect to the same backend API, task store, history, and event records. Start the local API first, except that the desktop launcher can start a local API when one is not already reachable. Set `CYBER_AGENT_TOKEN` in each client environment to the same token used by the API.

### GUI

With the `ui` extra installed, launch the source GUI with:

```powershell
python -m ui.launcher
```

The UI presents a local task workspace with task submission, presets (`web`, `crypto`, `pwn`, `forensics`), task history, status, logs, and approval dialogs. Safe Mode starts on. The source launcher can connect to or start the local API; the packaged launcher additionally contains setup screens for hardware checks and runtime/model installation. A real desktop PyWebView launch has **not** been verified in the release checks; code/tests use mocks for that path.

### TUI

With the `tui` extra installed, run:

```powershell
agenttui
```

The TUI shows backend/resource status, a task and scope form, event log, presets, and history. It is intended for use on the host or over SSH to that host; SSH only transports the client connection and does not move model inference to the SSH client. A real SSH session has **not** been verified, and this project does not bundle or configure an SSH daemon. Approval modal keys are `y` to approve and `n` or `Esc` to reject. Main-screen keys are `d` raw event details, `h` history, `s` Safe Mode toggle (confirmation required to turn it off), and `Ctrl+C` to quit.

### CLI (`agentctl`)

Run `agentctl --help` or `agentctl <command> --help` for the installed command help. These commands require a reachable API and token except for `--help`:

| Command | Purpose |
|---|---|
| `agentctl run --target SCOPE --task TEXT [--preset web\|crypto\|pwn\|forensics] [--allow-tools] [--wait]` | Submit a task. `--allow-tools` disables Safe Mode for the request; registered live tools still require the service opt-in, agent grants, target scope, and any required approval. |
| `agentctl status [--json]` | Show backend health/resources and active tasks. |
| `agentctl history [--last N] [--target SCOPE]` | List recent saved tasks. |
| `agentctl approve TASK_ID` / `agentctl reject TASK_ID` | Resolve a currently pending human checkpoint. |
| `agentctl logs TASK_ID [--follow]` | Read saved events or follow live events. |

PowerShell examples:

```powershell
$env:CYBER_AGENT_TOKEN = "replace-with-the-same-api-token"
agentctl status
agentctl run --target "local sample files" --preset forensics --task "Summarize the supplied PCAP" --wait
agentctl history --last 10
$TaskId = "paste-a-task-id-here"
agentctl logs $TaskId
agentctl approve $TaskId
```

Expected output is task-specific. A submission prints `Task submitted: <id>`; with `--wait`, the CLI prints status updates and then `Task completed.` or an approval instruction. Exit codes implemented by the CLI are 0 for successful command/completion, 2 for a terminal task error/rejection/timeout, and 3 when a task reaches an approval checkpoint while waiting. Click usage/input failures use Click's error exit behavior. Registered exploitation-class tools can pause at an API approval checkpoint; approval rejection is terminal.

## Safety features

- **Tool allowlist:** supplied-file parsers are separate from the opt-in registered-tool path. The registry contains fixed Nmap, Gobuster, Nikto, and Hydra command templates; arbitrary shell commands are not exposed. Registered live-tool execution currently requires Windows with the provisioned Kali WSL sandbox; startup fails clearly on other operating systems.
- **Target scope:** the configured operator IP/CIDR allowlist is narrowed by each task's IP/CIDR target. Descriptive targets grant no network scope, and the executor rejects hostnames. This is enforced at execution time, not only validated as input.
- **Human approval:** API checkpoint endpoints and GUI/TUI/CLI actions can approve or reject a task waiting at a checkpoint. Exploitation-class registered tools require approval; rejection is terminal. The GUI/TUI show a decision dialog; CLI uses `agentctl approve TASK_ID` or `agentctl reject TASK_ID`.
- **Safe Mode:** API requests default to Safe Mode, which withholds tool schemas. GUI and TUI start with Safe Mode on; the CLI only exposes configured tools when passed `--allow-tools`. Disabling Safe Mode does not bypass tool grants, target scope, or approval requirements.
- **Untrusted content and verification:** supplied files, tool output, and retrieved text are treated as untrusted. Code checks parser output structure; it cannot verify behavior of a remote target.
- **Execution isolation:** parser subprocesses have bounded paths/timeouts and run under the service user's account. Registered live tools use a provisioned Kali WSL adapter with fail-closed egress controls and a 1 MiB combined stdout/stderr cap per invocation. Tool process trees have per-tool and aggregate CPU, memory, and process-count limits; these do not cap API or model work outside the registered-tool sandbox. See [the threat model](docs/THREAT_MODEL.md).
- **API exposure:** API tokens are required; the default bind is loopback and configuration rejects public/wildcard addresses. For TUI over SSH, use a specific trusted private/VPN interface and protect the static token. Do not expose the API publicly.

## Configuration and local data

### Configuration

The YAML registry is `framework/config/agents.yaml`; shared defaults are in `base.yaml`, and local runtime model paths/profile settings are in `local.yaml`. A deployment directory can be selected with `CYBER_AGENT_CONFIG_DIR` for `base.yaml`, the selected profile YAML, and the registry YAML.

The agent registry defines:

| Field | What it controls |
|---|---|
| `role`, `template_path` | Agent behavior label and prompt template. |
| `model` | Alias resolved through the profile's model table. |
| `swap_group` | Agent's logical residency grouping; generated llama-swap config derives core/heavy groups from model aliases. |
| `fallback_chain` | Ordered agent fallback choices. |
| `tools`, `idempotent_tools` | Granted parser names and which read-only tools may be retried as idempotent. |
| `rag` / `rag_scope`, `rag_chunk_tokens` | Named retrieval collection access and per-agent chunk budget. |
| `grammar_file` | Optional grammar file setting for an agent. |

`base.yaml` also contains model contexts, RAG source names/paths/collections, pipelines, confidence threshold, step and repetition limits, parser timeouts, and compaction settings. `local.yaml` contains model IDs and filenames, SHA256 values, context/offload settings, auxiliary model inventory, API bind, and local llama-server URL. `CYBER_AGENT_MODELS_DIR` can point the whole model roster at another directory. `CYBER_AGENT_DATA_DIR` can override the shared task/RAG data directory. Secrets belong in environment variables, not YAML. Backend connection settings are in `framework/config/interface.yaml` and can be overridden with `CYBER_AGENT_API_URL`, `CYBER_AGENT_API_HOST`, `CYBER_AGENT_API_PORT`, and `CYBER_AGENT_TOKEN`.

The tracked `framework/tools/target_scope.yaml` starts with an empty `allowed_cidrs` list, so registered network tools fail closed. For local use, create an untracked `scope.local.yaml` in the working directory or point `CYBER_AGENT_SCOPE_FILE` at an operator-managed scope file. Add only CIDRs assigned to the authorized lab. Do not commit local scope files.

### Adaptive planning and retries

Adaptive planning is opt-in per API task. Send `POST /task` with `planning_mode` set to `adaptive`; for example:

```json
{"task":"Analyze the supplied challenge evidence","target":"authorized lab scope","planning_mode":"adaptive"}
```

The API asks the configured orchestrator model for a bounded, schema-validated plan and can revise a remaining branch after results arrive. Do not combine adaptive mode with a fixed `agent`, `pipeline`, or `agents` route. Safe Mode remains on by default, and registered tool access still requires its normal scope and approval controls. The request contract is in `framework/api/main.py`; planning and branch updates are in `framework/orchestrator/orchestrator.py`.

`max_command_retries` is configured as 3. It allows up to three retries after the first attempt only for tools listed as idempotent for the agent. Non-idempotent tools receive no automatic retry. The retry loop is in `framework/agents/base_agent.py` and the setting is in `framework/config/base.yaml`.

### Rebuilding the RAG data

The `pentest_docs` snapshot can be rebuilt from the tracked `framework/knowledge/data/curated_vector_pilot.jsonl` with the `rag` extra and the local Nomic Embed v1.5 GGUF. Install the extra with `python -m pip install -e ".[rag]"`, make the local embedding model available through the configured model directory or `CYBER_AGENT_EMBEDDING_MODEL`, then run:

```powershell
python -m framework.cli refresh-rag --source pentest_docs --file framework/knowledge/data/curated_vector_pilot.jsonl --version <reviewed-version-label>
```

The structured `pentest_catalog` is loaded from the tracked `curated_structured_catalog.jsonl` and indexed in memory. The configured `cve_db`, `mitre_attack`, and `internal_logs` Chroma snapshots are not reproducible from this repository: their source inputs are not tracked. Rebuilding them requires their original approved source records and the local Chroma/embedding dependencies. See [the knowledge guide](framework/knowledge/README.md) for the curated archive details.

### Data and logs

By default, task state (`tasks.db`), event/evaluation trace data (`eval_logs.db`), inputs (`inputs/`), and configured RAG snapshots (`rag_snapshots/`) live under `data/` in the platformdirs user data directory. CLI and GUI use the same resolved directory. Setup and runtime logs use the platformdirs user log directory; print it with `python -c "from framework.paths import app_log_dir; print(app_log_dir())"`. `CYBER_AGENT_DATA_DIR` can override the data location. Task databases and snapshots may contain prompts, target labels, or evidence: back them up as sensitive data. Do not delete these files to troubleshoot without first deciding that you can lose task history or locally indexed data. Re-downloadable model binaries and generated caches can be rebuilt, but retain the YAML/hash configuration used to validate them.

## Known limitations and verification status

- **Scope:** file analysis is available by default. An opt-in registered-tool path supports bounded reconnaissance and approval-gated exploitation-class tools, but this is not an autonomous exploitation workflow and a successful end-to-end CTF investigation has not been demonstrated.
- **Models:** small local models can hallucinate, miss novel attack paths, or mishandle adversarial input. Human review remains necessary; the project has no current human-comparison benchmark result.
- **llama-swap:** config generation and packaged setup are present; runtime core/heavy group eviction remains unverified on real hardware.
- **Constrained decoding:** code generates/sends schema and grammar-related constraints, but end-to-end GBNF constrained decoding against the live configured model is unverified.
- **RAG:** retrieval quality is unproven. The corrected candidate probe contains 110 questions: 87 were excluded because no expected source was indexed, and the remaining 23 had candidate-reference matches of 10/23 at K=5 and 14/23 at K=10. Precision was not computed because all human relevance labels are blank. Citation membership does not establish that a source supports a claim. An accepted end-to-end CTF investigation has not been demonstrated.
- **Hash embeddings:** explicit degraded hash retrieval is available with a separate collection and reduced retrieval quality. Its CPU-incompatibility fallback path has simulated-failure coverage only, not testing on incompatible physical hardware.
- **Interfaces:** FastAPI and client code are present. A real PyWebView desktop launch and a real SSH TUI session remain unverified. A standalone backend/API smoke test on a fresh machine is also outstanding.
- **Packaging:** no packaged executable build recipe/spec or fresh-machine install has been completed.
- **Hardware:** no real GPU offload, VRAM placement, or full model-swap performance measurement has been confirmed on the target hardware.
- **Supply chain:** local model files have configured SHA256 checks, but their HF revisions are not pinned in YAML. The abliterated auxiliary model's repository provenance is unresolved. Recheck the pinned `diskcache==5.6.3` advisory in [`docs/SECURITY_NOTES.md`](docs/SECURITY_NOTES.md) before releases; its status is time-sensitive and this README does not assert that the advisory has cleared.
- **Licensing:** no project license has been selected and no root `LICENSE` file is present. See [third-party notices](THIRD_PARTY_NOTICES.md); a project license decision is still required before redistribution.

Nomic embedding discovery uses the same configured model directory as the local GGUF roster, then checks the repository's `models/` folder for development use. Setup logs use platformdirs' user log directory on Windows, macOS, and Linux.

## Troubleshooting

- **`hf` is not recognized:** install/update `huggingface_hub` in the active environment, then reopen PowerShell so the virtual environment's `Scripts` directory is on `PATH`. Check with `Get-Command hf`.
- **`0xC000001D` / illegal instruction loading `llama-cpp-python`:** this indicates the wheel uses CPU instructions unavailable on the host. The installer can retry with its generic CPU wheel and then explicitly fall back to labeled hash embeddings. Restart the system check and confirm the UI/API reports degraded retrieval; do not assume that fallback has been validated on your physical CPU.
- **Model not found or hash mismatch:** check the configured basenames in `framework/config/local.yaml`, set `CYBER_AGENT_MODELS_DIR` to the directory containing those files, and verify each `sha256`. Renaming a GGUF does not change its digest, but keep the profile's basename aligned with the file.
- **Imports appear to omit current source changes:** confirm the editable install points to this checkout, not an older package: `python -c "import framework; print(framework.__file__)"`. Reinstall with `python -m pip install -e ".[dev]"` if needed.
- **Backend connection/auth error:** start the API, use the same `CYBER_AGENT_TOKEN` in both processes, and check the host/port in `framework/config/interface.yaml` or the `CYBER_AGENT_API_*` variables.
- **Setup failure reports:** print the platformdirs log location with `python -c "from framework.paths import app_log_dir; print(app_log_dir())"`. Source-only users should also retain the terminal output from `python main.py --check-system`.

## Contributing and development

Install on a supported Python version from the repository root, then verify editable imports and run pytest:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,rag,ui]"
python -c "import framework; print(framework.__file__)"
python -m pytest -q
```

The supported interpreter range is `>=3.11,<3.14`; Python 3.14 and later are not supported. The `dev` extra includes the TUI runtime, pytest, and its plugins. The `rag` extra installs the Chroma and local embedding dependencies. Run the standalone diagnostic with:

```powershell
python main.py --check-system
```

Ruff and mypy are not configured as project dependencies or validated workflows in the current `pyproject.toml`; do not treat their output as a maintained project gate. Test and lint status can change; report the actual command and results when you run them.

Prompt template rendering has fixture-backed snapshots under `tests/snapshots/`. When intentionally changing rendered prompt output, review the template and fixture changes first, then regenerate with:

```powershell
python tests/update_prompt_snapshots.py
python -m pytest tests/test_prompt_templates.py -v
```

Review and commit the snapshot diff deliberately. Do not regenerate snapshots just to make a failing test pass without checking the changed prompt.

## License

No project license has been selected yet, so the repository has no root `LICENSE` file and grants no project-level redistribution permission. The dependency, knowledge-source, and model license inventory is in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Confirm the project license choice and review all third-party terms before redistribution.

When a project license is selected, its canonical text will be added to a root `LICENSE` file. Until then, no project-level redistribution permission is granted. Third-party licensing details are explicitly marked unverified where repository or installed metadata did not establish them.

## Credits

Project Leon builds on the Qwen team’s Qwen models, WhiteRabbitNeo’s cybersecurity-tuned model, and Nomic AI’s embedding model. Runtime and interface components include [llama.cpp](https://github.com/ggml-org/llama.cpp), [llama-swap](https://github.com/mostlygeek/llama-swap), FastAPI, Textual, Click, and [pywebview](https://pywebview.flowrl.com/).
