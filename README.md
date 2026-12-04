# Project Leon Framework

Project Leon is a local, multi-agent cybersecurity analysis framework for authorized lab and CTF research; after setup, model inference and task data stay on the local machine and can run offline on consumer hardware.

> **Authorized use only.** Use this project only for testing, research, and learning where you have permission: your own labs, CTF platforms, VulnHub/HTB-style environments, or other explicitly authorized material. The default interfaces analyze supplied files (Nmap XML, logs, and PCAPs). A separate opt-in registered-tool path can execute tools through the provisioned Kali WSL sandbox; it requires an explicit target CIDR allowlist, narrows that allowlist to the task target, and requires human approval for exploitation-class tools. A local `mr.robot` VM has been exercised through the API pipeline, but its generated report remained review-required because retrieval and citations were inadequate; an accepted end-to-end investigation has not been demonstrated. Abliterated/uncensored models appear in the local model inventory for offensive-security research. Do not use them against systems without authorization. This is a statement of project intent, not legal advice.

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

This path is independent of the future packaged installer. It requires Python `>=3.11,<3.14` (3.11, 3.12, or 3.13), Git, a local llama.cpp `llama-server`, llama-swap, and the GGUF files listed above. Downloading models and runtimes requires network access; inference itself is configured for local endpoints.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m pip install -e ".[rag,ui,tui]"
```

Clone the repository using its hosting URL, then run these commands from the checkout root. This checkout has no configured Git remote URL to copy into a clone command.

Replace `-3.12` with an installed supported interpreter selector (`-3.11`, `-3.12`, or `-3.13`). The first install is the requested editable development install; the second adds optional RAG, GUI, and TUI dependencies. You can omit extras for interfaces/features you will not use.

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
- **Execution isolation:** parser subprocesses have bounded paths/timeouts and run under the service user's account. Registered live tools use the Kali WSL adapter with fail-closed egress controls and a 1 MiB combined stdout/stderr cap per invocation. CPU, memory, and process-count quotas are not enforced. See [the threat model](docs/THREAT_MODEL.md).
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

### Data and logs

By default, task state (`tasks.db`), event/evaluation trace data (`eval_logs.db`), inputs (`inputs/`), and configured RAG snapshots (`rag_snapshots/`) live under `data/` in the platformdirs user data directory. CLI and GUI use the same resolved directory. Setup and runtime logs use the platformdirs user log directory; print it with `python -c "from framework.paths import app_log_dir; print(app_log_dir())"`. `CYBER_AGENT_DATA_DIR` can override the data location. Task databases and snapshots may contain prompts, target labels, or evidence: back them up as sensitive data. Do not delete these files to troubleshoot without first deciding that you can lose task history or locally indexed data. Re-downloadable model binaries and generated caches can be rebuilt, but retain the YAML/hash configuration used to validate them.

## Known limitations and verification status

- **Scope:** file analysis is available by default. An opt-in registered-tool path supports bounded reconnaissance and approval-gated exploitation-class tools, but this is not an autonomous exploitation workflow and a successful end-to-end CTF investigation has not been demonstrated.
- **Models:** small local models can hallucinate, miss novel attack paths, or mishandle adversarial input. Human review remains necessary; the project has no current human-comparison benchmark result.
- **llama-swap:** config generation and packaged setup are present; runtime core/heavy group eviction remains unverified on real hardware.
- **Constrained decoding:** code generates/sends schema and grammar-related constraints, but end-to-end GBNF constrained decoding against the live configured model is unverified.
- **RAG:** local persistent Chroma snapshots and structured FTS retrieval have been exercised, including a controlled replay from a saved scan observation. The 110-question candidate probe remains weak and its expected references have not been independently reviewed; citation membership does not establish that a source supports a claim. A fresh-machine index build and broad retrieval quality remain unverified.
- **Hash embeddings:** explicit degraded hash retrieval is available with a separate collection and reduced retrieval quality. Its CPU-incompatibility fallback path has simulated-failure coverage only, not testing on incompatible physical hardware.
- **Interfaces:** FastAPI and client code are present. A real PyWebView desktop launch and a real SSH TUI session remain unverified. A standalone backend/API smoke test on a fresh machine is also outstanding.
- **Packaging:** no packaged executable build recipe/spec or fresh-machine install has been completed.
- **Hardware:** no real GPU offload, VRAM placement, or full model-swap performance measurement has been confirmed on the target hardware.
- **Supply chain:** local model files have configured SHA256 checks, but their HF revisions are not pinned in YAML. The abliterated auxiliary model's repository provenance is unresolved. Recheck the pinned `diskcache==5.6.3` advisory in [`docs/SECURITY_NOTES.md`](docs/SECURITY_NOTES.md) before releases; its status is time-sensitive and this README does not assert that the advisory has cleared.
- **Licensing:** the repository currently has no root project `LICENSE` or third-party notices file. Review [License](#license) before redistribution.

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
python -m pip install -e ".[dev,rag,ui,tui]"
python -c "import framework; print(framework.__file__)"
python -m pytest -v
```

The supported interpreter range is `>=3.11,<3.14`; use the matching `py -3.11`, `py -3.12`, or `py -3.13` command. Run the standalone diagnostic with:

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

The repository does not currently contain a root `LICENSE` or `NOTICE`/`THIRD_PARTY_LICENSES` file. No project-level redistribution license is stated here. The models have separate terms; check each source and exact revision before use or redistribution:

| Referenced model | License information |
|---|---|
| Qwen3-4B-Instruct-2507, Qwen3-4B-Thinking-2507, Qwen3-1.7B | Qwen model cards identify Apache-2.0; see [Qwen3-4B-Instruct-2507](https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507), [Qwen3-4B-Thinking-2507](https://huggingface.co/Qwen/Qwen3-4B-Thinking-2507), and [Qwen3-1.7B](https://huggingface.co/Qwen/Qwen3-1.7B). |
| WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B | The source/model repo reports Apache-2.0: [WhiteRabbitNeo model card](https://huggingface.co/WhiteRabbitNeo/WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B). Review its full card and the quantized repository terms. |
| Nomic Embed v1.5 | Apache-2.0 metadata: [Nomic GGUF repository](https://huggingface.co/nomic-ai/nomic-embed-text-v1.5-GGUF). |
| Meta Llama 3.1 8B Instruct abliterated auxiliary file | Llama 3.1 Community License terms apply to the base family ([license](https://www.llama.com/llama3_1/license/)). The exact abliterated source is unresolved between candidate repositories; the project has not established which repository produced the locally pinned file or recorded its license provenance. |

Foundation-Sec-8B is not currently configured or bundled. The project should add its own license and third-party notices before publishing a release.

## Credits

Project Leon builds on the Qwen team’s Qwen models, WhiteRabbitNeo’s cybersecurity-tuned model, and Nomic AI’s embedding model. Runtime and interface components include [llama.cpp](https://github.com/ggml-org/llama.cpp), [llama-swap](https://github.com/mostlygeek/llama-swap), FastAPI, Textual, Click, and [pywebview](https://pywebview.flowrl.com/).
