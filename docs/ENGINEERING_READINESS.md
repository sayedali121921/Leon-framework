# Project Leon Engineering Readiness

Status reviewed against the authorized CTF/lab and local multi-agent goal. **Present** means code exists; **partial** means a related control exists but the checklist behavior is not complete; **operational** means it requires deployment measurements; **missing** means the project vision still needs implementation.

The current onboarding tiers use a 1.7B router and Qwen Coder models; they do not match the target Qwen3-4B orchestrator and WhiteRabbitNeo specialist stack. Ollama manages residency today, and no llama-swap backend is configured.

## Model and inference

| Item | Status | Evidence / remaining work |
|---|---|---|
| Router answers within 2–3 seconds | Operational | Router latency is recorded in `data/eval_logs.db`; no hardware-specific SLO is asserted or benchmarked. |
| Full GPU offload, no CPU fallback | Operational | Runtime uses Ollama; this repository does not own GPU placement or llama.cpp logs. Verify in the model server for each model. |
| Per-model context matched to role | Present, operationally unmeasured | Per-alias `model_contexts` sets router/fast to 4k, reasoner to 16k, and coder/general to 8k. Tune against available memory. |
| llama-swap exclusive groups evict under load | Missing / operational | No llama-swap integration exists; Ollama owns model residency. |
| Cold-swap time per heavy model | Operational | Needs target-host measurements; no resident model management or latency benchmark exists here. |

## State and memory

| Item | Status | Evidence / remaining work |
|---|---|---|
| Shared append-only state every agent reads | Present | `TaskStateStore` is append-only in SQLite; each task dispatch reads its bounded summary first. |
| Tried commands, raw results, hypotheses, ruled-out paths | Partial | Parser tool calls/results and model results are stored. The framework has no structured hypothesis/ruled-out output contract yet. |
| Summarize state instead of forwarding raw history | Present | Agents receive compact summaries; compaction runs at the configured interval (15 events by default) while raw history remains. |
| State survives model swaps/restarts | Present for API tasks | SQLite state persists; unfinished API requests are re-queued at startup. Model swaps are owned by Ollama. |

## Tool execution and verification

| Item | Status | Evidence / remaining work |
|---|---|---|
| Tool allowlist validation | Present | Fixed `KNOWN_TOOLS`, agent capabilities from YAML, and dispatcher enforcement; no shell tool exists. |
| Tool output treated as untrusted data | Present | Agent prompt fences context as untrusted data and escapes forged boundary markers. |
| Deterministic verification | Present for parser tools | Nmap, log, and PCAP result shapes/counts are checked in code. There are no HTTP/port/exploit tools to verify. |
| Competition-specific flag regex | Missing | No CTF flag discovery or exploitation verifier exists. |
| Per-tool timeout/retry policy | Present for current tools | YAML sets parser-specific timeouts (10s Nmap XML, 20s logs, 30s PCAP); automatic retries are fixed at zero. |

## Speed engineering

| Item | Status | Evidence / remaining work |
|---|---|---|
| Parallel independent recon | Present for independent agent analysis | The API can run explicitly selected agents concurrently; sequential pipelines remain ordered. No active network recon tool exists. |
| Cache repeated lookup/tool output | Partial | Per-agent RAG queries and verified parser outputs are cached with bounded LRU stores; no live CVE lookup exists. |
| Pre-warm resident models at startup | Present for resident router | FastAPI startup sends a short schema-constrained warm-up request with `keep_alive=-1`; specialist models remain on-demand. |
| Completion time vs Cybench human baselines | Missing / operational | No Cybench task adapter or baseline dataset is included. |

## Loop and runaway control

| Item | Status | Evidence / remaining work |
|---|---|---|
| Hard task step ceiling | Present | Tasks default to 12 agent steps, with a hard configuration cap of 24; parallel reservations are atomic. |
| Hard command retry ceiling | Present | There are no automatic command retries; tools are parsers only. |
| Repetition detector | Partial | Identical tool requests are blocked within a run and fallback exhaustion/step limits require review; broader repeated reasoning detection is absent. |
| Cost/token budget | Missing | Token usage and per-task compute budgets are not tracked. |

## RAG and knowledge

| Item | Status | Evidence / remaining work |
|---|---|---|
| Retrieval scoped per agent | Present | Each configured agent has one named RAG source. |
| Retrieved chunks limited to a few hundred tokens | Present | Each retrieved chunk is capped at 1,800 characters (roughly a few hundred tokens). |
| Verify CVE/technique against local RAG before action | Partial | RAG is local-only and scoped, but citations are not mechanically checked; no action tools exist. |
| RAG freshness process | Present | Versioned snapshots and `cyber-agent refresh-rag` are documented. |

## Scope and safety

| Item | Status | Evidence / remaining work |
|---|---|---|
| Hardcoded target/IP allowlist | Missing for active operations | The target field is descriptive; current parser tools do not contact targets. Enforce target restrictions before adding active tools. |
| Human approval before consequential operations | Partial | API approval checkpoints and client dialogs exist, but no active operation currently invokes them. |
| Isolated test network/VM | Operational | Deployment topology is operator-owned and documented; this workspace cannot verify it. |

## Observability and reliability

| Item | Status | Evidence / remaining work |
|---|---|---|
| Timestamped decision/tool/model trace | Present | Hash-chained events contain route decisions, raw model replies, tool inputs/results, and latency; task state also stores tool/model results. |
| Dashboard, active agent, VRAM, step count | Partial | Authenticated `/status` exposes active agents/steps and raw Ollama loaded-model data (including VRAM fields when supplied); no visual dashboard. |
| Failure classification | Partial | Stable classes cover model errors, invalid results, repeated calls, and exhausted fallback chains; routing latency and GPU failures remain operational signals. |
| Constrained generation schema/grammar | Present for Ollama router | Router sends a JSON schema using Ollama `format`; parser checks remain in code. No GBNF file interface is needed by this backend. |
| Explicit per-agent fallback chains | Present | YAML lists ordered fallback agents; exhaustion marks the result for human review. |
| Periodic state compaction | Present | Compaction runs every 15 events by default and leaves the append-only source history intact. |
| Keep planner reasoning out of execution context | Present | Planner module is a deterministic plan validator; its returned plan is distinct from model hidden reasoning. Agent output strips `<think>` blocks. |
| Idempotency-aware retries | Present for current tools | Parser tools are read-only and are never automatically retried. Any future state-changing tool requires a separate approval/retry policy. |
| Resume work after restart | Present for API tasks | Saved queued/running requests are re-enqueued on FastAPI startup. CLI process recovery is not implemented. |
| YAML agent registry | Partial | YAML selects model, role, RAG, tools, pipelines, contexts, and fallbacks. Ollama has no llama-swap groups; router schema is code-defined rather than a grammar file. |

## Work added in this change set

The existing reliability work covers per-alias context, bounded/cached retrieval, shared task state and compaction, tagged/verified parser results, schema-constrained routing, YAML role/fallback configuration, parallel analysis, startup prewarming, task recovery, and control limits. A CTF analysis specialist and pipeline are configured. Host-specific speed, GPU placement, model quality, and task benchmarks remain deployment checks. A llama-swap controller, active lab tools, technical target allowlists, CTF flag verification, packaged executable build recipe, token/cost caps, and general repeated-reasoning detection remain open.
