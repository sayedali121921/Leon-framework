# Model and Agent Engineering Readiness

Status reviewed against the current defensive, local-first architecture. **Present** means code exists; **partial** means a related control exists but the checklist behavior is not complete; **operational** means it requires deployment measurements; **out of scope** means it would change the project's parser-only defensive boundary.

## Model and inference

| Item | Status | Evidence / remaining work |
|---|---|---|
| Router answers within 2–3 seconds | Operational | Router latency is recorded in `data/eval_logs.db`; no hardware-specific SLO is asserted or benchmarked. |
| Full GPU offload, no CPU fallback | Operational | Runtime uses Ollama; this repository does not own GPU placement or llama.cpp logs. Verify in the model server for each model. |
| Per-model context matched to role | Missing | `OllamaBackend` applies one 8192-token default to every alias. Add per-alias settings. |
| llama-swap exclusive groups evict under load | Out of scope / operational | No llama-swap integration exists; Ollama owns model residency. |
| Cold-swap time per heavy model | Operational | Needs target-host measurements; no resident model management or latency benchmark exists here. |

## State and memory

| Item | Status | Evidence / remaining work |
|---|---|---|
| Shared append-only state every agent reads | Partial | SQLite `EventLogger` is append-only and hash-chained, but agent runs do not consume a state summary. |
| Tried commands, raw results, hypotheses, ruled-out paths | Partial | Events can store arbitrary detail, but tool results and structured hypotheses are not consistently recorded. |
| Summarize state instead of forwarding raw history | Missing | Pipeline forwards prior response text; no task-state compaction exists. |
| State survives model swaps/restarts | Partial | SQLite event/task stores persist, but task execution does not resume after a process restart. |

## Tool execution and verification

| Item | Status | Evidence / remaining work |
|---|---|---|
| Tool allowlist validation | Present | Fixed `KNOWN_TOOLS`, agent capabilities from YAML, and dispatcher enforcement; no shell tool exists. |
| Tool output treated as untrusted data | Present | Agent prompt fences context as untrusted data and escapes forged boundary markers. |
| Deterministic verification | Partial | Parser output is parsed as JSON objects; there is no shared result-verifier interface. |
| Competition-specific flag regex | Out of scope | No CTF flag discovery or exploitation workflow exists. |
| Per-tool timeout/retry policy | Partial | Sandbox has a 10-second timeout and no retries; policies are not configurable per tool. Current parsers are read-only. |

## Speed engineering

| Item | Status | Evidence / remaining work |
|---|---|---|
| Parallel independent recon | Out of scope / missing | No active recon tools; current pipelines are sequential and pass findings downstream. |
| Cache repeated lookup/tool output | Missing | Local RAG query results are not cached; no live CVE lookup exists. |
| Pre-warm resident models at startup | Partial | Router requests `keep_alive=-1` on its first route; specialists are loaded lazily by Ollama. |
| Completion time vs Cybench human baselines | Out of scope / operational | No Cybench task adapter or baseline dataset is included. |

## Loop and runaway control

| Item | Status | Evidence / remaining work |
|---|---|---|
| Hard task step ceiling | Partial | An agent can make at most one model tool-call round trip; pipelines have no configured maximum length. |
| Hard command retry ceiling | Present | There are no automatic command retries; tools are parsers only. |
| Repetition detector | Missing | No repeated-approach detection or human-review state exists. |
| Cost/token budget | Missing | Token usage and per-task compute budgets are not tracked. |

## RAG and knowledge

| Item | Status | Evidence / remaining work |
|---|---|---|
| Retrieval scoped per agent | Present | Each configured agent has one named RAG source. |
| Retrieved chunks limited to a few hundred tokens | Missing | Result count is bounded, but chunk size is not. |
| Verify CVE/technique against local RAG before action | Partial | RAG is local-only and scoped, but citations are not mechanically checked; no action tools exist. |
| RAG freshness process | Present | Versioned snapshots and `cyber-agent refresh-rag` are documented. |

## Scope and safety

| Item | Status | Evidence / remaining work |
|---|---|---|
| Hardcoded target/IP allowlist | Out of scope | No network-targeting tool exists; configured API bind addresses reject wildcard/public binds. |
| Human approval before escalation/destructive action | Out of scope | No privilege escalation, exploitation, or destructive tool exists. |
| Isolated test network/VM | Operational | Deployment topology is operator-owned and documented; this workspace cannot verify it. |

## Observability and reliability

| Item | Status | Evidence / remaining work |
|---|---|---|
| Timestamped decision/tool/model trace | Partial | Router, agent and orchestration events are timestamped; raw tool output and model text are not logged. |
| Dashboard, active agent, VRAM, step count | Partial | Authenticated `/status` exposes loaded Ollama model data and agents; no active task, VRAM normalization, or step counter. |
| Failure classification | Missing | Events have coarse statuses but no stable timeout/verification/loop/routing failure classes. |
| Constrained generation schema/grammar | Partial | Tool calls have JSON schemas; router asks for JSON in its prompt and validates afterward. No GBNF/JSON-schema output constraint is passed to the backend. |
| Explicit per-agent fallback chains | Missing | Router has a general fallback, but failed specialist runs have no configured recovery chain. |
| Periodic state compaction | Missing | No compaction pass or compact state snapshot exists. |
| Keep planner reasoning out of execution context | Present | Planner module is a deterministic plan validator; its returned plan is distinct from model hidden reasoning. Agent output strips `<think>` blocks. |
| Idempotency-aware retries | Present for current tools | Parser tools are read-only and are never automatically retried. Any future state-changing tool requires a separate approval/retry policy. |
| Resume work after restart | Partial | Task records persist, but queued/running work is not resumed or reconciled on startup. |
| YAML agent registry | Partial | Model/RAG/tool assignments and pipelines are YAML-driven; role implementations/prompts are Python registries. |

## Work added in this change set

The accompanying commits address concrete, architecture-compatible gaps: per-alias context configuration, bounded/cached local retrieval, shared task-state summaries, tool/result trace events, and task recovery/limits where feasible. Host-specific model speed, GPU placement, network isolation and external benchmark claims remain deployment checks.
