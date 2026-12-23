# Project Leon Engineering Readiness

Status reviewed against the authorized CTF/lab and local multi-agent goal. **Present** means code exists; **partial** means a related control exists but the checklist behavior is not complete; **operational** means it requires deployment measurements; **missing** means the project vision still needs implementation.

The local profile pins the existing Qwen3 and WhiteRabbitNeo GGUF files by relative filename and SHA256; an explicit configured `models_dir` wins over `CYBER_AGENT_MODELS_DIR`, with platformdirs user data as the fallback. Runtime calls use llama-server through llama-swap. The packaged binaries and model-group behavior still require an end-to-end test on supported hardware.

## Model and inference

| Item | Status | Evidence / remaining work |
|---|---|---|
| Router answers within 2–3 seconds | Operational | Router latency is recorded in `data/eval_logs.db`; no hardware-specific SLO is asserted or benchmarked. |
| Full GPU offload, no CPU fallback | Partially working | Generated llama-server commands request `-ngl 99`; actual VRAM placement is not verified in this environment. |
| Per-model context matched to role | Present, operationally unmeasured | Per-alias `model_contexts` sets orchestrator/fast/general/cleaner to 4k and reasoner/coder to 8k. Tune against available memory. |
| llama-swap core/heavy groups evict under load | Implemented, unverified | Config generation and pinned binary setup exist; runtime eviction still needs a hardware test. |
| Cold-swap time per heavy model | Operational | Needs target-host measurements; no resident model management or latency benchmark exists here. |

## State and memory

| Item | Status | Evidence / remaining work |
|---|---|---|
| Shared append-only state every agent reads | Present | `TaskStateStore` is append-only in SQLite; each task dispatch reads its bounded summary first. |
| Tried commands, raw results, hypotheses, ruled-out paths | Partial | Parser tool calls/results and model results are stored. The framework has no structured hypothesis/ruled-out output contract yet. |
| Summarize state instead of forwarding raw history | Present | Agents receive compact summaries; compaction runs at the configured interval (15 events by default) while raw history remains. |
| State survives model swaps/restarts | Present for API tasks | SQLite state persists; queued requests are re-queued at startup, while running or approval-waiting requests become interrupted/review-required and are not replayed. llama-swap owns model residency. |

## Tool execution and verification

| Item | Status | Evidence / remaining work |
|---|---|---|
| Tool allowlist validation | Present | Supplied-evidence parsers and registered live tools use fixed capability grants and dispatcher enforcement; there is no general shell tool. Live tools are separately opt-in. |
| Tool output treated as untrusted data | Present | Agent prompt fences context as untrusted data and escapes forged boundary markers. |
| Deterministic verification | Present for supported checks | Parser result shapes, TCP port reachability, HTTP status, file presence, and bounded flag formats have code-level checks. These checks do not prove exploitability. |
| Flag discovery and extraction | Missing | A bounded flag-format verifier exists, but the framework has no autonomous flag discovery/extraction workflow. |
| Per-tool timeout/retry policy | Present for current tools | YAML sets parser-specific timeouts (10s Nmap XML, 20s logs, 30s PCAP); automatic retries are fixed at zero. |

## Speed engineering

| Item | Status | Evidence / remaining work |
|---|---|---|
| Parallel independent recon | Present for independent agent analysis | The API can run explicitly selected agents concurrently; sequential pipelines remain ordered. Registered Nmap/Gobuster/Nikto tools are available only when live execution is explicitly enabled and scoped. |
| Cache repeated lookup/tool output | Partial | Per-agent RAG queries and verified parser outputs are cached with bounded LRU stores; no live CVE lookup exists. |
| Pre-warm resident models at startup | Present for resident router | FastAPI startup sends a short schema-constrained warm-up request with `keep_alive=-1`; specialist models remain on-demand. |
| Completion time vs Cybench human baselines | Missing / operational | No Cybench task adapter or baseline dataset is included. |

## Loop and runaway control

| Item | Status | Evidence / remaining work |
|---|---|---|
| Hard task step ceiling | Present | Tasks default to 12 agent steps, with a hard configuration cap of 24; parallel reservations are atomic. |
| Hard command retry ceiling | Present | There are no automatic command retries; tools are parsers only. |
| Repetition detector | Partial | Identical tool requests are blocked within a run; broader semantic repeated-reasoning detection is absent. |
| Cost/token budget | Partial | Per-call requested output limits and numeric backend usage diagnostics exist. There is no atomic task-wide token/compute budget, and usage is not surfaced as a task total. |

## RAG and knowledge

| Item | Status | Evidence / remaining work |
|---|---|---|
| Retrieval scoped per agent | Present | Each configured agent has one named RAG source. |
| Retrieved chunks limited to a few hundred tokens | Present | Each retrieved chunk is capped at 1,800 characters (roughly a few hundred tokens). |
| Verify CVE/technique against local RAG before action | Partial | Citation IDs are checked against the records retrieved for that turn. This checks membership, not semantic support or entailment. |
| RAG freshness process | Present | Versioned snapshots and `cyber-agent refresh-rag` are documented. |

## Scope and safety

| Item | Status | Evidence / remaining work |
|---|---|---|
| Operator and per-task target scope | Implemented; operationally partial | The configured operator CIDR allowlist fails closed. Task IP/CIDR scope narrows that allowlist before registered execution and deterministic network checks. |
| Human approval before consequential operations | Present for registered risky tools | Exploitation-class registered tools require the API's ApprovalGate; rejection is terminal and tested across direct, pipeline, and parallel submission paths. |
| Isolated test network/VM | Operational | Deployment topology is operator-owned and documented; this workspace cannot verify it. |

## Observability and reliability

| Item | Status | Evidence / remaining work |
|---|---|---|
| Timestamped decision/tool/model trace | Present | Hash-chained events contain route decisions, model-call diagnostics, tool inputs/results, and latency. Task state stores agent and tool results, which can include sensitive prompt-derived evidence. |
| Dashboard, active agent, VRAM, step count | Partial | Authenticated `/status` exposes active agents/steps and llama-swap running-model data; no visual dashboard. |
| Failure classification | Partial | Stable classes cover model errors, invalid results, repeated calls, and exhausted fallback chains; routing latency and GPU failures remain operational signals. |
| Constrained generation schema/grammar | Implemented, runtime unverified | Router sends a JSON Schema through llama-server chat completions and saves generated GBNF artifacts; actual constrained decoding needs a live model test. |
| Explicit per-agent fallback chains | Present | YAML lists ordered fallback agents; exhaustion marks the result for human review. |
| Periodic state compaction | Present | Compaction runs every 15 events by default and leaves the append-only source history intact. |
| Keep planner reasoning out of execution context | Present | Orchestrator module is a deterministic plan validator; its returned plan is distinct from model hidden reasoning. Agent output strips `<think>` blocks. |
| Idempotency-aware retries | Present for current tools | Parser tools are read-only and are never automatically retried. Any future state-changing tool requires a separate approval/retry policy. |
| Resume work after restart | Present for queued API tasks | Queued requests resume on FastAPI startup. Work that was running or waiting for approval is marked for review and is not replayed. CLI process recovery is not implemented. |
| YAML agent registry | Partial | YAML selects model, role, RAG, tools, pipelines, contexts, fallbacks, and generated llama-swap model groups. Router schema remains code-defined. |

## Work added in this change set

The existing reliability work covers per-alias context, bounded/cached retrieval, shared task state and compaction, tagged/verified parser results, schema-constrained routing, YAML role/fallback configuration, parallel analysis, startup prewarming, task recovery, and control limits. A CTF analysis specialist, configured pipeline, and opt-in registered WSL tool path are present. Host-specific speed, GPU placement, model quality, and task benchmarks remain deployment checks. WSL/Linux tool resource controls now include cgroup and `prlimit` caps; packaged executable build recipe, token/cost caps, and semantic repeated-reasoning detection remain open.

The hardening work completed after the December 3 assessment adds request-body limits, per-task approval binding and serialization, workspace-confined API file checks, complete task history in reports, RAG custom-config handling, citation membership checks, evaluation regression/schema checks, and per-tool plus aggregate resource caps. API shutdown drains active workers before closing shared resources. Docker now runs as a non-root UID by default, and CI builds the image and checks its runtime UID. The local Windows workspace cannot run Docker, so that container job has not yet been exercised here.

## Open items after hardening pass â€” 2026-12-23

- Shutdown waits for active work to finish; it does not terminate an in-flight model request or force-stop every tool process immediately. Tool wall timeouts and cgroup limits still apply, but graceful shutdown may wait for a backend that does not return.
- Per-task token/compute budgets and a surfaced task usage total are absent. Existing per-call output limits and backend usage diagnostics do not provide an aggregate enforcement boundary.
- Repetition detection handles identical calls, not semantically equivalent reasoning with different payloads. Generic normalization could merge distinct targets or queries, so this needs tool-specific semantics and evidence before implementation.
- The 110-question RAG set still lacks independently reviewed relevance labels; citation membership checks do not establish claim support. Labels and entailment criteria require domain review.
- Task and audit databases are append-only and have no automatic retention/pruning policy. They can contain sensitive prompts, targets, and evidence; operators must protect storage and manage backups.
- Updated WSL/Linux helpers need to be reprovisioned on deployed hosts. No full registered-tool soak test, cross-platform Docker bind-mount test, or current hosted CI result for this branch is recorded.
- Dependency vulnerability auditing and long-duration memory/worker soak testing remain operational verification tasks.

## Updated assessment — 2026-12-03

This section supersedes earlier rows where the checked-in implementation and December 3 handoff have moved on.

| Priority | Current status | Verified facts | Remaining issue classification |
|---|---|---|---|
| Autonomous CTF investigation | Partial | Existing API routes into configured agents and pipelines. The pipeline records a bounded structured plan, step outcomes, evidence references, and a report that separates model assertions from deterministic checks. A mocked API workflow exercises these paths. A real local `mr.robot` pipeline executed a sandboxed scan and model stages, but its report remained review-required because retrieval and citations were inadequate. A focused follow-up now suppresses pre-scan recon retrieval and derives downstream RAG queries from successful normalized open-service facts. | **Incomplete integration:** plan steps are derived from the selected fixed route; evidence does not yet cause the orchestrator to revise later actions. **Operationally unverified:** the corrected retrieval path has not been retested against a real investigation; no accepted end-to-end CTF report has been demonstrated. |
| Reliable controlled tool execution | Improved; operationally partial | Registered invocations retain fixed argument templates, approval gates, Safe Mode, and the Kali WSL Bubblewrap/nftables adapter. A per-task IP/CIDR target now narrows the configured operator allowlist, including parallel workers. Fallback agents receive only the intersection of the original agent's grants and their own grants. Nonzero exits, timeouts, and parse failures produce distinct failed outcomes; a failed tool attempt keeps a later fallback result review-required. Cgroup and `prlimit` controls cap each tool tree and aggregate tool usage. Unit tests and a WSL cgroup attachment smoke test cover resource enforcement. | **Operationally partial:** rerun the WSL/Linux sandbox provisioning script to install the updated helper; a full registered-tool run was not performed. |
| Intelligent RAG and evidence verification | Partial | Retrieval remains agent-scoped and snapshot-versioned. Follow-up scan stages now query from normalized tool observations and record a query hash/source in the audit and structured report. A fixture test verifies the path from scan fact to retrieved record to exact citation resolution. A controlled replay of the saved scan observation also passed through current local snapshots and both downstream agents with exact citation membership; it used a scripted backend and did not access the target. | **Confirmed limitation:** citation membership does not establish that a source supports a claim. **Insufficient testing:** the 110-question set has no independently reviewed relevance labels. The saved December 3 real trace predates the focused retrieval fix; a real retest and citation/entailment review remain outstanding. |

### Regression checks for previously completed controls

- Parallel agent failures remain visible in the API task result (`tests.test_p0_parallel`).
- Operator approval rejection remains terminal across direct, pipeline, and parallel requests (`tests.test_p0_approval`).
- Nested scoped-RAG snapshot changes invalidate the agent cache (`tests.test_p0_rag_cache`).
- Startup marks interrupted work for review instead of replaying it (`tests.test_api`, `tests.test_task_state`).
- Custom flag regex validation rejects backtracking features and retains common flag formats (`tests.test_verifier`).

The supported Windows CPython 3.12 command `python -m unittest discover -s tests -q` passed **250 tests, 6 skipped** after the retrieval and citation fixture checks. `python -m pip check` found no broken requirements; `python -m compileall -q framework ui tests` and `git diff --check` exited successfully. This is local evidence, not hosted CI.

### Boundaries and unresolved implementation

- Task scopes are IP literals or CIDRs contained by the operator allowlist. Descriptive targets grant an empty network scope. Tool target hostnames remain rejected by the executor's IP/CIDR policy.
- The new plan is a validated representation of the operator-selected agent, pipeline, or parallel route. It is not a new model planner, and it does not implement evidence-driven route changes or autonomous exploitation.
- The WSL/Linux helper applies per-tool cgroup caps (2 GiB memory, 2 CPUs, 32 processes), aggregate tool caps (4 GiB, 4 CPUs, 64 processes), and per-process `prlimit` bounds. It also retains a per-tool wall timeout, a 1 MiB output cap, fail-closed egress policy, and a process namespace. These caps do not bound API/model runtime outside the registered-tool cgroup.
- No real target scan was run during this implementation pass. The integration test uses a mocked sandbox; its local file check is deterministic fixture verification, not CTF verification.
- The latest recorded hosted CI run [47125930675](https://github.com/sayedali121921/project-leon-framework/actions/runs/47125930675) passed all eight jobs on `origin/main` commit `06ae2c55a4a2b8517ed69529484507320aff0865`: Ubuntu and Windows on Python 3.11, 3.12, and 3.13, plus native and wheel jobs. Local `main` is five commits ahead at `0441e79`; those local commits have no hosted result recorded here.

## Saved scan observation replay - 2026-12-03

The saved API trace was replayed from its normalized Nmap result through the current `vuln_triage` and `report_writer` agents. The replay reused the current local CVE and structured-catalog snapshots, derived the query `Apache httpd` from open-service facts, and ran with tool execution disabled and a scripted model backend. Both stages returned successfully and each exact citation resolved to a record retrieved in that stage. The two prior port-open verification results were carried forward from the saved trace, not repeated.

The local replay audit's event hash chain verified. Its audit database and structured output are retained only in the ignored local evaluation workspace, not in this repository. This confirms pipeline/RAG/citation wiring against current snapshots. It does not evaluate a live model, prove citation entailment or CVE applicability, retest the target, or demonstrate an accepted CTF investigation.

## Fresh authorized scan retest - 2026-12-03

A new API task ran one registered Nmap call against `authorized isolated lab host` with the temporary allowlist restricted to that exact CIDR and the task grant restricted to Nmap. XML parsing succeeded, but all five selected ports (22, 80, 443, 8080, 31337) were filtered. No service or version was confirmed. The model requested an identical second scan; the watchdog blocked it. The recon response also included an archive citation despite retrieval being deferred, so that text was not treated as verified evidence.

The task failed with `sqlite3.ProgrammingError` as `vuln_triage` began; consequently no final report or deterministic port checks were produced. A local worker-thread reproduction confirmed that `StructuredJSONLRAG`'s in-memory SQLite connection was bound to the API startup thread. The adapter now permits cross-thread queries and serializes FTS access, with regression coverage in `tests/test_structured_catalog.py`. Focused tests passed (5); the full suite passed (251 run, 6 skipped).

The audit chain verified. The captured trace is retained in the ignored local handoff workspace. This retest did not demonstrate a complete CTF investigation or verify any vulnerability. No second scan was made.
