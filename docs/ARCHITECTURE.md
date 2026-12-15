# Architecture

Project Leon runs the interface, task orchestration, model calls, retrieval, and task state on one host. The GUI, TUI, and CLI share one local REST/WebSocket API. A TUI client may connect to that host over SSH or a private interface; inference stays local through llama-swap and llama-server.

```text
GUI (pywebview) / TUI / CLI
            │
      REST + WebSocket API
            │
  Router → YAML agent registry → local model backend
            │            ├── scoped local RAG
            │            ├── parser dispatcher → bounded parser worker
            │            └── opt-in registered tools → target-scope checks → Kali WSL / native Linux sandbox
            └── SQLite task state and audit events
```

## Runtime flow

1. A client submits a task with a concrete target/scope label and an optional preset, agent, or pipeline.
2. The router selects a configured agent using schema-constrained output and a confidence threshold. Low confidence escalates or requests review.
3. The selected agent reads bounded task state, retrieves only its configured local collections, and receives schemas only for its granted tools.
4. Tool calls are checked against agent grants and the tool registry. Parser tools analyze supplied Nmap XML, logs, and PCAP files. When live tools are explicitly enabled for the API and the task is outside Safe Mode, API startup adds registered reconnaissance tools (Nmap, Gobuster, and Nikto) to `ctf_analyst` and the configured `recon` agent. Approval-gated Hydra tools remain limited to agents with that grant. Target CIDR scope is checked before execution. Windows uses the WSL sandbox; Linux uses the native Linux sandbox runner. macOS live-tool execution is unsupported.
5. The task result and routing, model, tool, approval, and verification events are persisted locally. Interrupted API tasks can be recovered from the task store.

## Agents and model residency

`framework/config/agents.yaml` is the source of agent roles, model aliases, templates, fallback chains, RAG scope, and tool grants. `framework/config/local.yaml` pins each GGUF path and SHA256. The packaged runtime generates a llama-swap config with a persistent, non-swapping core group and a mutually swapping heavy group. The llama-server command sets the configured context and `-ngl 99`; actual offload still depends on a compatible GPU build and available VRAM.

The `ctf_analyst` specializes in challenge analysis and receives no executable live-tool grant by default. The API adds a reconnaissance-only grant when live tools are enabled at startup. The system must not report that an action occurred unless its output is actually present and verified.

## Reliability and trust boundaries

- SQLite state and audit history persist independently of model context.
- Compaction, step/repetition limits, fallback chains, and confidence routing bound orchestration.
- Tool output is fenced as untrusted data; command execution is restricted to a fixed worker argv policy.
- Verification checks are code-level and specific to supported result types; they do not establish that a vulnerability is exploitable.
- Approval gates pause tasks for a human decision where the caller requests a checkpoint.
- Model hosts are validated as local. API access may be made available to a private SSH client, with API binding restrictions documented in the threat model.

The parser worker is a same-user child process, not an OS isolation boundary. See the threat model and engineering readiness checklist for details.

## Extension points

Add or change an agent by editing the YAML registry and its prompt template. A new tool requires a fixed implementation, strict inputs, agent grants, command policy, deterministic verifier, timeout/watchdog handling, audit events, and—when risk requires it—an approval checkpoint. Do not add a generic model-controlled shell tool.
