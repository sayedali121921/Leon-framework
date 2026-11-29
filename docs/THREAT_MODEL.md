# Threat model and deployment boundary

## Intended use

Project Leon is built for authorized CTF competitions, isolated security labs, and security analysis. The operator is responsible for confirming permission and defining scope. A target string in a task is descriptive metadata today; it is not a technical target allowlist because the built-in tools do not initiate network requests.

## What currently runs

- All model inference uses a local Ollama endpoint, a loopback llama.cpp server, or the explicitly configured Docker host gateway for a same-machine container. Remote model URLs fail configuration validation.
- SQLite task and event databases, RAG snapshots, model files, and inputs are local application data.
- The fixed tool catalog parses user-supplied Nmap XML, logs, and PCAP. It does not scan, exploit, brute-force credentials, or make changes to targets.
- The API defaults to loopback and rejects wildcard/public binds. A private bind can be used to connect an SSH TUI client to the host. API tokens are required.
- The pywebview GUI connects only to loopback. Use the TUI over SSH for a remote client to the machine doing inference.
- Routing, confidence, RAG versions, tool activity, approval decisions, and errors are recorded in local SQLite audit/state stores.

## Controls and limits

- Agent capabilities and tool names come from a YAML registry. The dispatcher validates the tool and payload before launching a fixed argv-only worker.
- Log and PCAP paths are confined to `data/inputs/`; parser inputs and execution times are bounded.
- Tool output and retrieved text are treated as untrusted data. Prompt wording is a supporting control, not a security boundary.
- The watchdog limits steps and repeated calls. Code-level verification checks structured parser results; it does not establish that a remote target behaved in a particular way.
- Approval checkpoints are available to workflows, but no active network or exploitation tool currently invokes them. Adding such a tool requires explicit scope enforcement, deterministic result checks, bounded execution, audit logging, and human approval appropriate to its risk.
- The child worker shares the service user's permissions and is not a full OS sandbox. On Windows the Python fallback has no kernel-enforced memory or CPU limits.

## Known limits

- There is no llama-swap integration; Ollama manages model loading and eviction.
- The router, planner, and specialists are configured to local model aliases, but actual GPU placement and quality depend on the host's Ollama configuration and hardware.
- API authentication is a shared static token. Private-interface access should be limited to trusted SSH/VPN clients.
- Local databases may contain prompts, targets, and evidence. Protect and back them up as sensitive data.
- A model can be wrong or manipulated by supplied challenge content. Verify factual claims from tool results and keep retrieved/tool text inert.
- Active pentest workflows, target CIDR controls, flag-format verification, and a standalone executable release build are not implemented yet. See `ENGINEERING_READINESS.md`.

## Operating guidance

1. Use only competition-provided or explicitly authorized lab material.
2. Keep Ollama and llama.cpp endpoints on the local machine. Do not configure cloud inference.
3. Keep the API on loopback unless an SSH/TUI workflow needs a specific private interface; never use a wildcard or public bind.
4. Limit `data/inputs/` to files approved for analysis and avoid running under an administrator account.
5. Review model output and the local audit trail. Confidence is a routing signal, not proof.
6. Before adding active tools, implement target restrictions and approvals in code, not only in prompts.
