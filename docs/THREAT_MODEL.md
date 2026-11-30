# Threat model and deployment boundary

## Intended use

Project Leon is built for authorized CTF competitions, isolated security labs, and security analysis. The operator is responsible for confirming permission and configuring the lab CIDR allowlist. The registered-tool executor is a separate, opt-in subprocess path and is not yet wired into the orchestrator or any user interface.

## What currently runs

- All model inference uses a local llama-swap proxy and llama.cpp server. The default endpoint is loopback; `host.docker.internal` is accepted only for a same-host Docker deployment. Remote model URLs fail configuration validation.
- SQLite task and event databases, RAG snapshots, model files, and inputs are local application data.
- The fixed parser catalog parses user-supplied Nmap XML, logs, and PCAP. A separate registered-tool subprocess executor exists, but it defaults to disabled and is not connected to the API, GUI, TUI, CLI task flow, or agent tool calls. Tests use only local commands; no lab target has been scanned through this path.
- The API defaults to loopback and rejects wildcard/public binds. A private bind can be used to connect an SSH TUI client to the host. API tokens are required.
- The pywebview GUI connects only to loopback. Use the TUI over SSH for a remote client to the machine doing inference.
- Routing, confidence, RAG versions, tool activity, approval decisions, and errors are recorded in local SQLite audit/state stores.

## Controls and limits

- Agent capabilities and tool names come from a YAML registry. The dispatcher validates the tool and payload before launching a fixed argv-only worker.
- The registered-tool executor accepts only registry members and argv vectors that match the configured argument template. It launches without a shell and logs results to task state. This path runs as the framework service user and is not sandboxed.
- Before a registered-tool network invocation can start, its target IP or CIDR (including an IP-literal URL host) must fit a CIDR in `framework/tools/target_scope.yaml`. The checked-in list is empty, so network invocations fail closed until an operator configures the lab range. Hostname targets are rejected; there is no DNS resolution in the scope check.
- Log and PCAP paths are confined to `data/inputs/`; parser inputs and execution times are bounded.
- Tool output and retrieved text are treated as untrusted data. Prompt wording is a supporting control, not a security boundary.
- The watchdog limits steps and repeated calls. Code-level verification checks structured parser results; it does not establish that a remote target behaved in a particular way.
- Tools marked `requires_approval` block in the existing `ApprovalGate`; a missing gate causes rejection. The executor must be given the same gate instance used by the API for GUI/TUI/CLI decisions. The executor is not yet wired into the service task pipeline, and its opt-in flag is not a substitute for the approval gate.
- The child worker shares the service user's permissions and is not a full OS sandbox. On Windows the Python fallback has no kernel-enforced memory or CPU limits.

## Known limits

- llama-swap is pinned to v272 and its config is generated from the model roster. Core and heavy group eviction must still be validated on each supported host and VRAM tier.
- llama-server and model files are pinned to exact versions/hashes. `-ngl 99` requests GPU offload; the runtime must be checked for actual GPU placement because the flag alone does not prove it.
- API authentication is a shared static token. Private-interface access should be limited to trusted SSH/VPN clients.
- Local databases may contain prompts, targets, and evidence. Protect and back them up as sensitive data.
- A model can be wrong or manipulated by supplied challenge content. Verify factual claims from tool results and keep retrieved/tool text inert.
- Active-tool integration with the task pipeline, approval gating, OS-level sandboxing, and a standalone executable release build are not implemented yet. The CIDR check currently protects only the standalone registered-tool executor. See `ENGINEERING_READINESS.md`.

## Operating guidance

1. Use only competition-provided or explicitly authorized lab material.
2. Keep llama-swap and llama-server on the local machine. Do not configure cloud inference.
3. Keep the API on loopback unless an SSH/TUI workflow needs a specific private interface; never use a wildcard or public bind.
4. Limit `data/inputs/` to files approved for analysis and avoid running under an administrator account.
5. Review model output and the local audit trail. Confidence is a routing signal, not proof.
6. Keep registered-tool execution disabled until approval gating and OS-level sandboxing are implemented and verified.
