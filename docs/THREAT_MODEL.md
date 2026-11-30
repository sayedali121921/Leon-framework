# Threat model and deployment boundary

## Intended use

Project Leon is built for authorized CTF competitions, isolated security labs, and security analysis. The operator is responsible for confirming permission and configuring the lab CIDR allowlist. The registered-tool executor is an opt-in subprocess path; `LiveToolDispatcher` can attach it to a `RoleAgent`, but the default bootstrap, API task flow, GUI, TUI, and CLI do not enable live-tool calls.

## What currently runs

- All model inference uses a local llama-swap proxy and llama.cpp server. The default endpoint is loopback; `host.docker.internal` is accepted only for a same-host Docker deployment. Remote model URLs fail configuration validation.
- SQLite task and event databases, RAG snapshots, model files, and inputs are local application data.
- The fixed parser catalog parses user-supplied Nmap XML, logs, and PCAP. A separate registered-tool executor exists, but it defaults to disabled and is not enabled in the API, GUI, TUI, CLI task flow, or default agent configuration. `LiveToolDispatcher` can be attached to an agent explicitly. The production execution route requires the Kali WSL sandbox runner. Tests use local commands or a provisioned WSL isolation test; no lab target has been scanned through this path.
- The API defaults to loopback and rejects wildcard/public binds. A private bind can be used to connect an SSH TUI client to the host. API tokens are required.
- The pywebview GUI connects only to loopback. Use the TUI over SSH for a remote client to the machine doing inference.
- Routing, confidence, RAG versions, tool activity, approval decisions, and errors are recorded in local SQLite audit/state stores.

## Controls and limits

- Agent capabilities and tool names come from a YAML registry. The dispatcher validates the tool and payload before launching a fixed argv-only worker.
- The registered-tool executor accepts only registry members and argv vectors that match the configured argument template. It launches without a shell and logs results to task state. With `WSLSandboxRunner`, the Windows-hosted backend asks the configured Kali WSL distro to run the tool under the dedicated `leon-sandbox` account in Bubblewrap.
- When `LiveToolDispatcher` is attached to a `RoleAgent`, each live result follows the same `wrap_tool_output` path as parser results. Tool names and JSON results are HTML escaped inside `<tool_output>` before the next model generation. Direct executor callers receive raw results and must not pass them to a model without this wrapper.
- Generated Python source can use `WSLSandboxRunner.run_generated_code`; the root helper creates it with an exclusive, no-follow file open inside that task's workspace and runs it with the same Bubblewrap and nftables policy. No model-generated-code execution is currently connected to the task pipeline.
- API tasks may include operator-supplied `verifications` (port, HTTP status, file existence, or flag format). The API runs these after the agent response and before marking the task completed; any failed or out-of-scope check makes the task fail and is recorded. Network checks must fit the same configured CIDR scope. A task without verification criteria is marked `verification_status: not_requested`; “completed” then means processing ended, not that a target claim was proven.
- Before a registered-tool network invocation can start, its target IP or CIDR (including an IP-literal URL host) must fit a CIDR in `framework/tools/target_scope.yaml`. The checked-in list is empty, so network invocations fail closed until an operator configures the lab range. Hostname targets are rejected; there is no DNS resolution in the scope check.
- Log and PCAP paths are confined to `data/inputs/`; parser inputs and execution times are bounded.
- Tool output and retrieved text are treated as untrusted data. Prompt wording is a supporting control, not a security boundary.
- The watchdog limits steps and repeated calls. Code-level verification checks structured parser results; it does not establish that a remote target behaved in a particular way.
- Tools marked `requires_approval` block in the existing `ApprovalGate`; a missing gate causes rejection. The executor must be given the same gate instance used by the API for GUI/TUI/CLI decisions. The executor is not yet wired into the service task pipeline, and its opt-in flag is not a substitute for the approval gate.
- The Kali WSL tool process runs as the non-login `leon-sandbox` UID, with no retained capabilities, in a Bubblewrap mount and PID namespace. Its filesystem view contains `/usr`, `/bin`, and `/lib` read-only, a private `/tmp`, a minimal `/dev`, `/proc` for its PID namespace, optional read-only CA certificates, and one writable task directory under `/var/lib/leon-framework/tasks/`. It cannot see the Windows `/mnt` mounts, the user's home, or arbitrary WSL files such as `/etc/hostname`. This is Linux namespace isolation within WSL, not a separate VM or protection from a Windows/WSL administrator.
- A root-owned WSL helper serializes executions and updates a dedicated nftables output filter for the sandbox UID. Only the configured IPv4/IPv6 CIDR sets are accepted; all other traffic is dropped. Empty scope means no network access. The policy is applied in WSL's network namespace and does not govern host-side API or model traffic. The helper re-creates its fail-closed table after WSL restarts and refuses an existing table missing required rules.
- This sandbox currently requires a provisioned Kali WSL distro with Bubblewrap, nftables, and the root-owned helper installed by `framework/tools/setup_wsl_sandbox.sh`. The registered tools themselves must also be installed inside WSL. Other host platforms have no production sandbox runner, so enabled execution without an explicitly configured runner is rejected. Bubblewrap does not impose CPU or memory quotas.

## Known limits

- llama-swap is pinned to v272 and its config is generated from the model roster. Core and heavy group eviction must still be validated on each supported host and VRAM tier.
- llama-server and model files are pinned to exact versions/hashes. `-ngl 99` requests GPU offload; the runtime must be checked for actual GPU placement because the flag alone does not prove it.
- API authentication is a shared static token. Private-interface access should be limited to trusted SSH/VPN clients.
- Local databases may contain prompts, targets, and evidence. Protect and back them up as sensitive data.
- A model can be wrong or manipulated by supplied challenge content. Verify factual claims from tool results and keep retrieved/tool text inert.
- Default live-tool integration with the task pipeline and user interfaces, WSL installation of the registered tools and per-platform registry resolution, and a standalone executable release build are not implemented yet. The CIDR check and WSL isolation currently protect only explicitly configured agent calls through the standalone executor. See `ENGINEERING_READINESS.md`.

## Operating guidance

1. Use only competition-provided or explicitly authorized lab material.
2. Keep llama-swap and llama-server on the local machine. Do not configure cloud inference.
3. Keep the API on loopback unless an SSH/TUI workflow needs a specific private interface; never use a wildcard or public bind.
4. Limit `data/inputs/` to files approved for analysis and avoid running under an administrator account.
5. Review model output and the local audit trail. Confidence is a routing signal, not proof.
6. Keep registered-tool execution disabled until it is integrated with the task pipeline and the operator has provisioned and verified the WSL sandbox and lab CIDR policy.
