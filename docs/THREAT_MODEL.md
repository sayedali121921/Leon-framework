# Threat model and deployment boundary

## Intended use

Project Leon is experimental and is for authorized CTF competitions and isolated security labs only. The operator is responsible for confirming permission and configuring the lab CIDR allowlist. The API can attach the registered-tool executor when started with `CYBER_AGENT_ENABLE_LIVE_TOOLS=1`; live tools remain disabled by default, and each task must also leave Safe Mode to expose its configured grants. The GUI, TUI, and CLI submit tasks through this API policy. No accepted end-to-end CTF investigation has been demonstrated.

## What currently runs

- All model inference uses a local llama-swap proxy and llama.cpp server. The default endpoint is loopback; `host.docker.internal` is accepted only for a same-host Docker deployment. Remote model URLs fail configuration validation.
- SQLite task and event databases, RAG snapshots, model files, and inputs are local application data.
- The fixed parser catalog parses user-supplied Nmap XML, logs, and PCAP. When live execution is enabled, the API supports registered Nmap, Gobuster, Nikto, and Hydra tools on Windows through Kali WSL, and on native Linux through the root-owned Linux sandbox helper. macOS live execution is unsupported. A local `mr.robot` lab scan has exercised the Windows/WSL route, but the resulting investigation remained review-required and no accepted end-to-end report has been demonstrated.
- The API defaults to loopback and rejects wildcard/public binds. A private bind can be used to connect an SSH TUI client to the host. API tokens are required.
- The pywebview GUI connects only to loopback. Use the TUI over SSH for a remote client to the machine doing inference.
- Routing, confidence, RAG versions, tool activity, approval decisions, and errors are recorded in local SQLite audit/state stores.

## Controls and limits

- Agent capabilities and tool names come from a YAML registry. The dispatcher validates the tool and payload before launching a fixed argv-only worker.
- The registered-tool executor accepts only registry members and argv vectors that match the configured argument template. It launches without a shell and logs results to task state. Windows uses `WSLSandboxRunner` with the configured Kali WSL distro; Linux uses `LinuxSandboxRunner` with the root-owned native helper under the dedicated `leon-sandbox` account in Bubblewrap.
- When `LiveToolDispatcher` is attached to a `RoleAgent`, each live result follows the same `wrap_tool_output` path as parser results. Tool names and JSON results are HTML escaped inside `<tool_output>` before the next model generation. Direct executor callers receive raw results and must not pass them to a model without this wrapper.
- Generated Python source can use `WSLSandboxRunner.run_generated_code`; the root helper creates it with an exclusive, no-follow file open inside that task's workspace and runs it with the same Bubblewrap and nftables policy. No model-generated-code execution is currently connected to the task pipeline.
- API tasks may include operator-supplied `verifications` (port, HTTP status, file existence, or flag format). The API runs these after the agent response and before marking the task completed; any failed or out-of-scope check makes the task fail and is recorded. Network checks must fit the same configured CIDR scope. A task without verification criteria is marked `verification_status: not_requested`; “completed” then means processing ended, not that a target claim was proven.
- Before a registered-tool network invocation can start, its target IP or CIDR (including an IP-literal URL host) must fit a CIDR in `framework/tools/target_scope.yaml`. The checked-in list is empty, so network invocations fail closed until an operator configures the lab range. Hostname targets are rejected; there is no DNS resolution in the scope check.
- Log and PCAP paths are confined to `data/inputs/`; parser inputs and execution times are bounded.
- Tool output and retrieved text are treated as untrusted data. Prompt wording is a supporting control, not a security boundary.
- The watchdog limits steps and repeated calls. Code-level verification checks structured parser results; it does not establish that a remote target behaved in a particular way.
- `max_command_retries` defaults to 3. A tool may use those retries only when it appears in that agent's `idempotent_tools` configuration; other tools have no automatic retry. This setting counts retries after the initial attempt (`framework/config/base.yaml`, `framework/agents/base_agent.py`).
- API clients may opt into adaptive planning by setting `planning_mode` to `adaptive` on a task request. The API validates and bounds the plan and updates remaining steps from results; it cannot be combined with a fixed agent, pipeline, or parallel-agent route. This does not override Safe Mode, tool grants, scope, or approval checks, and it does not demonstrate an accepted CTF investigation (`framework/api/main.py`, `framework/orchestrator/orchestrator.py`).
- Tools marked `requires_approval` block in the existing `ApprovalGate`; a missing gate causes rejection. The service passes the API's approval gate to the live executor so GUI/TUI/CLI decisions govern the same task. The live-execution opt-in does not replace per-task Safe Mode, scope, or approval checks.
- The Kali WSL tool process runs as the non-login `leon-sandbox` UID, with no retained capabilities, in a Bubblewrap mount and PID namespace. Its filesystem view contains `/usr`, `/bin`, and `/lib` read-only, a private `/tmp`, a minimal `/dev`, `/proc` for its PID namespace, optional read-only CA certificates, and one writable task directory under `/var/lib/leon-framework/tasks/`. When the `nikto` tool runs and `/var/lib/nikto` exists in the Kali WSL distro, that data directory is additionally mounted read-only. It cannot see the Windows `/mnt` mounts, the user's home, or arbitrary WSL files such as `/etc/hostname`. This is Linux namespace isolation within WSL, not a separate VM or protection from a Windows/WSL administrator.
- A root-owned WSL helper serializes executions and updates a dedicated nftables output filter for the sandbox UID. Only the configured IPv4/IPv6 CIDR sets are accepted; all other traffic is dropped. Empty scope means no network access. The policy is applied in WSL's network namespace and does not govern host-side API or model traffic. The helper re-creates its fail-closed table after WSL restarts and refuses an existing table missing required rules.
- Windows live execution requires a provisioned Kali WSL distro with Bubblewrap, nftables, util-linux `prlimit`, cgroup v2 controllers, and the root-owned helper installed by `framework/tools/setup_wsl_sandbox.sh`; registered tools must also be installed inside WSL. Native Linux live execution requires the helper provisioned with `framework/tools/setup_linux_sandbox.sh` and tools installed at the registry paths. macOS has no production live-tool runner. The helper places each tool process tree in a cgroup capped at 2 GiB memory, 2 CPUs, and 32 processes; the parent tool cgroup caps aggregate tool usage at 4 GiB, 4 CPUs, and 64 processes. `prlimit` also sets a 1 GiB per-process address-space limit, CPU-time limit no greater than the configured wall timeout or 600 seconds, and a 32-process sandbox UID limit.
- Each WSL tool invocation retains at most 1 MiB combined stdout and stderr. Output beyond the cap is truncated and marked as limited; the dispatcher treats a limited result as failed.

## Known limits

- llama-swap is pinned to v272 and its config is generated from the model roster. Core and heavy group eviction must still be validated on each supported host and VRAM tier.
- llama-server and model files are pinned to exact versions/hashes. `-ngl 99` requests GPU offload; the runtime must be checked for actual GPU placement because the flag alone does not prove it.
- API authentication is a shared static token. Private-interface access should be limited to trusted SSH/VPN clients.
- Local databases may contain prompts, targets, and evidence. Protect and back them up as sensitive data.
- A model can be wrong or manipulated by supplied challenge content. Verify factual claims from tool results and keep retrieved/tool text inert.
- WSL/Linux sandbox provisioning and installation of registered tools remain operator setup tasks. macOS live-tool support and a standalone executable release build are not implemented. See `ENGINEERING_READINESS.md`.
- Retrieval quality is unproven: the corrected 110-question candidate probe excludes 87 questions with no indexed expected source, matches 10/23 remaining expected references at K=5 and 14/23 at K=10, and reports no precision because human labels are blank. No accepted end-to-end CTF investigation has been demonstrated.

## Operating guidance

1. Use only competition-provided or explicitly authorized lab material.
2. Keep llama-swap and llama-server on the local machine. Do not configure cloud inference.
3. Keep the API on loopback unless an SSH/TUI workflow needs a specific private interface; never use a wildcard or public bind.
4. Limit `data/inputs/` to files approved for analysis and avoid running under an administrator account.
5. Review model output and the local audit trail. Confidence is a routing signal, not proof.
6. Keep registered-tool execution disabled until the operator has provisioned and verified the WSL sandbox and configured the authorized lab CIDR policy.
