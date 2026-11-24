# Passive-mode safety guardrails

## Purpose and current mode

This file inventories the controls that keep the current Cyber-Agent Framework
in a passive, analysis-only mode. It explains what each control does, why it is
present, and where its protection ends. It describes the implementation as it
exists in this repository; it is not a guarantee that a compromised host,
dependency, or operator configuration cannot cause harm.

**Current capability boundary:** the framework can analyze text supplied by a
user, local Nmap XML, local log files, local PCAP files, and local RAG
snapshots. The `parse_nmap` capability parses an existing XML report; it does
not invoke Nmap or send probes. There is no built-in network scanner,
exploit, credential attack, arbitrary command runner, patcher, firewall
controller, or autonomous remediation tool.

## Guardrails in the implementation

| Guardrail | How it works | Why it exists | Protection limits |
| --- | --- | --- | --- |
| Fixed tool catalog | `ToolDispatcher.KNOWN_TOOLS` accepts only `parse_nmap`, `parse_log`, and `parse_pcap`. Unknown names are denied before worker launch. | Model output must not choose arbitrary programs or invent executable capabilities. | Adding a tool changes this boundary. Review every new tool implementation and configuration grant. |
| Per-agent capability grants | `framework/config/base.yaml` assigns parser tools to specific agents. The model receives schemas only for that agent's configured tools, and the dispatcher checks the grant again when a request is invoked. | A model response should not gain access merely by asking for a tool. | A mistaken config grant expands the agent's authority. Treat config changes as security-sensitive. |
| Per-run narrowing | The UI can deselect tools for a direct specialist run. The API accepts an optional `tools` subset only with an explicitly selected agent, rejects duplicate or ungranted tool names, and `/status` reports configured grants. | Operators can reduce tool access for an individual request while retaining a configuration-level ceiling. | Omitting `tools` uses the full configured grant. The UI/API cannot add a grant that configuration does not provide. |
| No model-controlled shell | Tool calls are mapped to fixed Python worker operations. The sandbox receives an argv sequence and starts processes with `shell=False`; model text is never interpolated into a shell command. | Shell access could turn a language-model response into arbitrary host commands. | This assumes the fixed worker code and installed dependencies are trustworthy. Avoid adding generic command or script execution. |
| Input directory confinement | Log and PCAP paths must be relative to `data/inputs`. Both the dispatcher and child worker resolve the path, reject paths escaping the root, require a regular file, and enforce a 128 MiB size limit. | Prevents a parser request from selecting arbitrary host files or unbounded inputs. | The worker shares the service account and is not an OS sandbox. Keep the input directory restricted to approved material and run the service under a low-privilege account. |
| Bounded parser inputs | Tool JSON is limited to 64 KiB. Nmap XML is supplied as bounded text; log and PCAP files are limited to 128 MiB. Python fallbacks also cap log lines and PCAP packet counts. | Limits accidental or hostile resource consumption during parsing. | A size cap is not a complete parser safety guarantee. Native parser behavior should be reviewed when the optional extension is enabled. |
| Child-process sandbox | The Python fallback launches an argv-only child with a wall-clock timeout. POSIX additionally applies address-space and CPU limits. The optional native backend also applies POSIX resource limits. | Limits the time and resources consumed by permitted parser work. | On Windows, the fallback has no kernel CPU or memory limit. On every platform this is same-user process execution, not a full isolation boundary. |
| Private API binding | Configuration accepts numeric loopback, private, or Tailscale addresses and rejects wildcard/public binds. The default is `127.0.0.1`. | Reduces accidental exposure of the control API to the public internet. | Private-network binding still makes the API reachable to hosts on that network. Network firewalls and deployment controls remain necessary. |
| API authentication | API routes require `X-Token`, sourced from `CYBER_AGENT_TOKEN` or an explicitly passed test/runtime value, and compare tokens using `secrets.compare_digest`. | Prevents unauthenticated callers from submitting tasks or reading results. | The v1 API uses one shared static token, not per-user identities or per-task ownership. Protect the token and use a long random value. |
| Optional rate limiting | Hardened deployments can enable an in-memory sliding-window limiter. | Restricts request bursts in the single-process deployment. | It is process-local and resets on restart; it is not a distributed abuse-control system. |
| Local retrieval snapshots | Analysis queries the configured local Chroma snapshots. Refresh is an explicit operator CLI operation using a local JSONL input. | Keeps routine analysis from querying a live CVE or threat-intelligence service. | Model inference may still connect to the configured Ollama endpoint. Do not assume all model data remains local if that endpoint is remote. |
| No autonomous remediation | The current tools parse or summarize supplied evidence. There are no built-in write, patch, block, exploit, or credential-changing capabilities. | Keeps consequential actions under a human operator's control. | Model responses can still recommend actions. Review recommendations before acting on them outside the framework. |
| Audit events | Routing, agent execution, tool activity, and errors are logged to SQLite. Sandbox events record executable metadata and argument counts rather than raw arguments. The event logger maintains a hash chain and append-only SQLite triggers. | Provides an inspectable record while reducing copies of sensitive tool arguments in audit details. | A host or database administrator can alter the database and recompute hashes. Hash chaining detects some edits; it does not make local storage tamper-proof. Task records may contain submitted content. |
| Defensive role prompts | Specialist system prompts describe defensive analysis roles and instruct the model not to exploit, scan, or remediate. Retrieved material and tool results are fenced as untrusted data. | Encourages safe interpretation and reduces instruction confusion from supplied material. | Prompts are guidance, not an enforcement boundary. Capability checks, fixed tools, and process boundaries provide the actual restrictions. |

## Safe operating checklist

1. Keep `sandbox` set to a supported backend and understand the platform limits
   described above.
2. Grant each agent only the parser tools it needs in
   `framework/config/base.yaml`; use the per-run selector to remove capabilities
   for a particular task.
3. Put only approved files in `data/inputs/`. Do not run the service with an
   account that has broad administrative access.
4. Set a long random `CYBER_AGENT_TOKEN`; keep the API on loopback or a
   specifically chosen private interface.
5. Keep SQLite task and event databases private because they can contain task
   text and operational details.
6. Review model output and retrieved/parser data as untrusted. Do not treat
   confidence scores or generated findings as proof.
7. Before enabling any future active tool, document its exact inputs, target
   restrictions, fixed command arguments, rate/size/time limits, audit events,
   and operator approval path. Never add a generic model-controlled command
   runner.

## Important distinction

“Passive” here means the framework's built-in analysis tools do not initiate
security probes against targets or perform changes on analyzed systems. The
application still performs ordinary local processing, may contact the
configured model service, and exposes an authenticated API on its configured
interface. A user can also copy model recommendations into other tools outside
this application. These behaviors should not be confused with an active
pentest capability inside the framework.
