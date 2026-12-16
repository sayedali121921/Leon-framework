# Authorized lab and CTF scope

Project Leon is intended for authorized CTF competitions, isolated labs, and security analysis. Operators must confirm permission and define the allowed target scope before using outputs from the framework.

## Implemented behavior

The shipped agent team includes planning, CTF challenge analysis, reconnaissance summarization, vulnerability triage, log analysis, threat context, code review, and reporting. The local CTF analyst can reason over supplied challenge descriptions, source, and outputs.

Supplied-file parsers handle Nmap XML, logs, and PCAP offline. A separate registered-tool path can run fixed Nmap, Gobuster, and Nikto reconnaissance commands, plus Hydra profiles classified as exploitation. Live tools are disabled by default and require explicit API enablement, an operator CIDR allowlist narrowed by the task target, and the provisioned Kali WSL sandbox. Exploitation-class tools require human approval. UI presets provide task context; they do not change tool permissions or target scope.

## Tool controls

1. Safe Mode is the default and withholds all tool schemas for a task.
2. When Safe Mode is explicitly disabled, the YAML registry grants tools to agents.
3. The model receives only those tool schemas.
4. The dispatcher validates tool names, arguments, worker binary, and argv policy again before execution.
5. The parser worker accepts bounded files under `data/inputs/`, runs without a shell, and has a timeout.
6. Results are parsed, checked in code, tagged as untrusted data, and written to the task state/audit history.

Supplied-file parser names are `parse_nmap`, `parse_log`, and `parse_pcap`. Registered live tools are fixed-template Nmap, Gobuster, Nikto, and Hydra commands; there is no generic shell command or autonomous remediation tool. No accepted end-to-end CTF investigation has been demonstrated.

## Requirements for additional active tools

Every active adapter must have a fixed purpose and typed inputs, enforce a configured target allowlist in code, bound requests and time, declare idempotency, log its actions, verify claimed results deterministically where possible, and request approval before meaningful exploitation or state changes. Do not add a generic shell runner or rely on role prompts as the sole safety control.
