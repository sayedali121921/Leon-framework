# Tool access

Each agent receives a fixed tool grant from `framework/config/agents.yaml`. Safe Mode (the default) withholds all tool schemas for the task. When the operator explicitly turns it off, a direct specialist run may narrow the configured grant; it cannot add a tool the registry did not grant. The dispatcher checks the request again before the worker runs. CLI users must pass `--allow-tools` to disable Safe Mode.

The current runnable capabilities are `parse_nmap`, `parse_log`, and `parse_pcap`. They process supplied files and do not probe a network. The `ctf_analyst` agent has no executable tools and analyzes supplied challenge material. CTF presets and pipelines shape task routing only; they do not enable active scanning or exploitation.

To add an active lab adapter, implement a fixed-purpose tool with typed arguments, target-scope enforcement in code, rate and time bounds, idempotency policy, deterministic verification, audit events, and an approval checkpoint. Never expose arbitrary model-generated commands.
