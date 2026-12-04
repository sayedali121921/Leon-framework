# Tool access

Each agent receives a fixed tool grant from `framework/config/agents.yaml`. Safe Mode (the default) withholds all tool schemas for the task. Live registered tools also require the API process to be started with `CYBER_AGENT_ENABLE_LIVE_TOOLS=1`; turning Safe Mode off alone does not enable them. A task can narrow an agent's configured grant but cannot add tools. The dispatcher checks the request again before execution. CLI users must pass `--allow-tools` to disable Safe Mode.

The supplied-file parsers are `parse_nmap`, `parse_log`, and `parse_pcap`; they do not probe a network. The registered live-tool catalog contains Nmap, Gobuster, Nikto, Hydra, and the WordPress login Hydra profile. The `ctf_analyst` agent has no executable tools and analyzes supplied challenge material. CTF presets and pipelines do not change tool grants.

The API attaches the live dispatcher only when `CYBER_AGENT_ENABLE_LIVE_TOOLS=1`. Registered network calls require an operator CIDR allowlist and a task IP/CIDR contained within that allowlist; hostnames are rejected. Windows execution uses the provisioned Kali WSL sandbox. Hydra tools are classified as exploitation and require API approval; rejection ends the task. Keep live tools disabled until the WSL setup and authorized lab scope have been checked.

Any new lab adapter must have a fixed purpose and typed arguments, target-scope enforcement in code, rate and time bounds, an idempotency policy, deterministic verification, audit events, and an approval checkpoint when risk requires it. Never expose arbitrary model-generated commands.
