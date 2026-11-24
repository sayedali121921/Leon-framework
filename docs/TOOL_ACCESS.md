# Operator-controlled tool access

Tool execution is bounded by two choices:

1. `framework/config/base.yaml` grants a fixed set of tool capabilities to each
   agent. This is the maximum access that agent can receive.
2. For a direct run, the Streamlit UI or API caller can select a subset of that
   grant. The model only receives schemas for the selected tools, and the
   dispatcher checks the same selection before execution.

The API accepts `tools` on `POST /task` only when `agent` is also specified.
Omitting `tools` preserves the configured grant. Supplying an empty list
disables tool use for that run. A request containing an ungranted tool is
rejected. `GET /status` returns `agent_tools` so API clients can discover the
configured grants.

Current runnable capabilities are `parse_nmap`, `parse_log`, and `parse_pcap`.
The parser tools analyze supplied input; they do not probe a network. Additional
tools should be added as explicit fixed-purpose adapters, with configuration
validation and capability checks, before they appear in this selector. This
keeps the operator in control of which integrations are available and avoids
letting model output execute arbitrary commands.
