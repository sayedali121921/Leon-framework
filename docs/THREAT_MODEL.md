# Threat model and deployment boundary

## Defended in v1

- The API requires `CYBER_AGENT_TOKEN`, compares it in constant time, and
  defaults to loopback-only binding. Public and wildcard bind addresses are
  rejected; only loopback, private, and Tailscale CGNAT addresses are allowed.
- Agent selection, confidence, RAG snapshot versions, tool execution, sandbox
  violations, and errors are written to SQLite. There is no activity- or
  log-hiding mechanism.
- Models cannot execute arbitrary commands. They only receive explicitly
  granted parser capabilities. Log and PCAP parser inputs must be relative
  paths beneath `data/inputs`, with a 128 MiB file limit; the dispatcher and
  child worker both enforce the path boundary.
- Sandbox audit events record executable metadata and argument counts, not raw
  tool arguments or stderr, which may contain scan data or local paths.
- RAG query paths access only pre-populated local Chroma snapshots. Snapshot
  refresh is an operator action and must write a versioned `snapshot.json`.
- The framework performs defensive analysis only. It does not exploit, patch,
  block, or otherwise remediate without a human decision outside the system.

## Known limits

- `PythonFallbackSandbox` uses `RLIMIT_AS` and `RLIMIT_CPU` only on POSIX.
  On Windows it enforces argv-only invocation and wall timeout, but cannot
  enforce those kernel limits. Use a supported Linux host with `native_rlimit`
  once the native extension has been built.
- The parser worker is still a same-user child process, not an OS security
  sandbox. Keep `data/inputs` limited to files approved for analysis, and run
  the service under a dedicated low-privilege account for stronger isolation.
- Token auth and the profile-controlled in-memory rate limiter are suitable
  only for this single-process, private-network v1. An OAuth-aware reverse
  proxy and secret vault are future work.
- LLM output may be wrong. Confidence describes routing only, not factual
  correctness; users must review findings and regression-suite changes.

## Operator requirements

1. Set a long, random `CYBER_AGENT_TOKEN` in the environment.
2. Keep the service on loopback or a specific VPN/private-interface address.
3. Review event logs and golden-set scores after model, prompt, or snapshot changes.
4. Store snapshot source provenance and version metadata locally before loading it.
