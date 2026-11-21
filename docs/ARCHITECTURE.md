# Architecture

The framework has one responsibility per layer. Python makes decisions and
coordinates local integrations; the optional C++ module applies POSIX process
limits and processes large input streams. Both parser and sandbox features have
Python fallbacks so local development does not require a compiler.

```text
CLI / FastAPI / Streamlit
            │
            ▼
Router ──► Orchestrator ──► Agent ──► Model backend (Ollama)
                  │             │
                  │             ├──► Local RAG snapshot (Chroma)
                  │             └──► Tool dispatcher ──► Sandbox
                  │                                      │
                  ▼                                      ▼
           SQLite task + event store              Parser worker / cyber_core
```

## Runtime flow

1. An API, CLI, or UI request enters with a task and optional specialist or
   pipeline name.
2. Automatic requests use the always-resident router model. Low-confidence or
   invalid choices fall back to the `general` agent.
3. An agent retrieves local snapshot context when configured, then calls its
   model with only the schemas for its explicitly allowed tools.
4. A requested parser operation is checked against the agent capability list,
   checked to ensure file inputs remain beneath `data/inputs/`, executed by the
   sandbox worker, and passed back to the model as structured context. The
   worker runs with the service account's filesystem permissions; resource
   limits alone do not create OS-level isolation.
5. The response and every routing, agent, sandbox, and persistence event are
   written to SQLite with a timestamp, status, and latency. Sandbox records
   omit raw arguments so payloads and local paths are not copied into the log.

## Extension points

- Add a model backend by implementing `ModelBackend`.
- Add a RAG backend by implementing `RAGSource`, validating its config backend,
  and selecting it during runtime bootstrap.
- Add an agent through `base.yaml`; catalog roles use dedicated prompt classes,
  while a new generic role uses the general wrapper until it receives its own
  prompt.
- Add a parser capability to the dispatcher, tool definitions, configuration
  validation, and both native and fallback implementations.

The extension points intentionally keep orchestration logic in Python and
resource enforcement/byte-heavy parsing in C++.
