# Development workflow

`main` is the default working branch and must remain installable and testable.
Use short Conventional Commits, each containing one logical working checkpoint.

The only routine exception is `wip/cpp-sandbox`, used while the C++ extension
and pybind11 package wiring are temporarily unstable. Merge it immediately
once the native build works again. Do not open a self-review PR.

Install `.[native]` on a supported POSIX host to compile the C++17
`cyber_core` extension through CMake. Use `CYBER_AGENT_REQUIRE_NATIVE=1` when
the native sandbox is mandatory; otherwise an unavailable toolchain leaves
the Python fallback usable for local development.

## Python and Windows test environment

The supported and CI-tested CPython versions are 3.11, 3.12, and 3.13. This
range is declared in `pyproject.toml` and exercised by the CI test matrix.
Python 3.15 is outside that range and has not been explicitly validated; a
test run under 3.15 does not establish project compatibility with it.

On Windows, these tests launch child Python processes using ordinary
`subprocess.run` defaults:

- `tests/test_task_state.py::TaskStoreTests::test_event_api_persists_full_and_incremental_history_across_process_restart`
- `tests/test_sandbox_adapter.py::PythonFallbackSandboxTests::test_audit_does_not_store_command_arguments`
- `tests/test_sandbox_adapter.py::PythonFallbackSandboxTests::test_executes_argv_and_audits_the_tool`

Some restricted or sandboxed command environments may reject Windows handle
duplication needed by subprocess creation and report `WinError 50` for these
tests. This is an environment limitation to verify by rerunning them in a
normal PowerShell terminal outside the restricted runner. Do not change the
subprocess implementation to work around that runner restriction. Other tests
that do not hit the affected child-process launch path are independent of this
failure mode.

If pytest reports that it cannot write `.pytest_cache`, check whether the
current runner restricts writes to the repository. Rerun pytest from a normal
terminal; a cache warning alone does not imply the framework's temporary-file
or application-data writes are failing.

Before every commit:

- Confirm the relevant build or tests pass.
- Confirm no secret is hardcoded or staged.
- Confirm the staged diff is one logical change.

Create an annotated tag after each build-order milestone. The first is
`m1-single-agent` after the model adapter and one agent work end-to-end.
