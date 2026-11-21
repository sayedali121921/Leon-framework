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

Before every commit:

- Confirm the relevant build or tests pass.
- Confirm no secret is hardcoded or staged.
- Confirm the staged diff is one logical change.

Create an annotated tag after each build-order milestone. The first is
`m1-single-agent` after the model adapter and one agent work end-to-end.
