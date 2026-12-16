# Onboarding release checks

The repository tests cover first-run diagnostics and runtime configuration. Run these release checks before calling onboarding beginner-ready:

## Fresh Windows machine

1. Use a clean Windows 11 VM with no Python, llama.cpp, llama-swap, or project dependencies installed.
2. Start PowerShell, run `install.ps1`, and confirm it installs Python and pinned Python dependencies and creates the private environment.
3. Launch the app and verify first-run installs the pinned llama.cpp and llama-swap releases, validates every GGUF SHA256, and reports missing model files with clear next steps.
4. Confirm the hardware summary matches Windows Settings and Task Manager, including AMD cards with more than 4 GB of VRAM.
5. Confirm setup runs the built-in sample task and reports completion.
6. Launch `run-ui.ps1` from a different working directory and confirm the local interface opens.
7. Restart the VM and confirm the UI still starts and the generated config remains available.

## Failure and safety walkthrough

1. Stop llama-swap, submit a task, and confirm the page shows a plain-language service error with raw details inside the collapsed expander.
2. Select a model that is not installed and confirm the missing-model message.
3. On a test machine, provoke an out-of-memory response and confirm it is explained without exposing a stack trace by default.
4. Confirm the GUI presents supplied-file parsers separately from opt-in registered live tools, shows Safe Mode and approval state clearly, and never implies a scan or exploit ran without a corresponding audited tool result. Registered live execution requires explicit API enablement and a provisioned, verified Kali WSL sandbox.
5. Ask a first-time computer user to install and run one sample task without coaching. Record each place where they stop or ask for help, then repeat after fixing those points.

## Current limits to resolve

- Live VRAM usage currently comes from `nvidia-smi`; on other GPU vendors the UI reports it as unavailable. Hardware tier detection has a separate Windows registry path for AMD capacity.
- The UI displays step usage, elapsed time, and zero local API cost. llama.cpp token usage is not exposed through task results, and task-wide token and time caps are not implemented.
- Context length and model choice can be changed in Advanced settings. Retry limits and tool timeouts remain configured in YAML and do not have UI overrides.
- `install.ps1` has been syntax-checked, but this workspace is not a clean machine. The fresh-install and nontechnical-user checks above remain manual release gates.
- A standalone PyInstaller or equivalent executable build recipe is not in the repository yet; the packaged first-run branch still needs a repeatable release build.
