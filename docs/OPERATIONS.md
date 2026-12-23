# Operations Guide

## Before starting the service

1. Set `CYBER_AGENT_TOKEN` to a long random value in the service environment.
2. Confirm each GGUF path and SHA256 in `framework/config/local.yaml` matches
   the local model file. Model hashes are checked before first inference.
3. Confirm the pinned llama.cpp `b12644` binary and llama-swap `v272` config
   are installed. The GUI setup flow can install them and verify the generated
   group config.
4. Confirm required local RAG snapshot directories exist, or accept that the
   corresponding agent will return an explicit unavailable-RAG error.
5. Select `local` for development or `hardened` for a loopback/private SSH deployment.
   The hardened profile uses `native_rlimit`, so install the native extension on
   a supported POSIX host first.
6. Put only approved log and PCAP files under `data/inputs/`. Parser tool paths
   are relative to that directory and files larger than 128 MiB are rejected.

To build the optional native extension, install the `native` extra and set both
`CYBER_AGENT_BUILD_NATIVE=1` and `CYBER_AGENT_REQUIRE_NATIVE=1` before running
`python setup.py build_ext --inplace`. The require flag makes missing build tools
or compiler errors fail the build instead of silently selecting the fallback.

For Docker Compose, the API binds to the configured container address and is
published only on host loopback. Inference uses the explicit
`host.docker.internal:8080` mapping to llama-swap on the same machine. The
container must also be configured with model paths it can verify; the checked-in
Windows `local.yaml` paths are not valid inside a Linux container.
The image runs as UID/GID 1000. On Linux, set `CYBER_AGENT_UID` and
`CYBER_AGENT_GID` in the Compose environment to the owner of the host `data/`
directory so the non-root container can write its database and RAG snapshots.

## Routine maintenance

- Review `data/eval_logs.db` after model, prompt, RAG, or configuration
  changes. It stores the audit trail and should be backed up as operational
  data, not committed to Git.
- Refresh RAG sources only through `cyber-agent refresh-rag`; retain the
  input source and version label so a snapshot can be traced later.
- Refresh creates versioned Chroma collections and switches the active
  `snapshot.json` manifest after indexing completes. The previous active
  manifest is recorded in `snapshot_history.json`; prior Chroma collections
  are retained and never automatically deleted. Reactivate one with
  `cyber-agent rollback-rag --source <name> --version <label>`. Keep the source
  JSONL and snapshot directory backed up together. Retention is currently
  unlimited; do not manually prune a collection unless its manifest/history
  references have been checked and the data owner authorizes removal.
- Run `cyber-agent eval --profile local` and the unit suite after every change
  to models, prompts, or snapshots.
- Rotate `CYBER_AGENT_TOKEN` regularly. This is a single-operator v1 control
  plane; restrict private-interface access to trusted SSH/VPN clients.

## Backup and recovery

Back up `data/tasks.db`, `data/eval_logs.db`, and the required local RAG
snapshot directories. These files contain task history, audit events, and
retrieval data. Restoring them to the same relative `data/` layout restores the
framework state; no remote system of record is required.

## Publishing checklist

- Run `python -m unittest discover -s tests -v`.
- Build a wheel with `python -m pip wheel --no-deps .`.
- Confirm no `.env`, token, database, snapshot data, build output, or model
  artifact is staged.
- Read the diff and ensure example data is fictional or approved for release.
- Choose and add a license before making the GitHub repository public.
