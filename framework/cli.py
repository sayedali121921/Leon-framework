"""Local command-line entry point."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from framework.api import create_app
from framework.bootstrap import build_orchestrator
from framework.config import load_config
from framework.eval import load_golden_sets, run_regression_suite
from framework.orchestrator import EventLogger, TaskStore


def _build_runtime(profile: str):
    config_dir = Path(os.environ.get("CYBER_AGENT_CONFIG_DIR", Path(__file__).parent / "config"))
    config = load_config(config_dir, profile)
    logger = EventLogger(config.data_dir / "eval_logs.db")
    return config, logger, build_orchestrator(config, logger)


def _evaluation_score_failed(score: str) -> bool:
    if score == "missing":
        return True
    try:
        passed, total = (int(value) for value in score.split("/", 1))
    except (ValueError, TypeError):
        return True
    return total == 0 or passed != total


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyber-agent")
    parser.add_argument("--check-system", action="store_true", help="print a one-off local setup diagnostic report")
    subcommands = parser.add_subparsers(dest="command", required=False)
    api_command = subcommands.add_parser("api", help="serve the private authenticated API")
    api_command.add_argument("--profile", default="local", choices=["local", "hardened"])
    api_command.add_argument("--port", type=int, default=8000)
    eval_command = subcommands.add_parser("eval", help="run local golden-set regression checks")
    eval_command.add_argument("--profile", default="local", choices=["local", "hardened"])
    refresh_command = subcommands.add_parser("refresh-rag", help="explicitly refresh one local RAG snapshot from JSONL")
    refresh_command.add_argument("--profile", default="local", choices=["local", "hardened"])
    refresh_command.add_argument(
        "--config-dir", default=os.environ.get("CYBER_AGENT_CONFIG_DIR", str(Path(__file__).parent / "config")),
    )
    refresh_command.add_argument("--source", required=True, help="RAG source name from base.yaml")
    refresh_command.add_argument("--file", required=True, help="operator-prepared local JSONL input")
    refresh_command.add_argument("--version", required=True, help="immutable source version label")
    rollback_command = subcommands.add_parser("rollback-rag", help="reactivate a retained local RAG snapshot")
    rollback_command.add_argument("--profile", default="local", choices=["local", "hardened"])
    rollback_command.add_argument(
        "--config-dir", default=os.environ.get("CYBER_AGENT_CONFIG_DIR", str(Path(__file__).parent / "config")),
    )
    rollback_command.add_argument("--source", required=True, help="RAG source name from base.yaml")
    rollback_command.add_argument("--version", required=True, help="retained snapshot version to reactivate")
    arguments = parser.parse_args()

    if arguments.check_system:
        from framework.system_check import print_system_check_report

        raise SystemExit(print_system_check_report())
    if arguments.command is None:
        parser.error("a command is required unless --check-system is used")

    if arguments.command == "refresh-rag":
        from framework.rag_refresh import refresh_chroma_snapshot

        config = load_config(Path(arguments.config_dir), arguments.profile)
        if arguments.source not in config.rag_sources:
            raise ValueError(f"unknown RAG source: {arguments.source}")
        source = config.rag_sources[arguments.source]
        logger = EventLogger(config.data_dir / "eval_logs.db")
        manifest = refresh_chroma_snapshot(arguments.file, source.path, source.collection, arguments.version, logger)
        print(json.dumps(manifest, sort_keys=True))
        return

    if arguments.command == "rollback-rag":
        from framework.rag_refresh import rollback_chroma_snapshot

        config = load_config(Path(arguments.config_dir), arguments.profile)
        if arguments.source not in config.rag_sources:
            raise ValueError(f"unknown RAG source: {arguments.source}")
        source = config.rag_sources[arguments.source]
        logger = EventLogger(config.data_dir / "eval_logs.db")
        manifest = rollback_chroma_snapshot(source.path, arguments.version, logger)
        print(json.dumps(manifest, sort_keys=True))
        return

    config, logger, orchestrator = _build_runtime(arguments.profile)
    if arguments.command == "eval":
        scores = run_regression_suite(orchestrator.agents, load_golden_sets(Path(__file__).parent / "eval" / "golden_sets"), logger)
        for name, score in scores.items():
            print(f"{name}: {score}")
        if any(_evaluation_score_failed(score) for score in scores.values()):
            raise SystemExit(1)
        return
    if config.bind_host == "0.0.0.0":
        raise RuntimeError("refusing to bind the control API to 0.0.0.0")
    try:
        import uvicorn
    except ImportError as exc:
        raise RuntimeError("API serving requires `pip install .`") from exc
    app = create_app(
        orchestrator,
        TaskStore(config.data_dir / "tasks.db"),
        rate_limit=config.rate_limit,
        pipelines=config.pipelines,
        max_concurrent_tasks=config.max_concurrent_tasks,
        max_queued_tasks=config.max_queued_tasks,
    )
    uvicorn.run(app, host=config.bind_host, port=arguments.port)


if __name__ == "__main__":
    main()
