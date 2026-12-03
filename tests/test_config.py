import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path, PureWindowsPath

from framework.config import AppConfig, ConfigError, load_config
from framework.config.loader import AgentConfig, RAGConfig


class ConfigTests(unittest.TestCase):
    def test_resolves_data_paths_from_the_project_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            config_dir = project / "framework" / "config"
            config_dir.mkdir(parents=True)
            (config_dir / "base.yaml").write_text(
                "models: {orchestrator: router, general: general}\n"
                "rag_sources: {mitre: {path: rag, collection: mitre}}\n"
                "agents: {}\n"
                "data_dir: data\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("bind_host: 127.0.0.1\n", encoding="utf-8")
            config = load_config(config_dir)
            self.assertEqual(config.data_dir.resolve(), (project / "data").resolve())
            self.assertEqual(config.rag_sources["mitre"].path.resolve(), (project / "data" / "rag").resolve())

    def test_preserves_windows_absolute_model_paths_when_loaded_on_any_host(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_dir = Path(directory) / "framework" / "config"
            config_dir.mkdir(parents=True)
            (config_dir / "base.yaml").write_text(
                "models:\n"
                "  orchestrator:\n"
                "    id: router\n"
                "    path: C:/model-store/router.gguf\n"
                f"    sha256: '{'0' * 64}'\n"
                "  general:\n"
                "    id: general\n"
                "    path: C:/model-store/general.gguf\n"
                f"    sha256: '{'1' * 64}'\n"
                "agents: {}\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("{}\n", encoding="utf-8")
            config = load_config(config_dir)
        self.assertEqual(
            PureWindowsPath(str(config.model_paths["orchestrator"])).as_posix(),
            "C:/model-store/router.gguf",
        )

    def test_resolves_relative_model_paths_from_linux_style_models_dir(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_dir = Path(directory) / "framework" / "config"
            config_dir.mkdir(parents=True)
            (config_dir / "base.yaml").write_text(
                "models:\n"
                "  orchestrator:\n"
                "    id: router\n"
                "    path: router.gguf\n"
                f"    sha256: '{'0' * 64}'\n"
                "  general:\n"
                "    id: general\n"
                "    path: general.gguf\n"
                f"    sha256: '{'1' * 64}'\n"
                "agents: {}\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("{}\n", encoding="utf-8")
            with patch.dict("os.environ", {"CYBER_AGENT_MODELS_DIR": "/var/lib/leon/models"}):
                config = load_config(config_dir)
        self.assertEqual(config.model_paths["orchestrator"].as_posix(), "/var/lib/leon/models/router.gguf")

    def test_discovers_user_models_directory_from_pinned_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_dir = root / "framework" / "config"
            config_dir.mkdir(parents=True)
            (config_dir / "base.yaml").write_text(
                "models:\n"
                "  orchestrator: {id: router, path: router.gguf, sha256: '" + "0" * 64 + "'}\n"
                "  general: {id: general, path: general.gguf, sha256: '" + "1" * 64 + "'}\n"
                "agents: {}\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("{}\n", encoding="utf-8")
            user_models = root / "operator" / "models"
            user_models.mkdir(parents=True)
            (user_models / "router.gguf").touch()
            (user_models / "general.gguf").touch()
            with patch.dict("os.environ", {}, clear=True), patch("framework.paths.Path.home", return_value=user_models.parent):
                config = load_config(config_dir)

        self.assertEqual(config.model_paths["orchestrator"].parent, user_models)

    def test_explicit_models_directory_takes_precedence_over_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            config_dir = project / "framework" / "config"
            config_dir.mkdir(parents=True)
            (config_dir / "base.yaml").write_text(
                "models:\n"
                "  orchestrator: {id: router, path: router.gguf, sha256: '" + "0" * 64 + "'}\n"
                "  general: {id: general, path: general.gguf, sha256: '" + "1" * 64 + "'}\n"
                "agents: {}\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("models_dir: explicit-models\n", encoding="utf-8")
            discovered = project / "models"
            discovered.mkdir()
            (discovered / "present.gguf").touch()
            for env in ({}, {"CYBER_AGENT_MODELS_DIR": str(project / "discovered")}):
                with patch.dict("os.environ", env, clear=True):
                    config = load_config(config_dir)
                self.assertEqual(
                    config.model_paths["orchestrator"].resolve(),
                    (project / "explicit-models" / "router.gguf").resolve(),
                )

    def test_uses_platformdirs_data_directory_for_cli_and_gui_default(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_dir = Path(directory) / "framework" / "config"
            config_dir.mkdir(parents=True)
            (config_dir / "base.yaml").write_text(
                "models: {orchestrator: router, general: general}\nagents: {}\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("{}\n", encoding="utf-8")
            with patch("framework.paths.user_data_dir", return_value=str(Path(directory) / "user-data")):
                config = load_config(config_dir)
        self.assertEqual(config.data_dir, Path(directory) / "user-data" / "data")

    def test_rejects_public_api_bind_addresses(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_dir = Path(directory)
            (config_dir / "base.yaml").write_text(
                "models: {orchestrator: router, general: general}\nagents: {}\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("bind_host: 8.8.8.8\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_dir)

    def test_rejects_wildcard_api_bind_addresses(self) -> None:
        for host in ("0.0.0.0", "::"):
            with self.subTest(host=host):
                config = AppConfig(
                    models={"orchestrator": "router", "general": "general"},
                    rag_sources={},
                    agents={},
                    bind_host=host,
                )
                with self.assertRaisesRegex(ConfigError, "wildcard"):
                    config.validate()

    def test_private_bind_host_can_be_overridden_for_same_host_container(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_dir = Path(directory)
            (config_dir / "base.yaml").write_text(
                "models: {orchestrator: router, general: general}\nagents: {}\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("bind_host: 127.0.0.1\n", encoding="utf-8")
            with patch.dict("os.environ", {"CYBER_AGENT_BIND_HOST": "172.30.251.2"}):
                config = load_config(config_dir)
        self.assertEqual(config.bind_host, "172.30.251.2")

    def test_rejects_remote_llama_server_endpoint(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "general": "general"},
            rag_sources={}, agents={}, llama_server_url="http://192.0.2.20:8080",
        )
        with self.assertRaisesRegex(ConfigError, "llama_server_url.*loopback"):
            config.validate()

    def test_rejects_runtime_configuration_errors_at_startup(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "general": "general", "fast": "fast"},
            rag_sources={"source": RAGConfig("source", "unsupported", Path("data"), "source")},
            agents={"recon": AgentConfig("recon", "fast", tools=("unknown_tool",))},
            pipelines={"empty": ()},
        )
        with self.assertRaisesRegex(ConfigError, "unsupported backend"):
            config.validate()

    def test_requires_a_general_fallback_model(self) -> None:
        config = AppConfig(models={"orchestrator": "router"}, rag_sources={}, agents={})
        with self.assertRaisesRegex(ConfigError, "general"):
            config.validate()

    def test_validates_per_alias_model_context_budgets(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "general": "general"},
            rag_sources={},
            agents={},
            model_contexts={"orchestrator": 4096, "general": 8192},
        )
        config.validate()
        with self.assertRaisesRegex(ConfigError, "at least 2048"):
            AppConfig(
                models={"orchestrator": "router", "general": "general"},
                rag_sources={}, agents={}, model_contexts={"orchestrator": 1024},
            ).validate()

    def test_validates_per_alias_reasoning_budgets(self) -> None:
        base = {
            "models": {"orchestrator": "router", "general": "general"},
            "rag_sources": {},
            "agents": {},
        }
        AppConfig(**base, model_reasoning_budgets={"general": 128}).validate()
        with self.assertRaisesRegex(ConfigError, "configured model aliases"):
            AppConfig(**base, model_reasoning_budgets={"planner": 128}).validate()
        with self.assertRaisesRegex(ConfigError, "between 0 and 8192"):
            AppConfig(**base, model_reasoning_budgets={"general": 9000}).validate()

    def test_validates_fallback_targets_and_cycles(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "general": "general"},
            rag_sources={},
            agents={"recon": AgentConfig("recon", "general"), "review": AgentConfig("review", "general")},
            fallback_chains={"recon": ("review", "general")},
        )
        config.validate()
        with self.assertRaisesRegex(ConfigError, "must not repeat"):
            AppConfig(
                models=config.models, rag_sources={}, agents=config.agents,
                fallback_chains={"recon": ("recon",)},
            ).validate()

    def test_validates_tool_timeout_policy(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "general": "general"},
            rag_sources={}, agents={}, tool_timeouts={"parse_nmap": 15},
        )
        config.validate()
        with self.assertRaisesRegex(ConfigError, "between 1 and 300"):
            AppConfig(
                models=config.models, rag_sources={}, agents={}, tool_timeouts={"parse_log": 0},
            ).validate()
        with self.assertRaisesRegex(ConfigError, "unknown model alias"):
            AppConfig(
                models={"orchestrator": "router", "general": "general"},
                rag_sources={}, agents={}, model_contexts={"planner": 8192},
            ).validate()


if __name__ == "__main__":
    unittest.main()
