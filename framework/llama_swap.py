"""Pinned llama-swap configuration for the local GGUF roster."""

from __future__ import annotations

from pathlib import Path, PureWindowsPath
from typing import Any

import psutil

from framework.config import AppConfig


LLAMA_SWAP_VERSION = "v272"
LLAMA_SWAP_WINDOWS_SHA256 = "a1784767d662503bdc85649f939747109229306bd818e77a417c52da28c0084c"
LLAMA_CPP_BUILD = "b12644"
LLAMA_CPP_ARCHIVE_SHA256 = {
    "cpu": "245c62729788171ee29259cc7c6a69ed2af79701dc537983d677c841d9076029",
    "cuda-12.4": "b72264d4a3222828ce9c6a818e38766797948f8503742b217937bfc823929a5d",
    "cuda-13.5": "410e321c23a55d7422a95b9a18ee8733ff654f3382608a87dd28047ecdf39fcf",
}


def _path_for_llama_swap(value: str | Path) -> str:
    """Serialize native paths and Windows absolute paths independently of host OS."""
    text = str(value)
    windows_path = PureWindowsPath(text)
    normalized = windows_path.as_posix() if windows_path.is_absolute() else Path(text).as_posix()
    return normalized.replace('"', '\\"')


def render_swap_config(
    config: AppConfig,
    llama_server: str | Path,
    total_ram_gb: float | None = None,
) -> dict[str, Any]:
    """Build model commands and groups from the hash-pinned local model config."""
    if set(config.model_paths) != set(config.models) or set(config.model_hashes) != set(config.models):
        raise ValueError("llama-swap config requires a local path and SHA256 for every model alias")
    unique: dict[str, dict[str, Any]] = {}
    core: set[str] = set()
    heavy: set[str] = set()
    # On lower-memory systems keep only the orchestrator resident. At 32 GB,
    # the additional cleaner residency avoids repeated swaps without crowding
    # the heavier reasoning/coder model group.
    if total_ram_gb is None:
        total_ram_gb = psutil.virtual_memory().total / (1024 ** 3)
    core_aliases = {"orchestrator"}
    if total_ram_gb >= 32 and "cleaner" in config.models:
        core_aliases.add("cleaner")
    for alias, model_id in config.models.items():
        context = config.model_contexts.get(alias, 8192)
        ngl = config.model_ngl.get(alias, 99)
        path = config.model_paths[alias]
        path_text = _path_for_llama_swap(path)
        binary_text = _path_for_llama_swap(llama_server)
        command = f'"{binary_text}" --model "{path_text}" --host 127.0.0.1 --port ${{PORT}} --jinja -c {context} -ngl {ngl}'
        reasoning_budget = config.model_reasoning_budgets.get(alias)
        if reasoning_budget is not None:
            command += f" --reasoning-budget {reasoning_budget}"
        current = {"cmd": command, "ttl": 0 if alias in core_aliases else 600}
        if model_id in unique and unique[model_id]["cmd"] != command:
            raise ValueError(f"model id {model_id} has conflicting path or runtime settings")
        unique[model_id] = current
        (core if alias in core_aliases else heavy).add(model_id)
    # A model shared by a core and heavy alias belongs to core, the resident set.
    heavy -= core
    groups: dict[str, dict[str, Any]] = {}
    if core:
        groups["core"] = {"persistent": True, "swap": False, "exclusive": False, "members": sorted(core)}
    if heavy:
        # Heavy and auxiliary models swap with one another while the single
        # orchestrator model remains resident.
        groups["heavy"] = {"swap": True, "exclusive": False, "members": sorted(heavy)}
    return {
        "models": unique,
        "routing": {"router": {"use": "group", "settings": {"groups": groups}}},
    }


def write_swap_config(
    config: AppConfig,
    llama_server: str | Path,
    destination: str | Path,
    runtime_backend: str | None = None,
) -> Path:
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("PyYAML is needed to generate the llama-swap configuration") from exc
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    content = yaml.safe_dump(render_swap_config(config, llama_server), sort_keys=False, allow_unicode=True)
    if runtime_backend is not None:
        if runtime_backend not in {"cpu", "cuda", "vulkan"}:
            raise ValueError(f"unsupported llama.cpp runtime backend: {runtime_backend}")
        content = f"# Project Leon llama.cpp backend: {runtime_backend}\n" + content
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)
    return path
