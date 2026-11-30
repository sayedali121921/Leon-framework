"""Shared, cross-platform paths for user data, logs, and local models."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath, PureWindowsPath

from platformdirs import user_data_dir, user_log_dir


APPLICATION_NAME = "CyberAgentFramework"


def app_data_dir() -> Path:
    return Path(user_data_dir(APPLICATION_NAME, appauthor=False))


def app_log_dir() -> Path:
    return Path(user_log_dir(APPLICATION_NAME, appauthor=False))


def resolve_config_path(value: str | os.PathLike[str], relative_to: Path) -> Path:
    """Expand a configured path and preserve either POSIX or Windows absolutes."""
    text = os.path.expandvars(os.fspath(value))
    candidate = Path(text).expanduser()
    if (
        candidate.is_absolute()
        or PurePosixPath(text).is_absolute()
        or PureWindowsPath(text).is_absolute()
    ):
        return candidate
    return relative_to / candidate


def models_dir(
    configured: str | os.PathLike[str] | None = None,
    project_root: Path | None = None,
    default_root: Path | None = None,
) -> Path:
    value = os.environ.get("CYBER_AGENT_MODELS_DIR") or configured
    if value is None:
        return (default_root or app_data_dir()) / "models"
    return resolve_config_path(value, project_root or Path.cwd())


def data_dir(configured: str | os.PathLike[str] | None = None, project_root: Path | None = None) -> Path:
    value = os.environ.get("CYBER_AGENT_DATA_DIR") or configured
    if value is None:
        return app_data_dir() / "data"
    return resolve_config_path(value, project_root or Path.cwd())
