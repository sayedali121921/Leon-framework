"""Resource ceilings applied to every registered tool process and descendant."""

from __future__ import annotations

from collections.abc import Sequence
import os
from pathlib import Path
import re
import time
import uuid


MAX_TOOL_ADDRESS_SPACE_BYTES = 1_073_741_824
MAX_TOOL_PROCESS_COUNT = 32
MAX_TOOL_CPU_SECONDS = 600
CGROUP_ROOT = Path("/sys/fs/cgroup/leon-framework-tools")
CGROUP_CONTROLLERS = {"cpu", "memory", "pids"}


def cgroup_limit_values(*, aggregate: bool) -> dict[str, str]:
    if aggregate:
        return {"memory.max": "4294967296", "cpu.max": "400000 100000", "pids.max": "64"}
    return {"memory.max": "2147483648", "cpu.max": "200000 100000", "pids.max": "32"}


def configure_cgroup_limits(path: Path, *, aggregate: bool) -> None:
    for name, value in cgroup_limit_values(aggregate=aggregate).items():
        (path / name).write_text(value, encoding="ascii")
    swap_limit = path / "memory.swap.max"
    if swap_limit.exists():
        swap_limit.write_text("0", encoding="ascii")
    oom_group = path / "memory.oom.group"
    if oom_group.exists():
        oom_group.write_text("1", encoding="ascii")


def initialize_cgroup_root(root: Path = CGROUP_ROOT) -> Path:
    parent = root.parent
    controllers_file = parent / "cgroup.controllers"
    subtree_file = parent / "cgroup.subtree_control"
    if not controllers_file.is_file() or not subtree_file.is_file():
        raise RuntimeError("live-tool limits require a writable cgroup v2 hierarchy")
    available = set(controllers_file.read_text(encoding="ascii").split())
    missing = CGROUP_CONTROLLERS - available
    if missing:
        raise RuntimeError("cgroup v2 is missing required controllers: " + ", ".join(sorted(missing)))
    enabled = set(subtree_file.read_text(encoding="ascii").split())
    to_enable = CGROUP_CONTROLLERS - enabled
    if to_enable:
        subtree_file.write_text(" ".join(f"+{name}" for name in sorted(to_enable)), encoding="ascii")
    root.mkdir(mode=0o755, exist_ok=True)
    root_controllers = root / "cgroup.controllers"
    if not root_controllers.is_file() or not CGROUP_CONTROLLERS <= set(root_controllers.read_text(encoding="ascii").split()):
        raise RuntimeError("live-tool cgroup controllers are unavailable below the managed cgroup")
    configure_cgroup_limits(root, aggregate=True)
    subtree = root / "cgroup.subtree_control"
    enabled = set(subtree.read_text(encoding="ascii").split())
    to_enable = CGROUP_CONTROLLERS - enabled
    if to_enable:
        subtree.write_text(" ".join(f"+{name}" for name in sorted(to_enable)), encoding="ascii")
    return root


def create_tool_cgroup(root: Path, name: str) -> Path:
    if not re.fullmatch(r"tool-[a-f0-9]{32}", name):
        raise ValueError("tool cgroup name is invalid")
    path = root / name
    path.mkdir(mode=0o755)
    try:
        configure_cgroup_limits(path, aggregate=False)
    except OSError:
        path.rmdir()
        raise
    return path


def new_tool_cgroup_name() -> str:
    return "tool-" + uuid.uuid4().hex


def cgroup_attach_preexec(path: Path):
    """Return a pre-exec hook that attaches the child before its command starts."""
    def attach() -> None:
        with (path / "cgroup.procs").open("w", encoding="ascii") as processes:
            processes.write(str(os.getpid()))
    return attach


def remove_tool_cgroup(path: Path, timeout_seconds: float = 3.0) -> None:
    kill = path / "cgroup.kill"
    if kill.is_file():
        kill.write_text("1", encoding="ascii")
    events = path / "cgroup.events"
    deadline = time.monotonic() + timeout_seconds
    while events.is_file():
        values = dict(
            line.split(maxsplit=1) for line in events.read_text(encoding="ascii").splitlines()
            if len(line.split(maxsplit=1)) == 2
        )
        if values.get("populated") == "0":
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("live-tool cgroup remained populated after process cleanup")
        time.sleep(0.01)
    path.rmdir()


def resource_limited_command(command: Sequence[str], *, cpu_seconds: int) -> list[str]:
    if not command or any(not isinstance(part, str) or not part or "\x00" in part for part in command):
        raise ValueError("tool command must contain non-empty arguments without NUL bytes")
    if not isinstance(cpu_seconds, int) or isinstance(cpu_seconds, bool) or not 1 <= cpu_seconds <= MAX_TOOL_CPU_SECONDS:
        raise ValueError(f"CPU limit must be between 1 and {MAX_TOOL_CPU_SECONDS} seconds")
    return [
        "/usr/bin/prlimit",
        f"--as={MAX_TOOL_ADDRESS_SPACE_BYTES}",
        f"--cpu={cpu_seconds}",
        f"--nproc={MAX_TOOL_PROCESS_COUNT}",
        "--",
        *command,
    ]
