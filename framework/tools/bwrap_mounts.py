"""Small, platform-independent Bubblewrap mount argument helpers."""

from pathlib import Path


def append_nikto_data_mount(command: list[str], data_dir: Path) -> None:
    """Expose Nikto's data directory read-only when it exists on the host."""
    if data_dir.is_dir():
        command.extend(["--dir", "/var", "--dir", "/var/lib"])
        command.extend(["--ro-bind", str(data_dir), "/var/lib/nikto"])
