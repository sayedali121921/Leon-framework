"""Hardware-aware local setup helpers used by the Windows installer and UI."""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path
import shutil
import subprocess


@dataclass(frozen=True)
class HardwareInfo:
    ram_gb: float
    vram_gb: float
    gpu_name: str | None
    detection_source: str


@dataclass(frozen=True)
class ResourceUsage:
    ram_used_gb: float | None
    ram_total_gb: float | None
    vram_used_gb: float | None
    vram_total_gb: float | None
    gpu_name: str | None = None


@lru_cache(maxsize=1)
def _detected_gpu_name() -> str | None:
    """Return the GPU identity from hardware detection, independent of telemetry."""
    try:
        from framework.system_check import detect_gpu_hardware

        return detect_gpu_hardware().name
    except (ImportError, OSError):
        return None


def get_system_memory_gb() -> float:
    if os.name == "nt":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        state = MemoryStatus()
        state.dwLength = ctypes.sizeof(state)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(state)):
            return state.ullTotalPhys / (1024 ** 3)
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="ascii").splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) / (1024 ** 2)
    return 0.0


def detect_gpu_and_vram() -> tuple[float, str | None, str]:
    nvidia_smi = shutil.which("nvidia-smi")
    if nvidia_smi:
        try:
            output = subprocess.check_output(
                [nvidia_smi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                text=True, timeout=5, stderr=subprocess.DEVNULL,
            )
            devices = [line.split(",", 1) for line in output.splitlines() if "," in line]
            if devices:
                vram = max(float(item[1].strip()) for item in devices) / 1024
                return vram, devices[0][0].strip(), "nvidia-smi"
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    if os.name == "nt":
        registry_script = r"""
$items = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Video' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
  $entry = Get-ItemProperty $_.PSPath -Name 'HardwareInformation.qwMemorySize' -ErrorAction SilentlyContinue
  if ($entry) {
    $value = $entry.'HardwareInformation.qwMemorySize'
    if ($value -is [byte[]] -and $value.Length -ge 8) { $bytes = $value; $size = [BitConverter]::ToUInt64($bytes, 0) }
    elseif ($value -is [long] -or $value -is [int64]) { $size = [int64]$value }
    else { $size = 0 }
    if ($size -gt 0) { [pscustomobject]@{ Memory = $size } }
  }
}
$items | ConvertTo-Json -Compress
"""
        try:
            output = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", registry_script],
                text=True, timeout=8, stderr=subprocess.DEVNULL,
            )
            registry_items = json.loads(output)
            if isinstance(registry_items, dict):
                registry_items = [registry_items]
            sizes = [int(item["Memory"]) for item in registry_items if item.get("Memory")]
            if sizes:
                name = subprocess.check_output(
                    ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_VideoController | Select-Object -First 1 -ExpandProperty Name)"],
                    text=True, timeout=8, stderr=subprocess.DEVNULL,
            ).strip()
                return max(sizes) / (1024 ** 3), name or None, "Windows video registry"
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, json.JSONDecodeError):
            pass
        command = (
            "Get-CimInstance Win32_VideoController | "
            "Select-Object Name,AdapterRAM | ConvertTo-Json -Compress"
        )
        try:
            output = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", command],
                text=True, timeout=8, stderr=subprocess.DEVNULL,
            )
            devices = json.loads(output)
            if isinstance(devices, dict):
                devices = [devices]
            devices = [device for device in devices if device.get("AdapterRAM") and device.get("Name")]
            if devices:
                device = max(devices, key=lambda item: int(item["AdapterRAM"]))
                return int(device["AdapterRAM"]) / (1024 ** 3), str(device["Name"]), "Windows WMI"
        except (OSError, ValueError, subprocess.SubprocessError, json.JSONDecodeError):
            pass
    for path in Path("/sys/class/drm").glob("card*/device/mem_info_vram_total"):
        try:
            return int(path.read_text().strip()) / (1024 ** 3), path.parents[1].name, "DRM sysfs"
        except (OSError, ValueError):
            continue
    return 0.0, None, "no GPU telemetry available"


def detect_hardware() -> HardwareInfo:
    vram_gb, gpu_name, source = detect_gpu_and_vram()
    return HardwareInfo(ram_gb=round(get_system_memory_gb(), 1), vram_gb=round(vram_gb, 1), gpu_name=gpu_name, detection_source=source)


def read_resource_usage() -> ResourceUsage:
    """Read current RAM and NVIDIA VRAM usage without guessing when unavailable."""
    ram_used = ram_total = None
    if os.name == "nt":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        state = MemoryStatus()
        state.dwLength = ctypes.sizeof(state)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(state)):
            ram_total = state.ullTotalPhys / (1024 ** 3)
            ram_used = ram_total - state.ullAvailPhys / (1024 ** 3)
    else:
        meminfo = Path("/proc/meminfo")
        if meminfo.exists():
            values: dict[str, int] = {}
            for line in meminfo.read_text(encoding="ascii").splitlines():
                if line.startswith(("MemTotal:", "MemAvailable:")):
                    name, value, *_ = line.split()
                    values[name.rstrip(":")] = int(value)
            if "MemTotal" in values and "MemAvailable" in values:
                ram_total = values["MemTotal"] / (1024 ** 2)
                ram_used = (values["MemTotal"] - values["MemAvailable"]) / (1024 ** 2)

    vram_used = vram_total = None
    gpu_name = None
    nvidia_smi = shutil.which("nvidia-smi")
    if nvidia_smi:
        try:
            output = subprocess.check_output(
                [nvidia_smi, "--query-gpu=name,memory.used,memory.total", "--format=csv,noheader,nounits"],
                text=True, timeout=5, stderr=subprocess.DEVNULL,
            )
            first = next(line for line in output.splitlines() if line.strip())
            gpu_name, used, total = (part.strip() for part in first.split(",", 2))
            vram_used, vram_total = float(used) / 1024, float(total) / 1024
        except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
            pass
    if not gpu_name:
        gpu_name = _detected_gpu_name()
    return ResourceUsage(
        round(ram_used, 1) if ram_used is not None else None,
        round(ram_total, 1) if ram_total is not None else None,
        round(vram_used, 1) if vram_used is not None else None,
        round(vram_total, 1) if vram_total is not None else None,
        gpu_name,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Print local system setup diagnostics.")
    parser.add_argument("--config-dir", help="configuration directory (defaults to the bundled config)")
    args = parser.parse_args()
    if args.config_dir:
        os.environ["CYBER_AGENT_CONFIG_DIR"] = str(Path(args.config_dir).resolve())
    from framework.system_check import print_system_check_report

    return print_system_check_report()


if __name__ == "__main__":
    raise SystemExit(main())
