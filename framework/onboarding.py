"""Hardware-aware local setup helpers used by the Windows installer and UI."""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any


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


MODEL_PRESETS: dict[int, dict[str, Any]] = {
    6: {
        "models": {
            "orchestrator": "qwen3:1.7b",
            "fast": "qwen3:4b-instruct",
            "reasoner": "qwen3:4b-thinking",
            "coder": "qwen2.5-coder:3b",
            "general": "qwen3:4b-instruct",
        },
        "contexts": {"orchestrator": 4096, "fast": 4096, "reasoner": 8192, "coder": 8192, "general": 4096},
    },
    8: {
        "models": {
            "orchestrator": "qwen3:1.7b",
            "fast": "qwen3:4b-instruct",
            "reasoner": "qwen3:8b",
            "coder": "qwen2.5-coder:7b",
            "general": "qwen3:4b-instruct",
        },
        "contexts": {"orchestrator": 4096, "fast": 4096, "reasoner": 8192, "coder": 8192, "general": 4096},
    },
    16: {
        "models": {
            "orchestrator": "qwen3:4b-instruct",
            "fast": "qwen3:8b",
            "reasoner": "qwen3:14b",
            "coder": "qwen2.5-coder:14b",
            "general": "qwen3:8b",
        },
        "contexts": {"orchestrator": 4096, "fast": 8192, "reasoner": 16384, "coder": 8192, "general": 8192},
    },
}


class SetupError(RuntimeError):
    """A setup failure with a user-readable message."""


def _ram_gb() -> float:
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


def _gpu_info() -> tuple[float, str | None, str]:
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
    vram_gb, gpu_name, source = _gpu_info()
    return HardwareInfo(ram_gb=round(_ram_gb(), 1), vram_gb=round(vram_gb, 1), gpu_name=gpu_name, detection_source=source)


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
    return ResourceUsage(
        round(ram_used, 1) if ram_used is not None else None,
        round(ram_total, 1) if ram_total is not None else None,
        round(vram_used, 1) if vram_used is not None else None,
        round(vram_total, 1) if vram_total is not None else None,
        gpu_name,
    )


def choose_tier(vram_gb: float) -> int:
    """Select the closest supported tier; sub-6GB systems use the smallest preset."""
    if vram_gb >= 16:
        return 16
    if vram_gb >= 8:
        return 8
    return 6


def render_profile(tier: int) -> str:
    if tier not in MODEL_PRESETS:
        raise ValueError("hardware tier must be 6, 8, or 16 GB")
    preset = MODEL_PRESETS[tier]
    lines = [f"# Automatically generated for the {tier} GB VRAM tier.", "models:"]
    lines.extend(f"  {alias}: {model}" for alias, model in preset["models"].items())
    lines.append("model_contexts:")
    lines.extend(f"  {alias}: {context}" for alias, context in preset["contexts"].items())
    lines.append("")
    return "\n".join(lines)


def write_profile(config_dir: str | Path, tier: int) -> Path:
    path = Path(config_dir) / "local.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_profile(tier), encoding="utf-8")
    return path


def pull_models(tier: int, ollama_exe: str = "ollama") -> None:
    if tier not in MODEL_PRESETS:
        raise ValueError("hardware tier must be 6, 8, or 16 GB")
    models = list(dict.fromkeys(MODEL_PRESETS[tier]["models"].values()))
    for model in models:
        print(f"Downloading {model}. Ollama will show download progress.", flush=True)
        try:
            subprocess.run([ollama_exe, "pull", model], check=True)
        except FileNotFoundError as exc:
            raise SetupError("Ollama is not installed or its executable path was not found.") from exc
        except subprocess.CalledProcessError as exc:
            raise SetupError(f"Download failed for {model}; check the connection and run setup again to retry.") from exc


def run_sample_task(config_dir: str | Path) -> str:
    from framework.bootstrap import build_orchestrator
    from framework.config import load_config
    from framework.orchestrator import EventLogger

    with tempfile.TemporaryDirectory(prefix="cyber-agent-onboarding-") as temporary:
        root = Path(temporary)
        config = load_config(config_dir, "local")
        logger = EventLogger(root / "events.db")
        orchestrator = build_orchestrator(config, logger)
        orchestrator.prewarm_resident()
        result = orchestrator.dispatch_auto("Reply with one short sentence confirming that local model setup is ready.")
        if result.get("status") != "ok" or not result.get("response"):
            raise SetupError("The sample task did not complete. Check the selected models and available memory.")
        return str(result["response"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Detect hardware and prepare local model settings.")
    parser.add_argument("--config-dir", required=True, help="user configuration directory")
    parser.add_argument("--ollama-exe", default="ollama", help="Ollama executable path")
    parser.add_argument("--tier", type=int, choices=(6, 8, 16), help="override automatic VRAM tier")
    parser.add_argument("--skip-pull", action="store_true", help="write settings without downloading models")
    parser.add_argument("--skip-sample", action="store_true", help="write settings without running the sample task")
    args = parser.parse_args()
    try:
        hardware = detect_hardware()
        tier = args.tier or choose_tier(hardware.vram_gb)
        print(f"Detected {hardware.ram_gb:.1f} GB RAM; {hardware.vram_gb:.1f} GB VRAM ({hardware.gpu_name or hardware.detection_source}).")
        if hardware.vram_gb < 6:
            if hardware.gpu_name:
                print("This GPU is below 6 GB; using the smallest model preset. CPU fallback may reduce speed.")
            else:
                print("No compatible GPU memory was detected; using the smallest model preset. Inference may run on the CPU and take longer.")
        write_profile(args.config_dir, tier)
        if not args.skip_pull:
            pull_models(tier, args.ollama_exe)
        if not args.skip_sample:
            sample = run_sample_task(args.config_dir)
            print(f"Sample task: {sample}")
        print(f"Setup complete. Hardware tier: {tier} GB. Configuration: {Path(args.config_dir) / 'local.yaml'}")
        return 0
    except SetupError as exc:
        print(f"Setup could not finish: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        # Keep the first-run flow approachable while preserving the raw reason for support.
        print(f"Setup could not finish: {exc}. Check Ollama and the selected models, then rerun setup.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
