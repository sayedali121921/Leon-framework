"""Reusable Windows first-run diagnostics and safe setup helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request
from typing import Callable, Iterable

from framework.paths import (
    APPLICATION_NAME as APPLICATION_DISPLAY_NAME,
    app_data_dir as platform_app_data_dir,
    app_log_dir as platform_app_log_dir,
    models_dir as configured_models_dir,
)


EMBEDDING_MODEL = "nomic-embed-text-v1.5.Q4_K_M.gguf"
EMBEDDING_MODEL_URL = (
    "https://huggingface.co/nomic-ai/nomic-embed-text-v1.5-GGUF/resolve/main/"
    + EMBEDDING_MODEL
)
MIN_EMBEDDING_BYTES = 75_000_000
EXPECTED_EMBEDDING_BYTES = 84_106_624
WINDOWS_LLAMA_CPP_BASE = "https://github.com/ggml-org/llama.cpp/releases/download/b12644/"
WINDOWS_LLAMA_SWAP_URL = "https://github.com/mostlygeek/llama-swap/releases/download/v272/llama-swap_272_windows_amd64.zip"
WINDOWS_LLAMA_SWAP_SHA256 = "a1784767d662503bdc85649f939747109229306bd818e77a417c52da28c0084c"
WINDOWS_LLAMA_SERVER_ASSETS = {
    "cpu": ("llama-b12644-bin-win-cpu-x64.zip", "245c62729788171ee29259cc7c6a69ed2af79701dc537983d677c841d9076029", 25_097_513),
    "cuda": ("llama-b12644-bin-win-cuda-12.4-x64.zip", "b72264d4a3222828ce9c6a818e38766797948f8503742b217937bfc823929a5d", 358_032_118),
    "vulkan": ("llama-b12644-bin-win-vulkan-x64.zip", "8ff3afebf1ee0d030c3f30450868f9177d0caf053b1aadcab1780067527c6f22", 38_939_678),
}
WINDOWS_LLAMA_CUDART_ASSET = (
    "cudart-llama-bin-win-cuda-12.4-x64.zip",
    "8c79a9b226de4b3cacfd1f83d24f962d0773be79f1e7b75c6af4ded7e32ae1d6",
    391_443_627,
)
GENERIC_WHEEL_INDEX = "https://abetlen.github.io/llama-cpp-python/whl/cpu"
WHEEL_VARIANTS = {
    # The upstream CPU index is the conservative baseline. An AVX2 wheel must be
    # supplied by a release we have explicitly validated for the supported host.
    "avx2": {"url_env": "CYBER_AGENT_LLAMA_AVX2_WHEEL", "index_url": None},
    "generic": {"url_env": None, "index_url": GENERIC_WHEEL_INDEX},
}


def app_data_dir() -> Path:
    return platform_app_data_dir()


def app_log_dir(root: str | Path | None = None) -> Path:
    return Path(root) / "logs" if root is not None else platform_app_log_dir()


def setup_log_path(root: str | Path | None = None) -> Path:
    return app_log_dir(root) / "setup.log"


@dataclass(frozen=True)
class SystemCheckResult:
    key: str
    label: str
    status: str
    message: str
    optional: bool = False
    fix_available: bool = False


@dataclass(frozen=True)
class SystemReport:
    checks: tuple[SystemCheckResult, ...]
    cpu_tier: str
    avx2: bool
    avx512: bool
    ram_gb: float | None
    gpu_name: str | None
    vram_gb: float | None
    free_disk_gb: float | None
    required_download_bytes: int
    continue_enabled: bool
    completed: bool
    degraded_embeddings: bool

    def as_dict(self) -> dict[str, object]:
        return {**asdict(self), "checks": [asdict(item) for item in self.checks]}


@dataclass(frozen=True)
class GPUDevice:
    vendor: str
    name: str | None
    vram_gb: float | None


def _classify_gpu_vendor(name: str, compatibility: str = "") -> str:
    value = f"{name} {compatibility}".casefold()
    if "nvidia" in value or "geforce" in value or "quadro" in value or "tesla" in value:
        return "nvidia"
    if "amd" in value or "advanced micro devices" in value or "radeon" in value:
        return "amd"
    if "intel" in value or "arc(tm)" in value:
        return "intel"
    return "other"


def detect_gpu_hardware() -> GPUDevice:
    """Detect NVIDIA with nvidia-smi, then inspect Windows video controllers."""
    nvidia_smi = shutil.which("nvidia-smi")
    if nvidia_smi:
        try:
            result = subprocess.run(
                [nvidia_smi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0:
                rows = [line.strip().split(",", 1) for line in result.stdout.splitlines() if "," in line]
                if rows:
                    name, memory = rows[0]
                    try:
                        vram = float(memory.strip()) / 1024
                    except ValueError:
                        vram = None
                    return GPUDevice("nvidia", name.strip(), vram)
        except (OSError, subprocess.SubprocessError):
            pass

    command = (
        "Get-CimInstance Win32_VideoController | "
        "Select-Object Name,AdapterCompatibility | ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, timeout=8,
        )
        if result.returncode != 0:
            return GPUDevice("unknown", None, None)
        raw = json.loads(result.stdout) if result.stdout.strip() else []
        controllers = raw if isinstance(raw, list) else [raw]
        controllers = [item for item in controllers if isinstance(item, dict) and item.get("Name")]
        if not controllers:
            return GPUDevice("none", None, None)
        classified = [
            (_classify_gpu_vendor(str(item["Name"]), str(item.get("AdapterCompatibility") or "")), str(item["Name"]))
            for item in controllers
        ]
        # Prefer a discrete AMD adapter when Windows also reports an Intel iGPU.
        vendor = next((kind for kind in ("amd", "intel", "other", "nvidia") if any(row[0] == kind for row in classified)), "unknown")
        names = [name for kind, name in classified if kind == vendor]
        name = "; ".join(names)
        vram_gb = None
        try:
            # Hardware identity and memory capacity come from different Windows
            # APIs. WMI reports the AMD adapter reliably but leaves its VRAM
            # unknown; reuse the registry-backed detector used by live status.
            from framework.onboarding import detect_gpu_and_vram

            detected_vram_gb, detected_name, _source = detect_gpu_and_vram()
            if detected_vram_gb > 0 and (
                not detected_name or detected_name.casefold() in name.casefold()
            ):
                vram_gb = detected_vram_gb
        except (ImportError, OSError, TypeError, ValueError):
            pass
        return GPUDevice(vendor, name, vram_gb)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return GPUDevice("unknown", None, None)


def is_vulkan_available() -> bool:
    """Check that a Vulkan loader and device are usable before selecting that build."""
    vulkaninfo = shutil.which("vulkaninfo")
    if vulkaninfo:
        try:
            result = subprocess.run([vulkaninfo, "--summary"], capture_output=True, text=True, timeout=15)
            return result.returncode == 0 and "GPU" in result.stdout and "deviceName" in result.stdout
        except (OSError, subprocess.SubprocessError):
            return False
    if os.name == "nt":
        try:
            import ctypes
            ctypes.WinDLL("vulkan-1.dll")
            return True
        except (AttributeError, OSError):
            return False
    return False


def select_llama_server_variant(gpu: GPUDevice, vulkan_available: bool) -> str:
    """Choose CUDA for NVIDIA, Vulkan for other detected/ambiguous GPUs, else CPU."""
    if gpu.vendor == "nvidia":
        return "cuda"
    if gpu.vendor == "none":
        return "cpu"
    return "vulkan" if vulkan_available else "cpu"


def _log_setup_check(path: Path, key: str, status: str, message: str, fix: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"timestamp": datetime.now(UTC).isoformat(), "check": key, "status": status, "message": message}
    if fix:
        entry["fix"] = fix
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def get_cpu_instruction_flags() -> set[str]:
    try:
        import cpuinfo

        return {str(flag).casefold() for flag in cpuinfo.get_cpu_info().get("flags", [])}
    except Exception:
        # Windows registry/CPUID parsing is intentionally not guessed here. A missing
        # detector leaves the generic baseline available and is recorded for support.
        return set()


def get_system_memory_gb() -> float | None:
    try:
        import psutil

        return psutil.virtual_memory().total / (1024**3)
    except Exception:
        return None


def detect_gpu_and_vram() -> tuple[str | None, float | None]:
    gpu = detect_gpu_hardware()
    return gpu.name, gpu.vram_gb


def _check_binary_version(binary: Path) -> tuple[bool, str]:
    if not binary.is_file():
        return False, f"llama-server is missing from {binary}. The model server is required."
    try:
        result = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"llama-server could not start: {exc}"
    if result.returncode:
        return False, f"llama-server --version failed (code {result.returncode})."
    version = (result.stdout or result.stderr).strip().splitlines()
    return True, version[0] if version else "llama-server starts successfully."


def _probe_embedding_binding(python_executable: str = sys.executable) -> tuple[bool, str, int | None]:
    code = (
        "from llama_cpp import llama_cpp; "
        "llama_cpp.llama_backend_init(); llama_cpp.llama_backend_free(); print('native runtime ready')"
    )
    try:
        result = subprocess.run([python_executable, "-c", code], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"Native binding probe could not run: {exc}", None
    output = (result.stdout + result.stderr).strip()
    if result.returncode == 0:
        return True, output or "llama-cpp-python native runtime loaded successfully.", 0
    unsigned = result.returncode & 0xFFFFFFFF
    if unsigned == 0xC000001D or "illegal instruction" in output.casefold():
        return False, "The installed native binding uses CPU instructions this system does not support (illegal instruction).", result.returncode
    if "modulenotfounderror" in output.casefold() or "no module named 'llama_cpp'" in output.casefold():
        return False, "llama-cpp-python is not installed; it is needed for Nomic search embeddings.", result.returncode
    return False, f"The llama-cpp-python native check failed (exit {result.returncode}): {output[-800:]}", result.returncode


def _get_free_disk_bytes(path: Path) -> int | None:
    try:
        path.mkdir(parents=True, exist_ok=True)
        return shutil.disk_usage(path).free
    except OSError:
        return None


def run_system_check(
    root: str | Path | None = None,
    log: bool = True,
    progress: Callable[[SystemCheckResult], None] | None = None,
) -> SystemReport:
    """Run the checks in onboarding order without changing the machine."""
    root_path = Path(root) if root else app_data_dir()
    model_dir = configured_models_dir(default_root=root_path)
    binary = root_path / "bin" / "llama-server.exe"
    swap_binary = root_path / "bin" / "llama-swap.exe"
    swap_config = root_path / "config" / "llama-swap.yaml"
    log_path = setup_log_path(root)
    checks: list[SystemCheckResult] = []

    def update(item: SystemCheckResult) -> None:
        if progress is not None:
            try:
                progress(item)
            except Exception:
                # A closed GUI must not interrupt local diagnostics.
                pass

    check_plan = (
        ("gpu", "GPU and VRAM"),
        ("llama_backend", "llama.cpp backend"),
        ("ram", "System memory"),
        ("cpu", "CPU instruction support"),
        ("llama_server", "llama-server"),
        ("llama_swap", "llama-swap model manager"),
        ("embedding_binding", "Nomic embedding runtime"),
        ("models", "Required model files"),
        ("disk", "Download disk space"),
    )
    for key, label in check_plan:
        update(SystemCheckResult(key, label, "checking", "Checking…"))

    def add(key: str, label: str, status: str, message: str, optional: bool = False, fix: bool = False) -> None:
        item = SystemCheckResult(key, label, status, message, optional, fix)
        checks.append(item)
        if log:
            _log_setup_check(log_path, key, status, message)
        update(item)

    gpu = detect_gpu_hardware()
    gpu_name, vram = gpu.name, gpu.vram_gb
    vulkan_available = is_vulkan_available()
    llama_variant = select_llama_server_variant(gpu, vulkan_available)
    if gpu_name:
        gpu_message = f"{gpu_name} ({gpu.vendor.upper()}) detected." + (f" {vram:.1f} GB VRAM." if vram is not None else "")
        gpu_status = "pass"
    elif gpu.vendor == "none":
        gpu_message = "No video controller was detected. The CPU llama.cpp build will be used; inference will be slower."
        gpu_status = "warning"
    else:
        gpu_message = "GPU detection was inconclusive. The setup will try Vulkan if its runtime is available."
        gpu_status = "warning"
    add("gpu", "GPU and VRAM", gpu_status, gpu_message, True)
    backend_message = f"Selected the Windows {llama_variant.upper()} llama.cpp backend for {gpu.vendor} GPU detection."
    if llama_variant == "cpu":
        backend_message += " Model inference will be slower without GPU acceleration."
    try:
        installed_selection = _read_llama_runtime_selection(root_path)
        backend_message += f" Installed binary is {str(installed_selection['variant']).upper()}."
    except RuntimeError:
        backend_message += " The selected binary has not been installed yet."
    add("llama_backend", "llama.cpp backend", "warning" if llama_variant == "cpu" else "pass", backend_message, True)

    ram = get_system_memory_gb()
    add("ram", "System memory", "pass" if ram is not None and ram >= 8 else "warning",
        f"{ram:.1f} GB system RAM detected." if ram is not None else "System RAM could not be detected. Check that Windows memory reporting is available.", True)

    flags = get_cpu_instruction_flags()
    avx2 = "avx2" in flags
    avx512 = any(flag.startswith("avx512") for flag in flags)
    tier = "avx512" if avx512 else "avx2" if avx2 else "generic"
    add("cpu", "CPU instruction support", "pass",
        f"Detected {tier.upper()} support. The generic wheel is safe for this system; faster variants will only be used when verified for these CPU features.")

    binary_ok, binary_message = _check_binary_version(binary)
    add("llama_server", "llama-server", "pass" if binary_ok else "fail", binary_message, False, not binary_ok)

    config_dir = Path(os.environ.get("CYBER_AGENT_CONFIG_DIR", Path(__file__).parent / "config"))
    app_config = None
    config_error = None
    try:
        from framework.config import load_config
        app_config = load_config(config_dir, "local")
    except Exception as exc:
        config_error = str(exc)
    swap_ok = swap_binary.is_file() and swap_config.is_file() and app_config is not None
    if swap_ok:
        try:
            import yaml
            from framework.llama_swap import render_swap_config
            configured = yaml.safe_load(swap_config.read_text(encoding="utf-8"))
            expected = render_swap_config(app_config, binary)
            installed_selection = _read_llama_runtime_selection(root_path)
            backend_header = f"# Project Leon llama.cpp backend: {installed_selection['variant']}"
            config_text = swap_config.read_text(encoding="utf-8")
            swap_ok = configured == expected and config_text.startswith(backend_header + "\n")
        except Exception as exc:
            swap_ok = False
            config_error = str(exc)
    if swap_ok:
        swap_message = f"llama-swap is installed and its generated config matches the pinned model roster ({swap_config})."
    else:
        swap_message = "llama-swap or its generated model config is missing or out of date. " + (config_error or "Install the pinned model manager and regenerate the local config.")
    add("llama_swap", "llama-swap model manager", "pass" if swap_ok else "fail", swap_message, False, not swap_ok)

    binding_ok, binding_message, _ = _probe_embedding_binding()
    add("embedding_binding", "Nomic embedding runtime", "pass" if binding_ok else "warning", binding_message, True, not binding_ok)

    model_path = model_dir / EMBEDDING_MODEL
    model_size = model_path.stat().st_size if model_path.is_file() else 0
    model_problems: list[str] = []
    try:
        config = app_config
        if config is None:
            raise RuntimeError(config_error or "configuration was unavailable")
        if set(config.model_paths) != set(config.models) or set(config.model_hashes) != set(config.models):
            model_problems.append("local.yaml must pin a path and SHA256 for every model alias")
        verified: dict[Path, str] = {}
        for alias, path in config.model_paths.items():
            if not path.is_file():
                model_problems.append(f"{alias}: missing {path}")
                continue
            if path not in verified:
                digest = hashlib.sha256()
                with path.open("rb") as model_file:
                    for block in iter(lambda: model_file.read(1024 * 1024), b""):
                        digest.update(block)
                verified[path] = digest.hexdigest()
            if verified[path].casefold() != config.model_hashes.get(alias, "").casefold():
                model_problems.append(f"{alias}: SHA256 mismatch for {path}")
        for name, pin in config.auxiliary_models.items():
            path = pin["path"]
            if not path.is_file():
                model_problems.append(f"{name}: missing {path}")
                continue
            if path not in verified:
                verified[path] = _calculate_sha256(path)
            if verified[path].casefold() != pin["sha256"].casefold():
                model_problems.append(f"{name}: SHA256 mismatch for {path}")
        if not config.model_paths:
            model_problems.append("no GGUF paths are configured")
    except Exception as exc:
        model_problems.append(f"could not read model pins: {exc}")
    embedding_ok = model_size >= MIN_EMBEDDING_BYTES
    if embedding_ok and _calculate_sha256(model_path).casefold() != "d4e388894e09cf3816e8b0896d81d265b55e7a9fff9ab03fe8bf4ef5e11295ac":
        embedding_ok = False
        model_problems.append(f"{EMBEDDING_MODEL}: SHA256 mismatch in {model_path}")
    model_ok = not model_problems and embedding_ok
    if model_problems:
        model_message = "Pinned GGUF model check failed: " + "; ".join(model_problems)
    elif not embedding_ok:
        model_message = f"Pinned GGUF files are verified, but {EMBEDDING_MODEL} is missing or incomplete in {model_dir}."
    else:
        model_message = f"All configured GGUF SHA256 pins and {EMBEDDING_MODEL} passed integrity checks."
    add("models", "Required model files", "pass" if model_ok else "fail", model_message, False, not model_problems and not embedding_ok)

    free = _get_free_disk_bytes(root_path)
    required_bytes = 0 if embedding_ok else EXPECTED_EMBEDDING_BYTES
    if not binary_ok:
        archive_estimate = WINDOWS_LLAMA_SERVER_ASSETS[llama_variant][2]
        if llama_variant == "cuda":
            archive_estimate += WINDOWS_LLAMA_CUDART_ASSET[2]
        required_bytes += archive_estimate * 3
    if not swap_ok:
        required_bytes += 24_174_334 * 3
    disk_ok = (required_bytes == 0 and free is None) or (free is not None and free >= required_bytes)
    if free is None:
        disk_message = "Free disk space could not be read. Check disk space before downloading required files."
    elif disk_ok:
        disk_message = f"{free / 1_000_000_000:.1f} GB is free; about {required_bytes / 1_000_000_000:.2f} GB is needed for the missing required files."
    else:
        disk_message = f"Not enough free disk space: {required_bytes / 1_000_000_000:.2f} GB is needed, {free / 1_000_000_000:.2f} GB is available. No download can start yet."
    add("disk", "Download disk space", "pass" if disk_ok else "fail", disk_message)

    hard_ok = binary_ok and swap_ok and model_ok and disk_ok
    return SystemReport(
        tuple(checks), tier, avx2, avx512, ram, gpu_name, vram,
        free / (1024**3) if free is not None else None, required_bytes, hard_ok, False, False,
    )


def _download_file(url: str, destination: Path, progress: Callable[[int, int | None], None] | None = None) -> None:
    """Resume an interrupted HTTP download using a .part file and Range."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    part = destination.with_suffix(destination.suffix + ".part")
    offset = part.stat().st_size if part.exists() else 0
    request = urllib.request.Request(url, headers={"User-Agent": "CyberAgentFramework/1.0", **({"Range": f"bytes={offset}-"} if offset else {})})
    with urllib.request.urlopen(request, timeout=30) as response:
        if offset and response.status != 206:
            offset = 0
        total_header = response.headers.get("Content-Length")
        total = offset + int(total_header) if total_header and total_header.isdigit() else None
        mode = "ab" if offset else "wb"
        downloaded = offset
        with part.open(mode) as stream:
            while chunk := response.read(1024 * 1024):
                stream.write(chunk)
                downloaded += len(chunk)
                if progress:
                    progress(downloaded, total)
    part.replace(destination)


def _write_llama_runtime_selection(root: Path, gpu: GPUDevice, variant: str, log_path: Path | None = None) -> Path:
    if variant not in WINDOWS_LLAMA_SERVER_ASSETS:
        raise ValueError(f"unsupported llama.cpp backend: {variant}")
    selection_path = root / "config" / "llama-runtime.json"
    selection_path.parent.mkdir(parents=True, exist_ok=True)
    selection = {
        "build": "b12644",
        "variant": variant,
        "gpu_vendor": gpu.vendor,
        "gpu_name": gpu.name,
    }
    selection_path.write_text(json.dumps(selection, indent=2) + "\n", encoding="utf-8")
    message = f"Selected and installed llama.cpp backend: {variant.upper()} ({gpu.vendor} GPU detection)."
    if variant == "cpu":
        message += " Inference will be slower without GPU acceleration."
    _log_setup_check(log_path or root / "logs" / "setup.log", "llama_server_variant", "warning" if variant == "cpu" else "pass", message)
    return selection_path


def _read_llama_runtime_selection(root: Path) -> dict[str, str | None]:
    selection_path = root / "config" / "llama-runtime.json"
    try:
        selection = json.loads(selection_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"llama.cpp backend selection is missing or invalid at {selection_path}: {exc}") from exc
    if not isinstance(selection, dict) or selection.get("variant") not in WINDOWS_LLAMA_SERVER_ASSETS:
        raise RuntimeError(f"llama.cpp backend selection is invalid at {selection_path}")
    return selection


def _extract_verified_zip(archive: Path, destination: Path) -> None:
    import zipfile

    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            candidate = (destination / member.filename).resolve()
            if destination.resolve() not in candidate.parents and candidate != destination.resolve():
                raise RuntimeError(f"The official llama.cpp archive contains an unsafe path: {member.filename}")
        bundle.extractall(destination)


def download_embedding_model(root: str | Path | None = None, progress: Callable[[int, int | None], None] | None = None) -> Path:
    root_path = Path(root) if root else app_data_dir()
    disk = _get_free_disk_bytes(root_path)
    if disk is not None and disk < EXPECTED_EMBEDDING_BYTES:
        raise RuntimeError(f"Need {EXPECTED_EMBEDDING_BYTES / 1_000_000_000:.2f} GB free, but only {disk / 1_000_000_000:.2f} GB is available.")
    destination = configured_models_dir(default_root=root_path) / EMBEDDING_MODEL
    _download_file(EMBEDDING_MODEL_URL, destination, progress)
    if destination.stat().st_size < MIN_EMBEDDING_BYTES:
        destination.unlink(missing_ok=True)
        raise RuntimeError("The downloaded model is smaller than expected and was removed. Retry when the connection is stable.")
    actual_hash = _calculate_sha256(destination)
    expected_hash = "D4E388894E09CF3816E8B0896D81D265B55E7A9FFF9AB03FE8BF4EF5E11295AC"
    if actual_hash.casefold() != expected_hash.casefold():
        destination.unlink(missing_ok=True)
        raise RuntimeError(f"The downloaded Nomic model failed SHA256 verification (expected {expected_hash}, got {actual_hash}); it was removed.")
    _log_setup_check(setup_log_path(root), "models", "pass", f"Downloaded {destination.stat().st_size} bytes.", "resumable Hugging Face download")
    return destination


def install_embedding_binding(
    root: str | Path | None = None,
    progress: Callable[[str], None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    probe: Callable[[], tuple[bool, str, int | None]] | None = None,
    force_avx2: bool = False,
) -> tuple[bool, str, bool]:
    """Install a prebuilt wheel and retry the generic baseline after SIMD failure.

    AVX2 wheels are opt-in via CYBER_AGENT_LLAMA_AVX2_WHEEL because upstream's
    published CPU index is the conservative baseline, not a separately certified
    AVX2 tier. This avoids treating an unverified wheel as safe by default.
    """
    root_path = Path(root) if root else app_data_dir()
    selected_probe = probe or _probe_embedding_binding
    flags = get_cpu_instruction_flags()
    avx2_url = os.environ.get(WHEEL_VARIANTS["avx2"]["url_env"] or "")
    candidates: list[tuple[str, str]] = []
    if force_avx2 or ("avx2" in flags and avx2_url):
        candidates.append(("avx2", avx2_url or GENERIC_WHEEL_INDEX))
    candidates.append(("generic", str(WHEEL_VARIANTS["generic"]["index_url"])))
    tried_generic = False
    dependency_command = [
        sys.executable, "-m", "pip", "install", "--upgrade", "--only-binary=:all:",
        "diskcache", "jinja2", "numpy", "typing_extensions",
    ]
    try:
        dependencies = runner(dependency_command, capture_output=True, text=True, timeout=900)
    except (OSError, subprocess.SubprocessError) as exc:
        dependencies = None
        dependency_error = str(exc)
    else:
        dependency_error = (dependencies.stdout or "") + (dependencies.stderr or "")
    if dependencies is None or dependencies.returncode != 0:
        message = f"Could not install the prebuilt Python dependencies for Nomic embeddings: {dependency_error[-500:]}"
        _log_setup_check(setup_log_path(root), "embedding_binding", "fail", message, "prebuilt dependencies unavailable")
        warning = "This system's CPU isn't compatible with the AI retrieval component in the way we expected - the app will still work, but search/retrieval quality will be reduced."
        return False, warning, True
    for variant, index in candidates:
        if variant == "generic" and tried_generic:
            continue
        if variant == "generic":
            tried_generic = True
        if progress:
            progress(f"Installing the {variant} llama-cpp-python wheel...")
        command = [sys.executable, "-m", "pip", "install", "--upgrade", "--no-deps", "--only-binary=:all:", "--index-url", index, "llama-cpp-python"]
        try:
            installed = runner(command, capture_output=True, text=True, timeout=900)
        except (OSError, subprocess.SubprocessError) as exc:
            output = str(exc)
            installed = None
        else:
            output = (installed.stdout or "") + (installed.stderr or "")
        ok, message, code = selected_probe() if installed is not None and installed.returncode == 0 else (False, output[-500:], getattr(installed, "returncode", None))
        if ok:
            _log_setup_check(setup_log_path(root), "embedding_binding", "pass", message, f"installed {variant} prebuilt wheel")
            return True, message, False
        unsigned = code & 0xFFFFFFFF if isinstance(code, int) else 0
        illegal = unsigned == 0xC000001D or "illegal instruction" in message.casefold() or "illegal instruction" in output.casefold()
        _log_setup_check(setup_log_path(root), "embedding_binding", "fail", message, f"{variant} wheel failed")
        if variant == "avx2" and illegal:
            continue
        if variant == "generic":
            break
        if installed is None or installed.returncode != 0:
            # A failed AVX2 install is not a CPU crash; continue with the generic package.
            continue
        break
    warning = "This system's CPU isn't compatible with the AI retrieval component in the way we expected — the app will still work, but search/retrieval quality will be reduced."
    _log_setup_check(setup_log_path(root), "embedding_binding", "warning", warning, "explicit hash embedding fallback")
    return False, warning, True


def install_llama_server(root: str | Path | None = None, progress: Callable[[str], None] | None = None) -> Path:
    """Install the checksum-pinned llama.cpp build selected for this GPU/runtime."""
    if os.name != "nt":
        raise RuntimeError("Automatic llama-server download currently supports Windows only. Use the manual llama.cpp instructions for this operating system.")
    root_path = Path(root) if root else app_data_dir()
    gpu = detect_gpu_hardware()
    variant = select_llama_server_variant(gpu, is_vulkan_available())
    if "avx2" not in get_cpu_instruction_flags():
        raise RuntimeError("The pinned llama.cpp Windows build requires AVX2, which this CPU does not report. Install a generic CPU build manually or use an AVX2-capable system.")
    asset_name, expected_hash, _ = WINDOWS_LLAMA_SERVER_ASSETS[variant]
    assets = [(asset_name, expected_hash)]
    if variant == "cuda":
        assets.append((WINDOWS_LLAMA_CUDART_ASSET[0], WINDOWS_LLAMA_CUDART_ASSET[1]))
    archive_bytes = WINDOWS_LLAMA_SERVER_ASSETS[variant][2]
    if variant == "cuda":
        archive_bytes += WINDOWS_LLAMA_CUDART_ASSET[2]
    model_path = configured_models_dir(default_root=root_path) / EMBEDDING_MODEL
    model_bytes = 0 if model_path.is_file() and model_path.stat().st_size >= MIN_EMBEDDING_BYTES else EXPECTED_EMBEDDING_BYTES
    required = archive_bytes * 3 + model_bytes
    free = _get_free_disk_bytes(root_path)
    if free is not None and free < required:
        raise RuntimeError(f"Not enough free disk space for the binary archive, extracted files, and model: about {required / 1_000_000_000:.2f} GB is needed, {free / 1_000_000_000:.2f} GB is available.")
    destination = root_path / "bin"
    for package_name, package_hash in assets:
        archive = root_path / "downloads" / package_name
        package_url = WINDOWS_LLAMA_CPP_BASE + package_name
        if progress:
            progress(f"Downloading pinned llama.cpp b12644 {variant.upper()} package {package_name}...")

        def transfer(downloaded: int, total: int | None) -> None:
            if progress:
                percentage = f"{downloaded / total * 100:.0f}%" if total else f"{downloaded / 1_000_000:.0f} MB"
                progress(f"Downloading {package_name}: {percentage}")

        _download_file(package_url, archive, transfer)
        actual_hash = _calculate_sha256(archive)
        if actual_hash.casefold() != package_hash:
            archive.unlink(missing_ok=True)
            raise RuntimeError(f"The downloaded llama.cpp archive {package_name} failed SHA256 verification (expected {package_hash}, got {actual_hash}); it was removed.")
        _extract_verified_zip(archive, destination)
        archive.unlink(missing_ok=True)
    binary = destination / "llama-server.exe"
    valid, message = _check_binary_version(binary)
    if not valid:
        raise RuntimeError(message)
    selected_log = setup_log_path(root)
    selection_path = _write_llama_runtime_selection(root_path, gpu, variant, selected_log)
    _log_setup_check(selected_log, "llama_server", "pass", message, f"installed pinned llama.cpp b12644 {variant}; selection saved to {selection_path}")
    return binary


def _calculate_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def install_llama_swap(root: str | Path | None = None, progress: Callable[[str], None] | None = None) -> Path:
    """Install pinned llama-swap v272 and generate its model/group config."""
    if os.name != "nt":
        raise RuntimeError("Automatic llama-swap setup currently supports Windows only.")
    root_path = Path(root) if root else app_data_dir()
    archive = root_path / "downloads" / "llama-swap_272_windows_amd64.zip"
    required = 24_174_334 * 3
    free = _get_free_disk_bytes(root_path)
    if free is not None and free < required:
        raise RuntimeError(f"Not enough free disk space for llama-swap: {required / 1_000_000_000:.2f} GB is needed, {free / 1_000_000_000:.2f} GB is available.")
    if progress:
        progress("Downloading pinned llama-swap v272...")
    _download_file(WINDOWS_LLAMA_SWAP_URL, archive, lambda got, total: progress(f"Downloading llama-swap: {got / total * 100:.0f}%") if progress and total else None)
    actual_hash = _calculate_sha256(archive)
    if actual_hash.casefold() != WINDOWS_LLAMA_SWAP_SHA256:
        archive.unlink(missing_ok=True)
        raise RuntimeError(f"The llama-swap archive failed SHA256 verification (expected {WINDOWS_LLAMA_SWAP_SHA256}, got {actual_hash}); it was removed.")
    import zipfile
    destination = root_path / "bin"
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            candidate = (destination / member.filename).resolve()
            if destination.resolve() not in candidate.parents and candidate != destination.resolve():
                raise RuntimeError("The llama-swap archive contains an unsafe path and was not extracted.")
        bundle.extractall(destination)
    archive.unlink(missing_ok=True)
    executable = destination / "llama-swap.exe"
    if not executable.is_file():
        raise RuntimeError("Pinned llama-swap archive did not contain llama-swap.exe.")
    from framework.config import load_config
    from framework.llama_swap import write_swap_config
    config_dir = Path(os.environ.get("CYBER_AGENT_CONFIG_DIR", Path(__file__).parent / "config"))
    app_config = load_config(config_dir, "local")
    selection = _read_llama_runtime_selection(root_path)
    config_path = write_swap_config(
        app_config,
        destination / "llama-server.exe",
        root_path / "config" / "llama-swap.yaml",
        runtime_backend=str(selection["variant"]),
    )
    _log_setup_check(setup_log_path(root), "llama_swap", "pass", f"Generated {config_path} with the selected {selection['variant']} llama.cpp backend.", "installed pinned llama-swap v272")
    return executable


def print_system_check_report() -> int:
    report = run_system_check()
    print(json.dumps(report.as_dict(), indent=2))
    return 0 if report.continue_enabled else 1
