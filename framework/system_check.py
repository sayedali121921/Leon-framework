"""Reusable Windows first-run diagnostics and safe setup helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request
from typing import Callable, Iterable


APP_NAME = "CyberAgentFramework"
EMBEDDING_MODEL = "nomic-embed-text-v1.5.Q4_K_M.gguf"
EMBEDDING_MODEL_URL = (
    "https://huggingface.co/nomic-ai/nomic-embed-text-v1.5-GGUF/resolve/main/"
    + EMBEDDING_MODEL
)
MIN_EMBEDDING_BYTES = 75_000_000
EXPECTED_EMBEDDING_BYTES = 84_106_624
WINDOWS_RELEASE_API = "https://api.github.com/repos/ggml-org/llama.cpp/releases/latest"
GENERIC_WHEEL_INDEX = "https://abetlen.github.io/llama-cpp-python/whl/cpu"
WHEEL_VARIANTS = {
    # The upstream CPU index is the conservative baseline. An AVX2 wheel must be
    # supplied by a release we have explicitly validated for the supported host.
    "avx2": {"url_env": "CYBER_AGENT_LLAMA_AVX2_WHEEL", "index_url": None},
    "generic": {"url_env": None, "index_url": GENERIC_WHEEL_INDEX},
}


def app_data_dir() -> Path:
    root = os.environ.get("LOCALAPPDATA")
    if root:
        return Path(root) / APP_NAME
    if os.name == "nt":
        return Path.home() / "AppData" / "Local" / APP_NAME
    return Path.home() / ".local" / "share" / APP_NAME


@dataclass(frozen=True)
class CheckItem:
    key: str
    label: str
    status: str
    message: str
    optional: bool = False
    fix_available: bool = False


@dataclass(frozen=True)
class SystemReport:
    checks: tuple[CheckItem, ...]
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


def _log(path: Path, key: str, status: str, message: str, fix: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"timestamp": datetime.now(UTC).isoformat(), "check": key, "status": status, "message": message}
    if fix:
        entry["fix"] = fix
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _cpu_flags() -> set[str]:
    try:
        import cpuinfo

        return {str(flag).casefold() for flag in cpuinfo.get_cpu_info().get("flags", [])}
    except Exception:
        # Windows registry/CPUID parsing is intentionally not guessed here. A missing
        # detector leaves the generic baseline available and is recorded for support.
        return set()


def _ram_gb() -> float | None:
    try:
        import psutil

        return psutil.virtual_memory().total / (1024**3)
    except Exception:
        return None


def _gpu() -> tuple[str | None, float | None]:
    nvidia_smi = shutil.which("nvidia-smi")
    if not nvidia_smi:
        return None, None
    try:
        completed = subprocess.run(
            [nvidia_smi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=5, check=True,
        )
        rows = [line.strip().split(",", 1) for line in completed.stdout.splitlines() if "," in line]
        if not rows:
            return None, None
        name, memory = rows[0]
        return name.strip(), float(memory.strip()) / 1024
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, None


def _binary_check(binary: Path) -> tuple[bool, str]:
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


def _binding_probe(python_executable: str = sys.executable) -> tuple[bool, str, int | None]:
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


def _disk_free(path: Path) -> int | None:
    try:
        path.mkdir(parents=True, exist_ok=True)
        return shutil.disk_usage(path).free
    except OSError:
        return None


def run_system_check(
    root: str | Path | None = None,
    log: bool = True,
    progress: Callable[[CheckItem], None] | None = None,
) -> SystemReport:
    """Run the checks in onboarding order without changing the machine."""
    root_path = Path(root) if root else app_data_dir()
    model_dir = root_path / "models"
    binary = root_path / "bin" / "llama-server.exe"
    log_path = root_path / "logs" / "setup.log"
    checks: list[CheckItem] = []

    def update(item: CheckItem) -> None:
        if progress is not None:
            try:
                progress(item)
            except Exception:
                # A closed GUI must not interrupt local diagnostics.
                pass

    check_plan = (
        ("gpu", "GPU and VRAM"),
        ("ram", "System memory"),
        ("cpu", "CPU instruction support"),
        ("llama_server", "llama-server"),
        ("embedding_binding", "Nomic embedding runtime"),
        ("models", "Required model files"),
        ("disk", "Download disk space"),
    )
    for key, label in check_plan:
        update(CheckItem(key, label, "checking", "Checking…"))

    def add(key: str, label: str, status: str, message: str, optional: bool = False, fix: bool = False) -> None:
        item = CheckItem(key, label, status, message, optional, fix)
        checks.append(item)
        if log:
            _log(log_path, key, status, message)
        update(item)

    gpu_name, vram = _gpu()
    add("gpu", "GPU and VRAM", "pass" if gpu_name else "warning",
        f"{gpu_name} with {vram:.1f} GB VRAM detected." if gpu_name else "No NVIDIA GPU was detected. The app can run CPU-only, but model responses will be slower.", True)

    ram = _ram_gb()
    add("ram", "System memory", "pass" if ram is not None and ram >= 8 else "warning",
        f"{ram:.1f} GB system RAM detected." if ram is not None else "System RAM could not be detected. Check that Windows memory reporting is available.", True)

    flags = _cpu_flags()
    avx2 = "avx2" in flags
    avx512 = any(flag.startswith("avx512") for flag in flags)
    tier = "avx512" if avx512 else "avx2" if avx2 else "generic"
    add("cpu", "CPU instruction support", "pass",
        f"Detected {tier.upper()} support. The generic wheel is safe for this system; faster variants will only be used when verified for these CPU features.")

    binary_ok, binary_message = _binary_check(binary)
    add("llama_server", "llama-server", "pass" if binary_ok else "fail", binary_message, False, not binary_ok)

    binding_ok, binding_message, _ = _binding_probe()
    add("embedding_binding", "Nomic embedding runtime", "pass" if binding_ok else "warning", binding_message, True, not binding_ok)

    model_path = model_dir / EMBEDDING_MODEL
    model_size = model_path.stat().st_size if model_path.is_file() else 0
    model_ok = model_size >= MIN_EMBEDDING_BYTES
    if model_ok:
        model_message = f"{EMBEDDING_MODEL} is present ({model_size / 1_000_000:.1f} MB)."
    elif model_size:
        model_message = f"{EMBEDDING_MODEL} is incomplete ({model_size / 1_000_000:.1f} MB); at least {MIN_EMBEDDING_BYTES / 1_000_000:.0f} MB is required."
    else:
        model_message = f"{EMBEDDING_MODEL} is missing from {model_dir}."
    add("models", "Required model files", "pass" if model_ok else "fail", model_message, False, not model_ok)

    free = _disk_free(root_path)
    required_bytes = 0 if model_ok else EXPECTED_EMBEDDING_BYTES
    required_bytes += 100_000_000 if not binary_ok else 0
    disk_ok = (required_bytes == 0 and free is None) or (free is not None and free >= required_bytes)
    if free is None:
        disk_message = "Free disk space could not be read. Check disk space before downloading required files."
    elif disk_ok:
        disk_message = f"{free / 1_000_000_000:.1f} GB is free; about {required_bytes / 1_000_000_000:.2f} GB is needed for the missing required files."
    else:
        disk_message = f"Not enough free disk space: {required_bytes / 1_000_000_000:.2f} GB is needed, {free / 1_000_000_000:.2f} GB is available. No download can start yet."
    add("disk", "Download disk space", "pass" if disk_ok else "fail", disk_message)

    hard_ok = binary_ok and model_ok and disk_ok
    return SystemReport(
        tuple(checks), tier, avx2, avx512, ram, gpu_name, vram,
        free / (1024**3) if free is not None else None, required_bytes, hard_ok, False, False,
    )


def _download(url: str, destination: Path, progress: Callable[[int, int | None], None] | None = None) -> None:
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


def download_embedding_model(root: str | Path | None = None, progress: Callable[[int, int | None], None] | None = None) -> Path:
    root_path = Path(root) if root else app_data_dir()
    report = run_system_check(root_path, log=False)
    disk = _disk_free(root_path)
    if disk is not None and disk < EXPECTED_EMBEDDING_BYTES:
        raise RuntimeError(f"Need {EXPECTED_EMBEDDING_BYTES / 1_000_000_000:.2f} GB free, but only {disk / 1_000_000_000:.2f} GB is available.")
    destination = root_path / "models" / EMBEDDING_MODEL
    _download(EMBEDDING_MODEL_URL, destination, progress)
    if destination.stat().st_size < MIN_EMBEDDING_BYTES:
        destination.unlink(missing_ok=True)
        raise RuntimeError("The downloaded model is smaller than expected and was removed. Retry when the connection is stable.")
    _log(root_path / "logs" / "setup.log", "models", "pass", f"Downloaded {destination.stat().st_size} bytes.", "resumable Hugging Face download")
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
    selected_probe = probe or _binding_probe
    flags = _cpu_flags()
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
        _log(root_path / "logs" / "setup.log", "embedding_binding", "fail", message, "prebuilt dependencies unavailable")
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
            _log(root_path / "logs" / "setup.log", "embedding_binding", "pass", message, f"installed {variant} prebuilt wheel")
            return True, message, False
        unsigned = code & 0xFFFFFFFF if isinstance(code, int) else 0
        illegal = unsigned == 0xC000001D or "illegal instruction" in message.casefold() or "illegal instruction" in output.casefold()
        _log(root_path / "logs" / "setup.log", "embedding_binding", "fail", message, f"{variant} wheel failed")
        if variant == "avx2" and illegal:
            continue
        if variant == "generic":
            break
        if installed is None or installed.returncode != 0:
            # A failed AVX2 install is not a CPU crash; continue with the generic package.
            continue
        break
    warning = "This system's CPU isn't compatible with the AI retrieval component in the way we expected — the app will still work, but search/retrieval quality will be reduced."
    _log(root_path / "logs" / "setup.log", "embedding_binding", "warning", warning, "explicit hash embedding fallback")
    return False, warning, True


def install_llama_server(root: str | Path | None = None, progress: Callable[[str], None] | None = None) -> Path:
    """Download the official llama.cpp Windows CPU/CUDA release and validate it."""
    if os.name != "nt":
        raise RuntimeError("Automatic llama-server download currently supports Windows only. Use the manual llama.cpp instructions for this operating system.")
    root_path = Path(root) if root else app_data_dir()
    free = _disk_free(root_path)
    if free is not None and free < 100_000_000:
        raise RuntimeError(f"At least 0.10 GB is needed for llama-server; {free / 1_000_000_000:.2f} GB is available.")
    try:
        request = urllib.request.Request(WINDOWS_RELEASE_API, headers={"Accept": "application/vnd.github+json", "User-Agent": "CyberAgentFramework"})
        with urllib.request.urlopen(request, timeout=20) as response:
            release = json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(f"Could not check the official llama.cpp releases: {exc}") from exc
    gpu_name, _ = _gpu()
    suffix = "cuda" if gpu_name else "cpu"
    if "avx2" not in _cpu_flags():
        raise RuntimeError("The official Windows llama.cpp packages are not verified for this CPU's instruction set. For a safe setup, use a llama.cpp binary built without AVX2 and place llama-server.exe and its DLLs in the app's LocalAppData\\CyberAgentFramework\\bin folder.")
    assets = release.get("assets", [])
    if suffix == "cuda":
        asset = next((item for item in assets if "bin-win-cuda-" in item.get("name", "").casefold() and item.get("name", "").casefold().endswith("-x64.zip")), None)
    else:
        asset = next((item for item in assets if item.get("name", "").casefold().endswith("bin-win-cpu-x64.zip")), None)
    if not asset:
        raise RuntimeError(f"The latest official llama.cpp release has no Windows {suffix.upper()} x64 package. Try again later or use the manual install guide.")
    free = _disk_free(root_path)
    model_path = root_path / "models" / EMBEDDING_MODEL
    model_bytes = 0 if model_path.is_file() and model_path.stat().st_size >= MIN_EMBEDDING_BYTES else EXPECTED_EMBEDDING_BYTES
    required = int(asset.get("size", 0)) * 3 + model_bytes
    if free is not None and free < required:
        raise RuntimeError(f"Not enough free disk space for the binary archive, extracted files, and model: about {required / 1_000_000_000:.2f} GB is needed, {free / 1_000_000_000:.2f} GB is available.")
    archive = root_path / "downloads" / asset["name"]
    if progress:
        progress(f"Downloading official llama.cpp {suffix.upper()} package...")
    def transfer(downloaded: int, total: int | None) -> None:
        if progress:
            percentage = f"{downloaded / total * 100:.0f}%" if total else f"{downloaded / 1_000_000:.0f} MB"
            progress(f"Downloading official llama.cpp {suffix.upper()} package: {percentage}")

    _download(asset["browser_download_url"], archive, transfer)
    import zipfile
    destination = root_path / "bin"
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            candidate = (destination / member.filename).resolve()
            if destination.resolve() not in candidate.parents and candidate != destination.resolve():
                raise RuntimeError("The official llama.cpp archive contains an unsafe path and was not extracted.")
        bundle.extractall(destination)
    archive.unlink(missing_ok=True)
    binary = destination / "llama-server.exe"
    valid, message = _binary_check(binary)
    if not valid:
        raise RuntimeError(message)
    _log(root_path / "logs" / "setup.log", "llama_server", "pass", message, f"downloaded official {suffix} release")
    return binary


def main_check_report() -> int:
    report = run_system_check()
    print(json.dumps(report.as_dict(), indent=2))
    return 0 if report.continue_enabled else 1
