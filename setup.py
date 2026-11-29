"""Optional CMake build hook for the native pybind11 module."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext

BUILD_NATIVE = os.environ.get("CYBER_AGENT_BUILD_NATIVE") == "1"
REQUIRE_NATIVE = os.environ.get("CYBER_AGENT_REQUIRE_NATIVE") == "1"

if REQUIRE_NATIVE and not BUILD_NATIVE:
    raise RuntimeError("CYBER_AGENT_REQUIRE_NATIVE=1 requires CYBER_AGENT_BUILD_NATIVE=1")


class CMakeBuild(build_ext):
    """Build `cyber_core` when CMake and pybind11 are installed.

    A source install still succeeds without native prerequisites so the
    framework can use its deliberately maintained Python fallbacks.
    """

    def run(self) -> None:
        try:
            import pybind11

            cmake_dir = subprocess.check_output(
                [sys.executable, "-m", "pybind11", "--cmakedir"], text=True
            ).strip()
            subprocess.check_call(["cmake", "--version"], stdout=subprocess.DEVNULL)
        except (ImportError, OSError, subprocess.CalledProcessError) as exc:
            if os.environ.get("CYBER_AGENT_REQUIRE_NATIVE") == "1":
                raise RuntimeError("native build requested but CMake or pybind11 is unavailable") from exc
            self.announce("Skipping optional cyber_core build; Python fallbacks remain active", level=2)
            return

        extension = self.extensions[0]
        output_directory = str(Path(self.get_ext_fullpath(extension.name)).parent.resolve())
        build_directory = Path(self.build_temp) / "cyber_core"
        build_directory.mkdir(parents=True, exist_ok=True)
        source_directory = Path(__file__).parent / "core_cpp"
        configure = [
            "cmake",
            "-S", str(source_directory),
            "-B", str(build_directory),
            f"-Dpybind11_DIR={cmake_dir}",
            "-DPYBIND11_FINDPYTHON=ON",
            f"-DPython_EXECUTABLE={sys.executable}",
            f"-DCMAKE_LIBRARY_OUTPUT_DIRECTORY={output_directory}",
            f"-DCMAKE_RUNTIME_OUTPUT_DIRECTORY={output_directory}",
        ]
        try:
            subprocess.check_call(configure)
            subprocess.check_call(["cmake", "--build", str(build_directory), "--config", "Release"])
        except subprocess.CalledProcessError as exc:
            if os.environ.get("CYBER_AGENT_REQUIRE_NATIVE") == "1":
                raise RuntimeError("native cyber_core build failed") from exc
            self.announce("Skipping failed optional cyber_core build; Python fallbacks remain active", level=2)


setup(
    ext_modules=[Extension("cyber_core", sources=[])] if BUILD_NATIVE else [],
    cmdclass={"build_ext": CMakeBuild},
)
