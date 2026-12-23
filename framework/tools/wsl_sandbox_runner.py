#!/usr/bin/python3
"""Root-owned WSL launcher for isolated registered-tool processes."""

from __future__ import annotations

import base64
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time
import binascii
from bwrap_mounts import append_nikto_data_mount
from sandbox_limits import (
    MAX_TOOL_CPU_SECONDS, cgroup_attach_preexec, create_tool_cgroup,
    initialize_cgroup_root, new_tool_cgroup_name, remove_tool_cgroup, resource_limited_command,
)


TABLE = "leon_framework_sandbox"
SANDBOX_USER = "leon-sandbox"
TASK_ROOT = Path("/var/lib/leon-framework/tasks")
LOCK_PATH = Path("/run/lock/leon-framework-sandbox.lock")
MAX_REQUEST_BYTES = 1_000_000
MAX_TIMEOUT_SECONDS = 3600
TASK_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
TOOL_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
SCRIPT_NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,59}\.py\Z")
MAX_SCRIPT_BYTES = 1_000_000
MAX_TOOL_OUTPUT_BYTES = 1_048_576


class SandboxSetupError(RuntimeError):
    pass


def run_checked(command: list[str], *, input_text: str | None = None) -> str:
    completed = subprocess.run(
        command,
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
    )
    if completed.returncode:
        raise SandboxSetupError(
            f"{command[0]} failed ({completed.returncode}): "
            f"{(completed.stderr or completed.stdout).strip()}"
        )
    return completed.stdout


def sandbox_account() -> pwd.struct_passwd:
    try:
        account = pwd.getpwnam(SANDBOX_USER)
    except KeyError as exc:
        raise SandboxSetupError(
            f"sandbox account {SANDBOX_USER!r} is missing; run the WSL sandbox setup script"
        ) from exc
    if account.pw_uid < 100 or account.pw_uid == 0:
        raise SandboxSetupError("sandbox account must be a non-root system user")
    return account


def normalize_cidrs(values: object) -> tuple[list[str], list[str]]:
    if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
        raise SandboxSetupError("allowed_cidrs must be a list of CIDR strings")
    ipv4: list[str] = []
    ipv6: list[str] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise SandboxSetupError(f"invalid allowed CIDR {value!r}: {exc}") from exc
        if network.prefixlen == 0:
            raise SandboxSetupError("unrestricted /0 target ranges are forbidden")
        destination = ipv4 if network.version == 4 else ipv6
        destination.append(str(network))
    return sorted(set(ipv4)), sorted(set(ipv6))


def ensure_firewall(account: pwd.struct_passwd) -> None:
    existing = subprocess.run(
        ["/usr/sbin/nft", "list", "table", "inet", TABLE],
        capture_output=True,
        text=True,
        check=False,
    )
    if existing.returncode:
        setup = f"""\
add table inet {TABLE}
add set inet {TABLE} allowed4 {{ type ipv4_addr; flags interval; }}
add set inet {TABLE} allowed6 {{ type ipv6_addr; flags interval; }}
add chain inet {TABLE} output {{ type filter hook output priority -150; policy accept; }}
add rule inet {TABLE} output meta skuid {account.pw_uid} ip daddr @allowed4 counter accept
add rule inet {TABLE} output meta skuid {account.pw_uid} ip6 daddr @allowed6 counter accept
add rule inet {TABLE} output meta skuid {account.pw_uid} counter drop
"""
        run_checked(["/usr/sbin/nft", "-f", "-"], input_text=setup)
        existing_text = subprocess.run(
            ["/usr/sbin/nft", "list", "table", "inet", TABLE],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
    else:
        existing_text = existing.stdout

    user_rules = [
        line.strip()
        for line in existing_text.splitlines()
        if f"meta skuid {account.pw_uid} " in line
    ]
    rules_are_fail_closed = (
        len(user_rules) == 3
        and "ip daddr @allowed4" in user_rules[0]
        and "accept" in user_rules[0]
        and "ip6 daddr @allowed6" in user_rules[1]
        and "accept" in user_rules[1]
        and "drop" in user_rules[2]
    )
    if not rules_are_fail_closed:
        raise SandboxSetupError(
            f"nftables table {TABLE!r} exists but does not contain the required fail-closed rules"
        )


def apply_scope(ipv4: list[str], ipv6: list[str]) -> None:
    commands = [
        f"flush set inet {TABLE} allowed4",
        f"flush set inet {TABLE} allowed6",
    ]
    if ipv4:
        commands.append(f"add element inet {TABLE} allowed4 {{ {', '.join(ipv4)} }}")
    if ipv6:
        commands.append(f"add element inet {TABLE} allowed6 {{ {', '.join(ipv6)} }}")
    run_checked(["/usr/sbin/nft", "-f", "-"], input_text="\n".join(commands) + "\n")


def make_task_directory(task_id: str, account: pwd.struct_passwd) -> Path:
    if not TASK_ID_PATTERN.fullmatch(task_id) or task_id in {".", ".."}:
        raise SandboxSetupError("task_id contains unsupported characters")
    TASK_ROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
    if TASK_ROOT.is_symlink() or TASK_ROOT.stat().st_uid != 0:
        raise SandboxSetupError("sandbox task root must be a root-owned real directory")
    task_dir = TASK_ROOT / task_id
    try:
        task_dir.mkdir(mode=0o700)
    except FileExistsError:
        if task_dir.is_symlink() or not task_dir.is_dir():
            raise SandboxSetupError("task workspace is not a real directory")
    os.chown(task_dir, account.pw_uid, account.pw_gid)
    os.chmod(task_dir, 0o700)
    return task_dir


def bwrap_command(
    account: pwd.struct_passwd,
    task_dir: Path,
    tool: str,
    arguments: list[str],
    binary_path: str | None = None,
    timeout_seconds: int = MAX_TOOL_CPU_SECONDS,
) -> list[str]:
    if not TOOL_NAME_PATTERN.fullmatch(tool):
        raise SandboxSetupError("tool name contains unsupported characters")
    if binary_path is None:
        binary = shutil.which(tool, path="/usr/bin:/bin")
        if binary is None:
            raise SandboxSetupError(f"tool {tool!r} is not installed in Kali WSL")
        selected_binary = Path(binary).resolve()
    else:
        configured_binary = Path(binary_path)
        if not configured_binary.is_absolute():
            raise SandboxSetupError("configured platform binary must be an absolute path")
        try:
            selected_binary = configured_binary.resolve(strict=True)
        except OSError as exc:
            raise SandboxSetupError(f"configured platform binary is unavailable: {binary_path}") from exc
    try:
        selected_binary.relative_to(Path("/usr"))
    except ValueError as exc:
        raise SandboxSetupError("registered tool binary must resolve inside /usr") from exc
    if not selected_binary.is_file() or not os.access(selected_binary, os.X_OK):
        raise SandboxSetupError("registered tool binary must be an executable file")
    if any(not isinstance(arg, str) or "\x00" in arg for arg in arguments):
        raise SandboxSetupError("tool arguments must be strings without NUL bytes")

    command = [
        "/usr/bin/bwrap",
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--cap-drop", "ALL",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--dir", "/workspace",
        "--bind", str(task_dir), "/workspace",
        "--chdir", "/workspace",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/workspace",
        "--setenv", "LANG", "C.UTF-8",
    ]
    if tool == "nikto":
        append_nikto_data_mount(command, Path("/var/lib/nikto"))
    if Path("/lib64").exists():
        command.extend(["--ro-bind", "/lib64", "/lib64"])
    if (
        Path("/etc/ld.so.cache").is_file()
        or Path("/etc/alternatives").is_dir()
        or Path("/etc/ssl/certs").is_dir()
    ):
        command.extend(["--dir", "/etc"])
    if Path("/etc/ld.so.cache").is_file():
        command.extend(["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"])
    if Path("/etc/alternatives").is_dir():
        command.extend(["--ro-bind", "/etc/alternatives", "/etc/alternatives"])
    if Path("/etc/ssl/certs").is_dir():
        command.extend(["--dir", "/etc/ssl"])
        command.extend(["--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs"])
    command.extend(["--", *resource_limited_command(
        [str(selected_binary), *arguments], cpu_seconds=min(timeout_seconds, MAX_TOOL_CPU_SECONDS),
    )])
    return [
        "/usr/sbin/runuser",
        "--user", account.pw_name,
        "--",
        *command,
    ]


def write_generated_script(
    task_dir: Path,
    account: pwd.struct_passwd,
    generated: object,
) -> str:
    if not isinstance(generated, dict):
        raise SandboxSetupError("generated_code must be a JSON object")
    name = generated.get("script_name")
    source_b64 = generated.get("source_b64")
    if not isinstance(name, str) or not SCRIPT_NAME_PATTERN.fullmatch(name):
        raise SandboxSetupError("generated script name must be a simple .py filename")
    if not isinstance(source_b64, str):
        raise SandboxSetupError("generated script source is missing")
    try:
        source = base64.b64decode(source_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise SandboxSetupError("generated script source is not valid base64") from exc
    if len(source) > MAX_SCRIPT_BYTES or b"\x00" in source:
        raise SandboxSetupError("generated script source is too large or contains NUL bytes")
    directory_fd = os.open(task_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        file_fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_fd,
        )
        try:
            with os.fdopen(file_fd, "wb") as script_file:
                script_file.write(source)
                os.fchown(script_file.fileno(), account.pw_uid, account.pw_gid)
                os.fchmod(script_file.fileno(), 0o600)
        except BaseException:
            try:
                os.unlink(name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            raise
    finally:
        os.close(directory_fd)
    return name


def execute_request(payload: object) -> dict[str, object]:
    if not isinstance(payload, dict):
        raise SandboxSetupError("sandbox request must be a JSON object")
    task_id = payload.get("task_id")
    tool = payload.get("tool")
    arguments = payload.get("arguments")
    timeout = payload.get("timeout_seconds")
    generated = payload.get("generated_code")
    binary_path = payload.get("binary_path")
    if not isinstance(task_id, str) or not isinstance(tool, str):
        raise SandboxSetupError("sandbox request is missing task_id or tool")
    if not isinstance(arguments, list):
        raise SandboxSetupError("sandbox request arguments must be a list")
    if binary_path is not None and (not isinstance(binary_path, str) or "\x00" in binary_path):
        raise SandboxSetupError("configured platform binary path must be text without NUL bytes")
    if not isinstance(timeout, int) or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise SandboxSetupError("sandbox timeout is outside the configured range")

    if generated is not None and tool != "python3":
        raise SandboxSetupError("generated code may only use the Python sandbox runtime")
    ipv4, ipv6 = normalize_cidrs(payload.get("allowed_cidrs"))
    account = sandbox_account()
    task_dir = make_task_directory(task_id, account)
    ensure_firewall(account)

    LOCK_PATH.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with LOCK_PATH.open("a", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        apply_scope(ipv4, ipv6)
        cgroup_root = initialize_cgroup_root()
        cgroup_path = create_tool_cgroup(cgroup_root, new_tool_cgroup_name())
        try:
            if generated is not None:
                script_name = write_generated_script(task_dir, account, generated)
                arguments = [f"/workspace/{script_name}", *arguments]
            command = bwrap_command(account, task_dir, tool, arguments, binary_path, timeout)
            environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=environment,
                start_new_session=True,
                preexec_fn=cgroup_attach_preexec(cgroup_path),
            )
            stdout, stderr, timed_out, output_limited = _collect_output(process, timeout)
        finally:
            remove_tool_cgroup(cgroup_path)

    return {
        "returncode": process.returncode,
        "stdout_b64": base64.b64encode(stdout).decode("ascii"),
        "stderr_b64": base64.b64encode(stderr).decode("ascii"),
        "timed_out": timed_out,
        "output_limited": output_limited,
    }


def _collect_output(
    process: subprocess.Popen[bytes], timeout_seconds: int,
) -> tuple[bytes, bytes, bool, bool]:
    """Drain both pipes without buffering more than the configured output cap."""
    if process.stdout is None or process.stderr is None:
        raise SandboxSetupError("sandbox process output pipes were not created")

    stdout_fd = process.stdout.fileno()
    stderr_fd = process.stderr.fileno()
    output = {stdout_fd: bytearray(), stderr_fd: bytearray()}
    timed_out = False
    output_limited = False
    terminated = False
    deadline = time.monotonic() + timeout_seconds
    selector = selectors.DefaultSelector()
    try:
        for stream in (process.stdout, process.stderr):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)

        while selector.get_map():
            if not terminated:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    terminated = True
                    _kill_process_group(process.pid)
                    wait_seconds = 0
                else:
                    wait_seconds = min(remaining, 0.25)
            else:
                wait_seconds = 0.25

            events = selector.select(wait_seconds)
            if not events and terminated and process.poll() is not None:
                # Give buffered pipe data one more chance to drain, without
                # waiting indefinitely for a descendant that escaped the group.
                for key in list(selector.get_map().values()):
                    try:
                        chunk = os.read(key.fd, 65_536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                continue

            for key, _ in events:
                try:
                    chunk = os.read(key.fd, 65_536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue

                retained = sum(len(value) for value in output.values())
                available = MAX_TOOL_OUTPUT_BYTES - retained
                if available > 0:
                    output[key.fd].extend(chunk[:available])
                if len(chunk) > available and not output_limited:
                    output_limited = True
                    if not terminated:
                        terminated = True
                        _kill_process_group(process.pid)

        process.wait()
    finally:
        selector.close()
        for stream in (process.stdout, process.stderr):
            if not stream.closed:
                stream.close()

    return bytes(output[stdout_fd]), bytes(output[stderr_fd]), timed_out, output_limited


def _kill_process_group(process_id: int) -> None:
    try:
        os.killpg(process_id, signal.SIGKILL)
    except ProcessLookupError:
        pass


def provision() -> None:
    if os.geteuid() != 0:
        raise SandboxSetupError("sandbox provisioning requires WSL root")
    for command in ("/usr/bin/bwrap", "/usr/sbin/nft", "/usr/sbin/runuser", "/usr/bin/prlimit"):
        if not Path(command).is_file():
            raise SandboxSetupError(f"required command {command!r} is missing")
    account = sandbox_account()
    TASK_ROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chown(TASK_ROOT, 0, 0)
    os.chmod(TASK_ROOT, 0o755)
    initialize_cgroup_root()
    LOCK_PATH.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    ensure_firewall(account)
    apply_scope([], [])


def main() -> int:
    if os.geteuid() != 0:
        print("sandbox helper must be invoked as WSL root", file=sys.stderr)
        return 2
    try:
        if sys.argv[1:] == ["--provision"]:
            provision()
            return 0
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise SandboxSetupError("sandbox request exceeds the 1 MiB limit")
        payload = json.loads(raw)
        response = execute_request(payload)
        sys.stdout.write(json.dumps(response, separators=(",", ":")))
        sys.stdout.flush()
        return 0
    except (OSError, ValueError, json.JSONDecodeError, SandboxSetupError) as exc:
        print(f"sandbox error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
