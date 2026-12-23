"""Code-level checks for claims that need external evidence."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import ipaddress
import re
import socket
from pathlib import Path
from typing import Any
from collections.abc import Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from framework.tools.scope import TargetScope, current_task_target_scope, load_target_scope
from .task_state import TaskStateStore


@dataclass(frozen=True)
class VerificationResult:
    check: str
    passed: bool
    expected: Any
    observed: Any
    message: str


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


class DeterministicVerifier:
    """Perform one explicit check and persist its result when task state is supplied."""

    def __init__(
        self,
        state_store: TaskStateStore | None = None,
        target_scope: TargetScope | None = None,
        file_roots: Sequence[str | Path] | None = None,
    ) -> None:
        self.state_store = state_store
        self.target_scope = target_scope or load_target_scope()
        self.file_roots = tuple(Path(root).resolve() for root in file_roots) if file_roots is not None else None

    def verify_claim(
        self,
        check: str,
        task_id: str,
        agent: str,
        claim: str,
        **parameters: Any,
    ) -> VerificationResult:
        """Ignore the model's claim and return the result of the requested real check."""
        target_scope = current_task_target_scope(self.target_scope)
        if check == "port_open":
            try:
                ipaddress.ip_address(parameters["host"])
            except ValueError as exc:
                raise ValueError("port-open verification requires an IP address") from exc
            target_scope.validate_target(parameters["host"])
            result = self.verify_port_is_open(parameters["host"], parameters["port"], parameters.get("timeout", 2.0))
        elif check == "file_exists":
            candidate = Path(parameters["path"]).resolve()
            if self.file_roots is not None and not any(candidate.is_relative_to(root) for root in self.file_roots):
                raise ValueError("file verification path is outside the configured workspace")
            result = self.verify_file_exists(candidate)
        elif check == "http_status":
            host = urlsplit(parameters["url"]).hostname
            if host is None:
                raise ValueError("HTTP verification URL must have an IP-literal host")
            try:
                ipaddress.ip_address(host)
            except ValueError as exc:
                raise ValueError("HTTP verification URL must have an IP-literal host") from exc
            target_scope.validate_target(host)
            result = self.verify_http_status(parameters["url"], parameters["expected_status"], parameters.get("timeout", 4.0))
        elif check == "flag_format":
            result = self.verify_flag_format(parameters["value"], parameters["pattern"])
        else:
            raise ValueError(f"unsupported verification check: {check}")
        if self.state_store:
            self.state_store.log_event(
                task_id, agent, "verification_result", result.message,
                {**asdict(result), "model_claim": claim},
            )
        return result

    @staticmethod
    def verify_port_is_open(host: str, port: int, timeout: float = 2.0) -> VerificationResult:
        if not host or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("port-open verification requires a host and a valid TCP port")
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return VerificationResult("port_open", True, "TCP connection succeeds", f"{host}:{port} reachable", "TCP connection succeeded")
        except OSError as exc:
            return VerificationResult("port_open", False, "TCP connection succeeds", type(exc).__name__, "TCP connection could not be established")

    @staticmethod
    def verify_file_exists(path: str | Path) -> VerificationResult:
        candidate = Path(path)
        exists = candidate.is_file()
        return VerificationResult("file_exists", exists, "regular file exists", exists, "file exists" if exists else "file does not exist")

    @staticmethod
    def verify_http_status(url: str, expected_status: int, timeout: float = 4.0) -> VerificationResult:
        if not isinstance(url, str) or not url.startswith(("http://", "https://")) or not isinstance(expected_status, int):
            raise ValueError("HTTP verification requires an http(s) URL and an integer status")
        request = Request(url, method="GET", headers={"User-Agent": "ProjectLeon-Verifier/1.0"})
        opener = build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=timeout) as response:
                actual = response.status
        except HTTPError as exc:
            actual = exc.code
        except (URLError, OSError, TimeoutError) as exc:
            return VerificationResult("http_status", False, expected_status, type(exc).__name__, "HTTP request failed")
        return VerificationResult("http_status", actual == expected_status, expected_status, actual,
                                  "HTTP status matched" if actual == expected_status else "HTTP status did not match")

    @staticmethod
    def verify_flag_format(value: str, pattern: str) -> VerificationResult:
        if not isinstance(value, str) or len(value) > 4096:
            raise ValueError("flag value must be a string no longer than 4096 characters")
        DeterministicVerifier._validate_safe_flag_pattern(pattern)
        try:
            expression = re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"invalid flag pattern: {exc}") from exc
        matched = expression.fullmatch(value) is not None
        return VerificationResult("flag_format", matched, pattern, value if matched else "format mismatch",
                                  "flag format matched" if matched else "flag format did not match")

    @staticmethod
    def _validate_safe_flag_pattern(pattern: str) -> None:
        """Restrict custom flag patterns to a small, bounded regular-language subset.

        Python's standard ``re`` engine has no match timeout. Grouping, alternation,
        backreferences, and repeated quantifiers can therefore cause excessive
        backtracking on attacker-controlled patterns. Flag formats need literals,
        character classes, escapes, and at most one quantifier; that subset avoids
        nested or overlapping repetition while preserving common CTF formats.
        """
        if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
            raise ValueError("flag pattern must be non-empty text no longer than 256 characters")

        escaped = False
        in_character_class = False
        quantifiers = 0
        for character in pattern:
            if escaped:
                if character.isdigit() or character in {"g", "k"}:
                    raise ValueError("flag pattern backreferences are not supported")
                escaped = False
                continue
            if character == "\\":
                escaped = True
                continue
            if in_character_class:
                if character == "]":
                    in_character_class = False
                continue
            if character == "[":
                in_character_class = True
                continue
            if character in "()|":
                raise ValueError("flag pattern groups and alternation are not supported")
            if character in "*+?{":
                quantifiers += 1
                if quantifiers > 1:
                    raise ValueError("flag pattern may contain at most one quantifier")
        if escaped or in_character_class:
            raise ValueError("flag pattern contains an unterminated escape or character class")
