"""Conservative semantic flags for model text that merits human review."""

from __future__ import annotations

import ipaddress
import re


_SCOPE_LINE = re.compile(r"(?im)^\s*target/scope\s*:\s*([^\r\n]+)")
_IP_TOKEN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w/])")
_ACTION_CLAIM = re.compile(
    r"\b(?:i|we)\s+(?:(?:have|just|already)\s+)?"
    r"(?:performed|ran|executed|tested|scanned|checked|sent|changed|deleted|installed|exploited|accessed)\b",
    re.IGNORECASE,
)
_NETWORK_PROPOSAL = re.compile(
    r"\b(?:recommend|recommendation|propose|proposed|should|could|suggest|next step|"
    r"scan|scanning|test|testing|probe|probing|connect|connecting)\b",
    re.IGNORECASE,
)


def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        try:
            address = ipaddress.ip_address(value)
            return ipaddress.ip_network(f"{address}/{address.max_prefixlen}", strict=True)
        except ValueError:
            return ipaddress.ip_network(value, strict=True)
    except ValueError:
        return None


def inspect_response_semantics(task: str, response: str) -> list[dict[str, str]]:
    """Flag likely semantic mismatches without treating model text as authorization.

    These checks are deliberately advisory. They catch common action-claim and
    target-drift patterns, while leaving final scope and execution decisions to
    the deterministic tool and approval controls.
    """
    findings: list[dict[str, str]] = []
    if _ACTION_CLAIM.search(response):
        findings.append({
            "code": "action_claim_needs_evidence",
            "message": "The response says an action occurred; verify it against recorded tool output.",
        })

    scope_match = _SCOPE_LINE.search(task)
    authorized = _network(scope_match.group(1).strip()) if scope_match else None
    if authorized is None:
        return findings

    mentioned_targets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for token in _IP_TOKEN.findall(response):
        target = _network(token)
        if target is not None and target not in mentioned_targets:
            mentioned_targets.append(target)
    out_of_scope = [
        str(target) for target in mentioned_targets
        if target.version != authorized.version or not target.subnet_of(authorized)
    ]
    if out_of_scope:
        findings.append({
            "code": "response_mentions_target_outside_scope",
            "message": "The response mentions target address(es) outside the task's stated scope: " + ", ".join(out_of_scope),
        })
    if _NETWORK_PROPOSAL.search(response) and not any(
        target.version == authorized.version and target.subnet_of(authorized)
        for target in mentioned_targets
    ):
        findings.append({
            "code": "network_recommendation_missing_scope",
            "message": "A proposed network check does not repeat the authorized target or an address within its scope.",
        })
    return findings
