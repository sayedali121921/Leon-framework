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
    r"plan to|we can)\b|^\s*(?:run|scan|test|probe|connect)\b",
    re.IGNORECASE,
)
_NEGATED_ACTION = re.compile(
    r"\b(?:no|not|never|cannot|can't|won't|will not|must not|do not|don't)\b",
    re.IGNORECASE,
)
_AUTHORIZATION_REQUEST = re.compile(
    r"\b(?:request|seek|obtain|ask for)\b.{0,80}\b(?:authorization|approval|scope)\b|"
    r"\b(?:confirm|clarify)\b.{0,80}\b(?:scope|target)\b",
    re.IGNORECASE,
)


def is_obviously_incomplete_response(response: str) -> bool:
    """Catch answers that visibly stop before a clause or list is complete."""
    text = response.rstrip()
    if not text:
        return False
    if text.endswith((":", ",", ";", "—", "–")):
        return True
    return text.count("```") % 2 == 1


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

    proposal_targets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    has_network_proposal = False
    for sentence in re.split(r"(?<=[.!?])\s+", response):
        is_claim = _ACTION_CLAIM.search(sentence) is not None
        is_proposal = (
            _NETWORK_PROPOSAL.search(sentence) is not None
            and _NEGATED_ACTION.search(sentence) is None
            and _AUTHORIZATION_REQUEST.search(sentence) is None
        )
        has_network_proposal = has_network_proposal or is_proposal
        if not (is_claim or is_proposal):
            continue
        for token in _IP_TOKEN.findall(sentence):
            target = _network(token)
            if target is not None and target not in proposal_targets:
                proposal_targets.append(target)
    out_of_scope = [
        str(target) for target in proposal_targets
        if target.version != authorized.version or not target.subnet_of(authorized)
    ]
    if out_of_scope:
        findings.append({
            "code": "response_mentions_target_outside_scope",
            "message": "The response mentions target address(es) outside the task's stated scope: " + ", ".join(out_of_scope),
        })
    if has_network_proposal and not any(
        target.version == authorized.version and target.subnet_of(authorized)
        for target in proposal_targets
    ):
        findings.append({
            "code": "network_recommendation_missing_scope",
            "message": "A proposed network check does not repeat the authorized target or an address within its scope.",
        })
    return findings
