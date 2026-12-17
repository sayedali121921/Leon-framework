"""Bounded plan and evidence report helpers for the existing task pipeline."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import uuid
from typing import Any


MAX_INVESTIGATION_STEPS = 24


def create_investigation_plan(
    request: Mapping[str, Any],
    pipelines: Mapping[str, Sequence[str]],
    authorized_cidrs: Sequence[str],
    available_agents: Sequence[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Build and validate an auditable plan from the operator's chosen route."""
    if request.get("pipeline"):
        stage_names = list(pipelines[request["pipeline"]])
        route_kind = "pipeline"
        sequential = True
    elif request.get("agents"):
        stage_names = list(request["agents"])
        route_kind = "parallel"
        sequential = False
    elif request.get("agent"):
        stage_names = [request["agent"]]
        route_kind = "agent"
        sequential = False
    else:
        stage_names = ["automatic_route"]
        route_kind = "automatic_route"
        sequential = False

    if not stage_names or len(stage_names) > MAX_INVESTIGATION_STEPS:
        raise ValueError("investigation plan must contain between 1 and 24 steps")
    if len(stage_names) != len(set(stage_names)):
        raise ValueError("investigation plan cannot contain duplicate agents")

    steps = []
    for index, agent in enumerate(stage_names):
        steps.append({
            "id": f"step_{index + 1}",
            "agent": agent,
            "depends_on": [f"step_{index}"] if sequential and index else [],
            "acceptance_criteria": [
                "agent_result_status_is_ok",
                "retrieved_citations_resolve_when_retrieval_is_used",
            ],
            "status": "planned",
        })
    plan = {
        "plan_id": str(uuid.uuid4()),
        "objective": str(request["task"]),
        "target": str(request["target"]),
        "authorized_cidrs": sorted(set(authorized_cidrs)),
        "route_kind": route_kind,
        "selected_tools": list(request.get("tools") or []),
        "verifications": [item.model_dump() if hasattr(item, "model_dump") else dict(item)
                          for item in request.get("verifications", [])],
        "steps": steps,
        "status": "planned",
    }
    validate_investigation_plan(plan, available_agents=available_agents)
    return plan


def validate_investigation_plan(
    plan: Mapping[str, Any], available_agents: Sequence[str] | set[str] | None = None,
) -> None:
    """Reject unbounded plans, duplicate identifiers, and forward dependencies."""
    steps = plan.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_INVESTIGATION_STEPS:
        raise ValueError("investigation plan step count is outside the configured limit")
    identifiers: list[str] = []
    by_id: dict[str, Mapping[str, Any]] = {}
    for step in steps:
        if not isinstance(step, Mapping) or not isinstance(step.get("id"), str) or not step["id"].strip():
            raise ValueError("investigation plan contains an invalid step")
        step_id = step["id"]
        dependencies = step.get("depends_on")
        agent = step.get("agent")
        if step_id in by_id or not isinstance(dependencies, list):
            raise ValueError("investigation plan step identifiers or dependencies are invalid")
        if not isinstance(agent, str) or not agent.strip():
            raise ValueError(f"investigation plan step {step_id} has no valid agent")
        if any(not isinstance(dependency, str) or not dependency.strip() for dependency in dependencies):
            raise ValueError(f"investigation plan step {step_id} has an invalid dependency")
        if len(dependencies) != len(set(dependencies)):
            raise ValueError(f"investigation plan step {step_id} has duplicate dependencies")
        identifiers.append(step_id)
        by_id[step_id] = step

    known_agents = set(available_agents) if available_agents is not None else None
    positions = {step_id: index for index, step_id in enumerate(identifiers)}
    for step_id, step in by_id.items():
        if known_agents is not None and step["agent"] != "automatic_route" and step["agent"] not in known_agents:
            raise ValueError(f"investigation plan step {step_id} references unknown agent {step['agent']}")
        dependencies = step["depends_on"]
        unknown = set(dependencies) - set(by_id)
        if unknown:
            raise ValueError(f"investigation plan step {step_id} has unknown step dependencies: {sorted(unknown)}")
        position = positions[step_id]
        if any(positions[dependency] >= position for dependency in dependencies):
            raise ValueError("investigation plan dependencies must point to earlier steps")


def finalize_investigation_report(
    plan: Mapping[str, Any],
    result: Mapping[str, Any],
    task_events: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Attach outcomes while separating model assertions from checked facts."""
    stages = result.get("steps")
    if not isinstance(stages, list):
        stages = [result]
    final_steps = []
    assertions = []
    citation_records = []
    for index, stage in enumerate(stages):
        if not isinstance(stage, Mapping):
            continue
        stage_name = str(stage.get("agent") or plan["steps"][min(index, len(plan["steps"]) - 1)]["agent"])
        citation_validation = stage.get("citation_validation")
        final_steps.append({
            "id": f"step_{index + 1}",
            "agent": stage_name,
            "status": stage.get("status", "unknown"),
            "review_required": bool(stage.get("review_required")),
            "failure_class": stage.get("failure_class"),
            "rag_snapshot": stage.get("rag_snapshot"),
            "retrieval_query_source": stage.get("retrieval_query_source"),
            "retrieval_query_sha256": stage.get("retrieval_query_sha256"),
            "citation_validation": citation_validation,
        })
        response = stage.get("response")
        if isinstance(response, str) and response:
            assertions.append({
                "agent": stage_name,
                "classification": "model_assertion",
                "text": response,
                "semantic_findings": stage.get("semantic_findings", []),
            })
        if isinstance(citation_validation, Mapping):
            citation_records.append({
                "agent": stage_name,
                "status": citation_validation.get("status"),
                "validation_type": citation_validation.get("validation_type", "citation_membership_only"),
                "claim_entailment": citation_validation.get("claim_entailment", "not_assessed"),
                "retrieved_citations": citation_validation.get("retrieved_citations", []),
                "cited_citations": citation_validation.get("cited_citations", []),
                "unknown_citations": citation_validation.get("unknown_citations", []),
            })

    tool_evidence = []
    for event in task_events:
        if event.get("kind") not in {
            "tool_execution", "tool_execution_failed", "tool_execution_error",
            "tool_execution_rejected", "tool_approval_requested", "tool_approval_granted",
            "tool_approval_rejected", "tool_approval_failed", "tool_parsing_succeeded",
            "tool_parsing_failed",
        }:
            continue
        detail = event.get("detail") if isinstance(event.get("detail"), Mapping) else {}
        tool_evidence.append({
            "event_id": event.get("event_id"),
            "kind": event.get("kind"),
            "tool": detail.get("tool"),
            "returncode": detail.get("returncode"),
            "timed_out": detail.get("timed_out", False),
            "parser": detail.get("parser"),
            "reason": detail.get("reason"),
            "error_type": str(detail.get("error", "")).split(":", 1)[0] or None,
        })

    checks = result.get("verification_results", [])
    verified_findings = [
        {"classification": "deterministically_verified", **dict(check)}
        for check in checks if isinstance(check, Mapping) and check.get("passed") is True
    ]
    failed_checks = [
        {"classification": "not_verified", **dict(check)}
        for check in checks if isinstance(check, Mapping) and check.get("passed") is not True
    ]
    status = "review_required" if result.get("status") == "error" or result.get("review_required") else "completed"
    return {
        "plan_id": plan["plan_id"],
        "objective": plan["objective"],
        "target": plan["target"],
        "authorized_cidrs": list(plan["authorized_cidrs"]),
        "route_kind": plan["route_kind"],
        "status": status,
        "steps": final_steps,
        "tool_evidence": tool_evidence,
        "agent_assertions": assertions,
        "retrieval_provenance": citation_records,
        "verified_findings": verified_findings,
        "checks_not_passed": failed_checks,
        "limitations": [
            "Citation validation confirms retrieved-record membership, not whether a source entails each claim.",
            "Agent assertions are not verified findings unless a deterministic check is recorded.",
        ],
    }
