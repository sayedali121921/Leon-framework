"""Human-readable task outcome classification for API and UI clients."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


def classify_task_outcome(
    request: Mapping[str, Any],
    result: Mapping[str, Any],
    task_events: Sequence[Mapping[str, Any]],
    *,
    live_tools_enabled: bool,
    unavailable_tools: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Classify the user-facing result without changing the durable task status."""
    unavailable = unavailable_tools or {}
    web_task = request.get("preset") == "web" or request.get("pipeline") == "scan_triage_report"
    tool_runs = [
        event for event in task_events
        if event.get("kind") in {"tool_execution", "tool_execution_failed", "tool_execution_error"}
    ]

    def detail_for(event: Mapping[str, Any]) -> Mapping[str, Any]:
        detail = event.get("detail")
        return detail if isinstance(detail, Mapping) else {}

    successful_tools = {
        str(detail_for(event).get("tool"))
        for event in tool_runs
        if event.get("kind") == "tool_execution"
        and detail_for(event).get("returncode") == 0
        and not detail_for(event).get("timed_out")
    }
    failed_tools = [event for event in tool_runs if event.get("kind") in {"tool_execution_failed", "tool_execution_error"}]

    if web_task and request.get("safe_mode") and not tool_runs:
        return {
            "outcome": "preview_only",
            "outcome_message": "Not run: Safe Mode prevented live tools. No target scan was performed.",
        }
    if web_task and not request.get("safe_mode") and not live_tools_enabled and not tool_runs:
        return {
            "outcome": "blocked",
            "outcome_message": "Not run: live tool execution is disabled in server settings. No target scan was performed.",
        }

    if failed_tools:
        failed_names = sorted({str(detail_for(event).get("tool", "tool")) for event in failed_tools})
        names = ", ".join(failed_names)
        failure_messages = []
        for failure in failed_tools:
            failed_detail = detail_for(failure)
            tool_name = str(failed_detail.get("tool", "tool"))
            failed_execution = next((
                detail_for(event) for event in tool_runs
                if event.get("kind") == "tool_execution"
                and detail_for(event).get("tool") == tool_name
                and detail_for(event).get("returncode") != 0
            ), {})
            reason = str(failed_detail.get("reason") or "execution_error").replace("_", " ")
            diagnostic = str(failed_execution.get("stderr") or failed_execution.get("stdout") or "").strip()
            failure_messages.append(
                f"{tool_name.title()}: {reason}" + (f" ({diagnostic[:180]})" if diagnostic else "")
            )
        if successful_tools:
            completed_names = ", ".join(name.title() for name in sorted(successful_tools))
            return {
                "outcome": "partial",
                "outcome_message": (
                    f"Partial results: {completed_names} returned usable output, "
                    f"but {names} did not. {'; '.join(failure_messages)}. "
                    "Successful results were retained; review the failure details."
                ),
            }
        return {
            "outcome": "failed",
            "outcome_message": f"No usable tool results were produced. {'; '.join(failure_messages)}.",
        }

    relevant_unavailable = {
        name: reason for name, reason in unavailable.items()
        if name == "gobuster" and web_task
    }
    if relevant_unavailable:
        tool, reason = next(iter(sorted(relevant_unavailable.items())))
        if successful_tools:
            return {
                "outcome": "partial",
                "outcome_message": (
                    f"Partial results: {', '.join(name.title() for name in sorted(successful_tools))} ran. "
                    f"{tool.title()} was skipped: {reason}. "
                    "The available reconnaissance results were retained."
                ),
            }

    if result.get("status") == "error":
        if result.get("failure_class") in {"insufficient_evidence", "review_required"}:
            return {
                "outcome": "incomplete",
                "outcome_message": "The task needs more evidence before it can produce a verified result.",
            }
        failure = str(result.get("failure_class") or "processing_error").replace("_", " ")
        return {"outcome": "failed", "outcome_message": f"The task failed during {failure}. Review the task details."}

    if result.get("review_required"):
        return {
            "outcome": "incomplete",
            "outcome_message": "The task finished with findings that need review before they can be treated as verified.",
        }
    return {"outcome": "completed", "outcome_message": "Task completed."}
