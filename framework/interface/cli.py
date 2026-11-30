"""Scriptable command line client for the shared task API."""

from __future__ import annotations

import json
import sys
import time
from typing import Any

import click

from .api_client import APIUnavailable, APIClient
from .connection import load_connection


def _create_interface_client(host: str | None, port: int | None, token: str | None) -> APIClient:
    try:
        return APIClient(load_connection(host=host, port=port, token=token))
    except (ValueError, APIUnavailable) as exc:
        raise click.ClickException(str(exc)) from exc


def _validate_target_scope(value: str) -> str:
    value = value.strip()
    if not value or len(value) > 2048:
        raise click.BadParameter("a target or scope is required (maximum 2048 characters)")
    if "*" in value or value.casefold() in {"all", "any", "anywhere", "0.0.0.0", "0.0.0.0/0", "::", "::/0"}:
        raise click.BadParameter("wildcard or unrestricted scopes are not allowed")
    return value


@click.group()
@click.option("--host", help="Override the backend host from shared settings.")
@click.option("--port", type=click.IntRange(1, 65535), help="Override the backend port.")
@click.option("--token", envvar="CYBER_AGENT_TOKEN", hide_input=True, help="Backend access token.")
@click.pass_context
def agentctl(ctx: click.Context, host: str | None, port: int | None, token: str | None) -> None:
    """Run Project Leon tasks through the shared local backend."""
    ctx.ensure_object(dict)
    ctx.obj["host"] = host
    ctx.obj["port"] = port
    ctx.obj["token"] = token


def _create_context_interface_client(ctx: click.Context):
    return _create_interface_client(ctx.obj["host"], ctx.obj["port"], ctx.obj["token"])


@agentctl.command("run")
@click.option("--target", required=True, callback=lambda _ctx, _param, value: _validate_target_scope(value))
@click.option("--preset", type=click.Choice(["web", "crypto", "pwn", "forensics"], case_sensitive=False))
@click.option("--task", "description", required=True, help="Task description.")
@click.option("--approve-all-safe", is_flag=True, help="Approve only backend-marked low-risk, idempotent checkpoints.")
@click.option("--allow-tools", is_flag=True, help="Allow the selected agent's configured tools for this task (offline parsers only).")
@click.option("--wait", "wait_for_completion", is_flag=True, help="Wait for completion or an approval checkpoint.")
@click.pass_context
def run_task(ctx: click.Context, target: str, preset: str | None, description: str, approve_all_safe: bool, allow_tools: bool, wait_for_completion: bool) -> None:
    """Submit a task; optionally wait for completion."""
    if not description.strip():
        raise click.BadParameter("task description cannot be empty", param_hint="--task")
    client = _create_context_interface_client(ctx)
    try:
        created = client.submit_task(description.strip(), _validate_target_scope(target), preset.lower() if preset else None, safe_mode=not allow_tools)
        task_id = created["task_id"]
        click.echo(f"Task submitted: {task_id}")
        if not wait_for_completion:
            return
        click.echo("Waiting for task updates...")
        while True:
            record = client.get_task_status(task_id)
            status = record.get("status", "unknown")
            click.echo(f"Task status: {status}")
            if status == "pending_approval":
                live = client.get_backend_status()
                pending = next((item.get("approval") for item in live.get("running_tasks", []) if item.get("task_id") == task_id), None)
                if approve_all_safe and isinstance(pending, dict) and pending.get("risk") == "low" and pending.get("idempotent") is True:
                    client.approve_task(task_id, auto_safe=True)
                    click.echo("Approved a low-risk, idempotent checkpoint.")
                    continue
                click.echo(f"Approval required. Run: agentctl approve {task_id} or agentctl reject {task_id}")
                raise click.exceptions.Exit(3)
            if status in {"completed", "error", "rejected", "timed_out"}:
                result = client.get_task_record(task_id).get("result") or {}
                if status == "completed":
                    click.echo("Task completed.")
                    if result.get("response"):
                        click.echo(str(result["response"]))
                    return
                click.echo(f"Task ended with status: {status}.", err=True)
                if result.get("error"):
                    click.echo(str(result["error"]), err=True)
                raise click.exceptions.Exit(2)
            time.sleep(0.5)
    except APIUnavailable as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        client.close()


@agentctl.command("status")
@click.option("--json", "as_json", is_flag=True, help="Print machine-readable JSON.")
@click.pass_context
def status_command(ctx: click.Context, as_json: bool) -> None:
    """Show current backend and task status."""
    client = _create_context_interface_client(ctx)
    try:
        status = client.get_backend_status()
        if as_json:
            click.echo(json.dumps(status, indent=2, sort_keys=True))
        else:
            if status.get("degraded_embeddings"):
                click.echo("WARNING: reduced hash embeddings are active; retrieval quality may be lower.")
            click.echo(f"Active agent: {status.get('active_agent') or 'idle'}")
            resources = status.get("resources") or {}
            click.echo(f"RAM: {resources.get('ram_used_gb') or 'unknown'} / {resources.get('ram_total_gb') or 'unknown'} GB")
            click.echo(f"VRAM: {resources.get('vram_used_gb') or 'unknown'} / {resources.get('vram_total_gb') or 'unknown'} GB")
            for task in status.get("running_tasks", []):
                click.echo(f"{task['task_id']}  {task['status']}  {task.get('elapsed_seconds', 0):.1f}s  {task.get('target', '')}")
    except APIUnavailable as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        client.close()


@agentctl.command("history")
@click.option("--last", type=click.IntRange(1, 1000), default=20, show_default=True)
@click.option("--target")
@click.pass_context
def history_command(ctx: click.Context, last: int, target: str | None) -> None:
    """List recent tasks."""
    client = _create_context_interface_client(ctx)
    try:
        for item in client.list_task_history(last, target):
            click.echo(f"{item['task_id']}  {item['status']}  {item['target']}  {item['description']}")
    except APIUnavailable as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        client.close()


@agentctl.command("approve")
@click.argument("task_id")
@click.pass_context
def approve_command(ctx: click.Context, task_id: str) -> None:
    """Approve a task's currently pending checkpoint."""
    _resolve_approval_checkpoint(ctx, task_id, approve=True)


@agentctl.command("reject")
@click.argument("task_id")
@click.pass_context
def reject_command(ctx: click.Context, task_id: str) -> None:
    """Reject a task's currently pending checkpoint."""
    _resolve_approval_checkpoint(ctx, task_id, approve=False)


def _resolve_approval_checkpoint(ctx: click.Context, task_id: str, approve: bool) -> None:
    client = _create_context_interface_client(ctx)
    try:
        result = client.approve_task(task_id) if approve else client.reject_task(task_id)
        click.echo(f"Task {result.get('status', 'updated')}: {task_id}")
    except APIUnavailable as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        client.close()


@agentctl.command("logs")
@click.argument("task_id")
@click.option("--follow", is_flag=True, help="Follow live events, reconnecting when the stream drops.")
@click.pass_context
def logs_command(ctx: click.Context, task_id: str, follow: bool) -> None:
    """Show task logs or follow its live events."""
    client = _create_context_interface_client(ctx)
    try:
        if not follow:
            for event in client.get_task_logs(task_id).get("events", []):
                click.echo(f"{event.get('timestamp', '')}  {event.get('message', 'Task activity recorded.')}")
            return
        while True:
            try:
                for event in client.stream_task_events(task_id):
                    click.echo(f"{event.get('timestamp', '')}  {event.get('message', 'Task activity recorded.')}", flush=True)
            except APIUnavailable:
                click.echo("Live connection lost; reconnecting...", err=True)
                time.sleep(1)
    except KeyboardInterrupt:
        click.echo("Stopped following logs.")
    except APIUnavailable as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        client.close()


def main() -> None:
    agentctl(prog_name="agentctl", obj={})


if __name__ == "__main__":
    main()
