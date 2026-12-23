import asyncio
import json
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from framework.adapters import InMemoryRAG, StaticBackend
from framework.api.main import _validate_live_tools_platform, create_app, format_task_activity_message
from framework.orchestrator import EventLogger, Orchestrator, TaskStateStore, TaskStore
from framework.agents import create_role_agent
from framework.interface.api_client import APIClient
from framework.interface.cli import agentctl
from framework.interface.connection import APIConnection
from framework.tools.scope import TargetScope


class _VerificationStatusHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(202)
        self.end_headers()

    def log_message(self, format, *args):
        pass


class ApiRecoveryTests(unittest.TestCase):
    def test_adaptive_planning_is_opt_in_validated_and_persisted_through_completion(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logger = EventLogger(root / "events.db")
            store = TaskStore(root / "tasks.db")
            plan = {"complete": True, "tasks": [{"agent": "general", "task": "Review the supplied task."}]}
            orchestrator = Orchestrator(logger=logger, router_model=StaticBackend(json.dumps(plan)))
            orchestrator.register_agent(create_role_agent(
                "general", StaticBackend("Reviewed the supplied evidence."), logger=logger,
            ))
            app = create_app(
                orchestrator, store, expected_token="fixture",
                verification_scope=TargetScope(),
            )

            with TestClient(app) as client:
                rejected = client.post("/task", headers={"X-Token": "fixture"}, json={
                    "task": "Assess fixture evidence", "target": "local fixture",
                    "planning_mode": "adaptive", "agent": "general",
                })
                self.assertEqual(rejected.status_code, 422)

                response = client.post("/task", headers={"X-Token": "fixture"}, json={
                    "task": "Assess fixture evidence", "target": "local fixture",
                    "planning_mode": "adaptive",
                })
                self.assertEqual(response.status_code, 202)
                task_id = response.json()["task_id"]
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    record = store.get_task(task_id)
                    if record["status"] in {"completed", "error"}:
                        break
                    time.sleep(0.01)

            self.assertEqual(record["status"], "completed", record)
            self.assertEqual(record["result"]["investigation_report"]["route_kind"], "adaptive")
            events = orchestrator.state.list_recent_task_state_events(task_id)
            created = next(event for event in events if event["kind"] == "investigation_plan_created")
            updates = [event for event in events if event["kind"] == "investigation_plan_updated"]
            self.assertEqual(created["detail"]["steps"][0]["agent"], "general")
            self.assertTrue(any(event["detail"]["steps"][0]["status"] == "completed" for event in updates))

    def test_startup_resumes_persisted_queued_task(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logger = EventLogger(root / "events.db")
            task_store = TaskStore(root / "tasks.db")
            task_store.create("queued-task", {
                "task": "recover this task", "target": "local fixture", "preset": None, "safe_mode": True,
                "agent": "general", "pipeline": None,
                "agents": None, "tools": None,
            })
            interrupted_request = {
                "task": "do not replay this task", "target": "local fixture", "preset": None, "safe_mode": True,
                "agent": "general", "pipeline": None,
                "agents": None, "tools": None,
            }
            task_store.create("interrupted-task", interrupted_request)
            task_store.update("interrupted-task", "running")
            task_store.create("approval-task", interrupted_request)
            task_store.update("approval-task", "pending_approval")
            orchestrator = Orchestrator(logger=logger, router_model=StaticBackend('{"ready":true}'))
            orchestrator.register_agent(create_role_agent("general", StaticBackend("resumed")))
            app = create_app(orchestrator, task_store, expected_token="test-token")

            with TestClient(app) as client:
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    response = client.get("/task/queued-task", headers={"X-Token": "test-token"})
                    if response.json()["status"] == "completed":
                        break
                    time.sleep(0.01)
                self.assertEqual(len(app.state.recovery_tasks), 1)

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["result"]["response"], "resumed")
            for task_id in ("interrupted-task", "approval-task"):
                task = task_store.get_task(task_id)
                self.assertEqual(task["status"], "error")
                self.assertEqual(task["result"]["failure_class"], "interrupted_requires_review")
                self.assertIn("was not resumed", task["result"]["error"])


class ApiInterfaceTests(unittest.TestCase):
    def test_shutdown_timeout_uses_a_supported_audit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            event_logger = EventLogger(Path(directory) / "events.db")
            with patch.object(event_logger, "log", wraps=event_logger.log) as logged:
                orchestrator = Orchestrator(logger=event_logger)
                store = TaskStore(Path(directory) / "tasks.db")
                app = create_app(orchestrator, store, expected_token="test-token", task_runner=lambda *_: {})

                async def report_workers_pending(workers, timeout):
                    return set(), set(workers)

                with patch("framework.api.main.asyncio.wait", side_effect=report_workers_pending):
                    with TestClient(app):
                        pass

            shutdown_event = next(
                call for call in logged.call_args_list
                if call.args[0] == "api" and call.args[2].get("event") == "task_workers_shutdown_timeout"
            )
            self.assertEqual(shutdown_event.args[1], "error")

    def test_shutdown_waits_for_active_worker_thread_to_finish(self):
        with tempfile.TemporaryDirectory() as directory:
            started = threading.Event()
            release = threading.Event()

            def runner(_request, _task_id, _checkpoint):
                started.set()
                release.wait(timeout=5)
                return {"status": "ok", "response": "finished"}

            app, store = self.make_stub_app(Path(directory), runner)
            task_id = "shutdown-drain"
            store.create(task_id, {"task": "wait for controlled worker", "target": "lab.local"})

            async def report_workers_pending(workers, timeout):
                return set(), set(workers)

            async def exercise_lifespan():
                manager = app.router.lifespan_context(app)
                await manager.__aenter__()
                app.state.task_wakeup.set()
                self.assertTrue(await asyncio.to_thread(started.wait, 2))
                shutdown = asyncio.create_task(manager.__aexit__(None, None, None))
                await asyncio.sleep(0.05)
                self.assertFalse(shutdown.done())
                release.set()
                await asyncio.wait_for(shutdown, timeout=2)

            try:
                with patch("framework.api.main.asyncio.wait", side_effect=report_workers_pending):
                    asyncio.run(exercise_lifespan())
            finally:
                release.set()
            task_status = store.get_task(task_id)["status"]

        self.assertEqual(task_status, "completed")

    def test_investigation_report_includes_early_failures_in_long_task_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logger = EventLogger(root / "events.db")
            orchestrator = Orchestrator(logger=logger)

            def runner(_request, task_id, _checkpoint):
                orchestrator.state.append_task_state_event(
                    task_id, "tool_execution_failed", {"tool": "first_tool", "returncode": 1},
                )
                for index in range(100):
                    orchestrator.state.append_task_state_event(task_id, "progress", {"index": index})
                return {"status": "ok", "response": "Partial result."}

            store = TaskStore(root / "tasks.db")
            app = create_app(orchestrator, store, expected_token="test-token", task_runner=runner)
            with TestClient(app) as client:
                submitted = client.post("/task", headers={"X-Token": "test-token"}, json={
                    "task": "Review fixture", "target": "local fixture",
                })
                task_id = submitted.json()["task_id"]
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline and store.get_task(task_id)["status"] not in {"completed", "error"}:
                    time.sleep(0.01)
                result = store.get_task(task_id)["result"]

        self.assertTrue(any(
            item["kind"] == "tool_execution_failed"
            for item in result["investigation_report"]["failed_tool_evidence"]
        ))

    def test_task_logs_include_durable_verifier_and_watchdog_events(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            orchestrator = Orchestrator(logger=EventLogger(root / "events.db"))
            orchestrator.state = TaskStateStore(root / "state.db")
            store = TaskStore(root / "tasks.db")
            task_id = "durable-events"
            store.create(task_id, {"task": "review", "target": "lab.local"})
            orchestrator.state.log_event(task_id, "verifier", "verification_result", "file exists", {"passed": True})
            orchestrator.state.log_event(task_id, "watchdog", "watchdog_triggered", "repeat blocked", {"tool": "probe"})
            app = create_app(orchestrator, store, expected_token="test-token")

            with TestClient(app) as client:
                response = client.get(f"/history/{task_id}/logs", headers={"X-Token": "test-token"})

        self.assertEqual(response.status_code, 200)
        event_types = [
            event.get("detail", {}).get("event") for event in response.json()["events"]
        ]
        self.assertIn("verification_result", event_types)
        self.assertIn("watchdog_triggered", event_types)

    def test_task_request_rejects_oversized_json_before_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            app, _store = self.make_stub_app(Path(directory), lambda *_args: {"status": "ok"})
            oversized = b'{"task":"review","target":"lab.local","ignored":"' + b"x" * (1024 * 1024) + b'"}'
            with TestClient(app) as client:
                response = client.post(
                    "/task", headers={"X-Token": "test-token", "Content-Type": "application/json"},
                    content=oversized,
                )

        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json()["detail"], "request body too large")

    def test_activity_messages_describe_agent_and_tool_progress(self):
        self.assertEqual(format_task_activity_message({
            "detail": {"event": "agent_started", "agent": "vuln_triage"},
        }), "Vuln Triage started working.")
        self.assertEqual(format_task_activity_message({
            "detail": {"event": "tool_started", "tool": "nmap"},
        }), "Running nmap.")
        self.assertEqual(format_task_activity_message({
            "detail": {"event": "tool_completed", "tool": "nmap"},
            "latency_ms": 1540,
        }), "nmap finished in 1.5s.")
        self.assertEqual(format_task_activity_message({
            "detail": {"event": "model_call_started", "agent": "vuln_triage", "model": "fixture-model"},
        }), "Vuln Triage is analyzing the current evidence with fixture-model.")
        self.assertEqual(format_task_activity_message({
            "detail": {"event": "model_call", "agent": "vuln_triage"}, "latency_ms": 2400,
        }), "Vuln Triage finished a model response in 2.4s.")

    def test_live_tools_platform_selects_windows_or_native_linux(self):
        self.assertEqual(_validate_live_tools_platform("nt"), "windows")
        self.assertEqual(_validate_live_tools_platform("linux"), "linux")
        with self.assertRaisesRegex(RuntimeError, "Windows with Kali WSL or a native Linux sandbox"):
            _validate_live_tools_platform("darwin")

    def test_live_api_startup_selects_native_linux_sandbox(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logger = EventLogger(root / "events.db")
            orchestrator = Orchestrator(logger=logger)
            orchestrator.register_agent(create_role_agent("recon", StaticBackend("ready"), logger=logger))
            store = TaskStore(root / "tasks.db")
            discovery = type("Discovery", (), {"available": {}, "unavailable": {}})()
            with patch.dict("os.environ", {"CYBER_AGENT_ENABLE_LIVE_TOOLS": "1"}), \
                    patch("framework.api.main.sys.platform", "linux"), \
                    patch("framework.tools.LinuxSandboxRunner") as linux_runner, \
                    patch("framework.tools.discover_tool_registry", return_value=discovery) as discover:
                app = create_app(
                    orchestrator, store, expected_token="fixture",
                    verification_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
                )

            self.assertTrue(app.state.live_tools_enabled)
            linux_runner.assert_called_once_with()
            discover.assert_called_once_with(platform="linux")

    def make_stub_app(self, root: Path, runner, verification_scope=None):
        logger = EventLogger(root / "events.db")
        store = TaskStore(root / "tasks.db")
        orchestrator = Orchestrator(logger=logger)
        app = create_app(
            orchestrator, store, expected_token="test-token", task_runner=runner,
            verification_scope=verification_scope,
        )
        return app, store

    def test_task_admission_is_bounded_and_durable_queue_is_drained(self):
        with tempfile.TemporaryDirectory() as directory:
            started = threading.Event()
            release = threading.Event()

            def runner(_request, _task_id, _checkpoint):
                started.set()
                release.wait(timeout=5)
                return {"status": "ok", "response": "finished"}

            logger = EventLogger(Path(directory) / "bounded-events.db")
            store = TaskStore(Path(directory) / "bounded-tasks.db")
            orchestrator = Orchestrator(logger=logger)
            app = create_app(
                orchestrator, store, expected_token="test-token", task_runner=runner,
                max_concurrent_tasks=1, max_queued_tasks=1,
            )
            headers = {"X-Token": "test-token"}
            try:
                with TestClient(app) as client:
                    first = client.post("/task", headers=headers, json={"task": "first", "target": "lab.local"})
                    self.assertEqual(first.status_code, 202)
                    self.assertTrue(started.wait(timeout=2))
                    second = client.post("/task", headers=headers, json={"task": "second", "target": "lab.local"})
                    self.assertEqual(second.status_code, 202)
                    self.assertEqual(store.get_task(second.json()["task_id"])["status"], "queued")

                    rejected = client.post("/task", headers=headers, json={"task": "third", "target": "lab.local"})
                    self.assertEqual(rejected.status_code, 429)
                    self.assertEqual(store.count_active_tasks(), 2)
                    self.assertEqual(rejected.headers["Retry-After"], "5")
                    self.assertEqual(rejected.json()["detail"]["capacity"], 2)

                    release.set()
                    for response in (first, second):
                        task_id = response.json()["task_id"]
                        deadline = time.monotonic() + 3
                        while time.monotonic() < deadline and store.get_task(task_id)["status"] not in {"completed", "error"}:
                            time.sleep(0.01)
                        self.assertEqual(store.get_task(task_id)["status"], "completed")
            finally:
                release.set()

    def test_review_required_result_is_not_marked_completed(self):
        with tempfile.TemporaryDirectory() as directory:
            def runner(_request, _task_id, _checkpoint):
                return {
                    "agent": "report_writer", "status": "ok", "response": "Report needs citation review.",
                    "review_required": True,
                }

            app, store = self.make_stub_app(Path(directory), runner)
            with TestClient(app) as client:
                submitted = client.post(
                    "/task", headers={"X-Token": "test-token"},
                    json={"task": "review evidence", "target": "lab.local"},
                )
                self.assertEqual(submitted.status_code, 202)
                task_id = submitted.json()["task_id"]
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline and store.get_task(task_id)["status"] not in {"completed", "error"}:
                    time.sleep(0.01)
                result = store.get_task(task_id)

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["result"]["status"], "error")
        self.assertEqual(result["result"]["failure_class"], "review_required")
        self.assertTrue(result["result"]["review_required"])
        self.assertIn("citation review", result["result"]["response"])

    def test_pipeline_tool_selection_is_validated_against_its_first_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            received = []
            def runner(request, _task_id, _checkpoint):
                received.append(request)
                return {"status": "ok", "response": "finished"}

            orchestrator = Orchestrator(logger=EventLogger(Path(directory) / "events.db"))
            orchestrator.register_agent(create_role_agent("recon", StaticBackend("analysis"), allowed_tools=("parse_nmap",)))
            store = TaskStore(Path(directory) / "tasks.db")
            app = create_app(
                orchestrator, store, expected_token="test-token", task_runner=runner,
                pipelines={"scan": ["recon"]},
            )
            with TestClient(app) as client:
                headers = {"X-Token": "test-token"}
                accepted = client.post("/task", headers=headers, json={
                    "task": "scan the lab", "target": "lab.local", "pipeline": "scan",
                    "tools": ["parse_nmap"], "safe_mode": False,
                })
                self.assertEqual(accepted.status_code, 202)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and store.get_task(accepted.json()["task_id"])["status"] == "queued":
                    time.sleep(0.01)
                denied = client.post("/task", headers=headers, json={
                    "task": "scan the lab", "target": "lab.local", "pipeline": "scan",
                    "tools": ["parse_pcap"], "safe_mode": False,
                })

            self.assertEqual(denied.status_code, 403)
            self.assertEqual(received[0]["tools"], ["parse_nmap"])

    def test_pipeline_propagates_review_required_from_an_intermediate_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            orchestrator = Orchestrator(logger=EventLogger(root / "events.db"))
            citation = "[archive-source:ExampleRepo:guides/example.md#record-1@0123456789abcdef0123456789abcdef01234567]"
            source = f"review supplied local evidence {citation}"
            orchestrator.register_agent(create_role_agent(
                "general", StaticBackend("An uncited assertion."), rag=InMemoryRAG([source]),
            ))
            orchestrator.register_agent(create_role_agent("planner", StaticBackend("Summary prepared.")))
            store = TaskStore(root / "tasks.db")
            app = create_app(
                orchestrator, store, expected_token="test-token",
                pipelines={"review": ["general", "planner"]},
            )
            headers = {"X-Token": "test-token"}

            with TestClient(app) as client:
                submitted = client.post("/task", headers=headers, json={
                    "task": "Review the supplied local evidence.", "target": "local fixture", "pipeline": "review",
                })
                self.assertEqual(submitted.status_code, 202)
                task_id = submitted.json()["task_id"]
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline and store.get_task(task_id)["status"] in {"queued", "running"}:
                    time.sleep(0.01)
                result = store.get_task(task_id)

        self.assertEqual(result["status"], "error", result)
        self.assertEqual(result["result"]["failure_class"], "review_required")
        self.assertTrue(result["result"]["review_required"])
        self.assertTrue(result["result"]["investigation_report"]["steps"][0]["review_required"])
        self.assertEqual(result["result"]["response"], "An uncited assertion.")
        self.assertEqual(len(result["result"]["steps"]), 1)

    def test_simultaneous_task_submissions_cannot_exceed_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            started = threading.Event()
            release = threading.Event()

            def runner(_request, _task_id, _checkpoint):
                started.set()
                release.wait(timeout=5)
                return {"status": "ok", "response": "finished"}

            logger = EventLogger(Path(directory) / "events.db")
            store = TaskStore(Path(directory) / "tasks.db")
            app = create_app(
                Orchestrator(logger=logger), store, expected_token="test-token", task_runner=runner,
                max_concurrent_tasks=1, max_queued_tasks=1,
            )
            headers = {"X-Token": "test-token"}
            try:
                with TestClient(app) as client, ThreadPoolExecutor(max_workers=3) as pool:
                    barrier = threading.Barrier(3)

                    def submit(number):
                        barrier.wait(timeout=2)
                        return client.post("/task", headers=headers, json={
                            "task": f"parallel-{number}", "target": "lab.local",
                        })

                    responses = list(pool.map(submit, range(3)))
                    self.assertEqual(sorted(response.status_code for response in responses), [202, 202, 429])
                    self.assertEqual(store.count_active_tasks(), 2)
                    self.assertTrue(started.wait(timeout=2))
                    release.set()
            finally:
                release.set()

    def test_shutdown_leaves_queued_work_for_safe_restart_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            started = threading.Event()
            release = threading.Event()

            def delayed_runner(_request, _task_id, _checkpoint):
                started.set()
                release.wait(timeout=5)
                return {"status": "ok", "response": "finished before shutdown"}

            first_store = TaskStore(root / "tasks.db")
            first_app = create_app(
                Orchestrator(logger=EventLogger(root / "first-events.db")), first_store,
                expected_token="test-token", task_runner=delayed_runner,
                max_concurrent_tasks=1, max_queued_tasks=1,
            )
            headers = {"X-Token": "test-token"}
            with TestClient(first_app) as client:
                first = client.post("/task", headers=headers, json={"task": "active", "target": "lab.local"})
                self.assertEqual(first.status_code, 202)
                self.assertTrue(started.wait(timeout=2))
                queued = client.post("/task", headers=headers, json={"task": "queued", "target": "lab.local"})
                self.assertEqual(queued.status_code, 202)
                timer = threading.Timer(0.1, release.set)
                timer.start()

            timer.join(timeout=1)
            first_id = first.json()["task_id"]
            queued_id = queued.json()["task_id"]
            self.assertEqual(first_store.get_task(first_id)["status"], "completed")
            self.assertEqual(first_store.get_task(queued_id)["status"], "queued")

            second_store = TaskStore(root / "tasks.db")
            second_app = create_app(
                Orchestrator(logger=EventLogger(root / "second-events.db")), second_store,
                expected_token="test-token", task_runner=lambda *_: {"status": "ok", "response": "recovered"},
                max_concurrent_tasks=1, max_queued_tasks=1,
            )
            with TestClient(second_app):
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and second_store.get_task(queued_id)["status"] != "completed":
                    time.sleep(0.01)
            self.assertEqual(second_store.get_task(queued_id)["result"]["response"], "recovered")

    def test_deterministic_http_checks_gate_task_completion(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _VerificationStatusHandler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                app, _store = self.make_stub_app(
                    Path(directory),
                    lambda *_: {"status": "ok", "agent": "recon", "response": "The check succeeded."},
                    verification_scope=TargetScope(allowed_cidrs=["127.0.0.1/32"]),
                )
                with TestClient(app) as client:
                    headers = {"X-Token": "test-token"}

                    def submit(expected_status):
                        created = client.post("/task", headers=headers, json={
                            "task": "Check the local HTTP endpoint",
                            "target": "127.0.0.1",
                            "verifications": [{
                                "check": "http_status",
                                "parameters": {
                                    "url": f"http://127.0.0.1:{server.server_port}/",
                                    "expected_status": expected_status,
                                },
                            }],
                        })
                        self.assertEqual(created.status_code, 202)
                        task_id = created.json()["task_id"]
                        deadline = time.monotonic() + 3
                        response = client.get(f"/task/{task_id}", headers=headers)
                        while time.monotonic() < deadline and response.json()["status"] not in {"completed", "error"}:
                            time.sleep(0.01)
                            response = client.get(f"/task/{task_id}", headers=headers)
                        return task_id, response.json()

                    passed_id, passed = submit(202)
                    failed_id, failed = submit(201)

                self.assertEqual(passed["status"], "completed")
                self.assertEqual(passed["result"]["verification_status"], "passed")
                self.assertTrue(passed["result"]["verification_results"][0]["passed"])
                self.assertEqual(failed["status"], "error")
                self.assertEqual(failed["result"]["failure_class"], "deterministic_verification_failed")
                self.assertEqual(failed["result"]["verification_status"], "failed")
                state = app.state.deterministic_verifier.state_store
                for task_id in (passed_id, failed_id):
                    self.assertIn(
                        "verification_result",
                        [event["event_type"] for event in state.get_task_state(task_id)],
                    )
        finally:
            server.shutdown()
            worker.join(timeout=2)
            server.server_close()

    def test_verification_target_outside_configured_scope_is_rejected_before_network(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            app, _store = self.make_stub_app(
                Path(directory),
                lambda *_: {"status": "ok", "response": "Port is open."},
                verification_scope=TargetScope(allowed_cidrs=["127.0.0.1/32"]),
            )
            with TestClient(app) as client, patch(
                "framework.orchestrator.verifier.socket.create_connection",
                side_effect=AssertionError("out-of-scope socket must not be opened"),
            ) as connect:
                created = client.post("/task", headers={"X-Token": "test-token"}, json={
                    "task": "Check a port",
                    "target": "127.0.0.1",
                    "verifications": [{
                        "check": "port_open",
                        "parameters": {"host": "192.0.2.7", "port": 80},
                    }],
                })
                task_id = created.json()["task_id"]
                deadline = time.monotonic() + 3
                response = client.get(f"/task/{task_id}", headers={"X-Token": "test-token"})
                while time.monotonic() < deadline and response.json()["status"] not in {"completed", "error"}:
                    time.sleep(0.01)
                    response = client.get(f"/task/{task_id}", headers={"X-Token": "test-token"})

            self.assertEqual(created.status_code, 202)
            self.assertEqual(response.json()["status"], "error")
            check = response.json()["result"]["verification_results"][0]
            self.assertFalse(check["passed"])
            self.assertIn("outside the configured CIDR", check["message"])
            connect.assert_not_called()

    def test_task_requires_description_and_rejects_unrestricted_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            app, _ = self.make_stub_app(Path(directory), lambda *_: {"status": "ok"})
            with TestClient(app) as client:
                headers = {"X-Token": "test-token"}
                self.assertEqual(client.post("/task", headers=headers, json={"task": "check", "target": "*"}).status_code, 422)
                self.assertEqual(client.post("/task", headers=headers, json={"task": "  ", "target": "lab.local"}).status_code, 422)
                self.assertEqual(client.post("/task", headers=headers, json={"task": "check", "target": "   "}).status_code, 422)

    def test_operator_interface_assets_are_served_by_the_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            app, _ = self.make_stub_app(Path(directory), lambda *_: {"status": "ok"})
            with TestClient(app) as client:
                page = client.get("/")
                script = client.get("/assets/app.js")
                missing = client.get("/assets/unknown.js")
            self.assertEqual(page.status_code, 200)
            self.assertIn('id="setup"', page.text)
            self.assertIn("LEON", page.text)
            self.assertIn("tool-capability", page.text)
            self.assertEqual(script.status_code, 200)
            self.assertIn("live_tools_enabled", script.text)
            self.assertIn("setupCheckUpdate", script.text)
            self.assertIn("check.status === 'checking'", script.text)
            self.assertIn("list.querySelectorAll('p')", script.text)
            self.assertEqual(missing.status_code, 404)

    def test_task_status_history_and_websocket_use_one_persisted_record(self):
        with tempfile.TemporaryDirectory() as directory:
            received = []

            def runner(request, task_id, _checkpoint):
                received.append(request)
                return {"status": "ok", "response": "stub result"}

            app, _ = self.make_stub_app(Path(directory), runner)
            with TestClient(app) as client:
                response = client.post("/task", headers={"X-Token": "test-token"}, json={
                    "task": "Review the web service", "target": "app.lab.local", "preset": "web",
                })
                self.assertEqual(response.status_code, 202)
                task_id = response.json()["task_id"]
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and client.get(f"/task/{task_id}", headers={"X-Token": "test-token"}).json()["status"] not in {"completed", "error"}:
                    time.sleep(0.01)
                status = client.get("/status", headers={"X-Token": "test-token"}).json()
                task_status = client.get(f"/task/{task_id}/status", headers={"X-Token": "test-token"}).json()
                history = client.get("/history", headers={"X-Token": "test-token"}).json()
                logs = client.get(f"/history/{task_id}/logs", headers={"X-Token": "test-token"}).json()
                ticket_response = client.post("/stream-ticket", headers={"X-Token": "test-token"})
                self.assertEqual(ticket_response.status_code, 200)
                ticket = ticket_response.json()["ticket"]
                with client.websocket_connect(f"/stream?ticket={ticket}&task_id={task_id}") as socket:
                    event = socket.receive_json()
                with self.assertRaises(WebSocketDisconnect):
                    with client.websocket_connect(f"/stream?ticket={ticket}&task_id={task_id}"):
                        pass

            self.assertEqual(received[0]["target"], "app.lab.local")
            self.assertEqual(status["running_tasks"], [])
            self.assertEqual(history[0]["task_id"], task_id)
            self.assertEqual(history[0]["result"], "stub result")
            self.assertEqual(history[0]["outcome"], "preview_only")
            self.assertIn("Safe Mode", history[0]["outcome_message"])
            self.assertEqual(task_status["outcome"], "preview_only")
            self.assertTrue(logs["events"])
            self.assertIsInstance(event["message"], str)
            self.assertIn("raw", event)

    def test_websocket_waits_for_new_activity_and_delivers_it_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logger = EventLogger(root / "events.db")
            orchestrator = Orchestrator(logger=logger)
            app = create_app(
                orchestrator, TaskStore(root / "tasks.db"), expected_token="test-token",
                task_runner=lambda *_: {"status": "ok", "response": "ready"},
            )
            received = []

            with TestClient(app) as client:
                ticket = client.post("/stream-ticket", headers={"X-Token": "test-token"}).json()["ticket"]
                with patch.object(logger, "export_events_after", wraps=logger.export_events_after) as fetch_events:
                    with client.websocket_connect(f"/stream?ticket={ticket}&task_id=live-task") as socket:
                        fetch_events.reset_mock()
                        time.sleep(0.35)
                        self.assertEqual(fetch_events.call_count, 0)

                        def receive_one():
                            try:
                                received.append(socket.receive_json())
                            except Exception:
                                pass

                        receiver = threading.Thread(target=receive_one, daemon=True)
                        receiver.start()
                        logger.log("agent", "ok", {"event": "progress"}, task_id="live-task")
                        receiver.join(timeout=2)
                        self.assertFalse(receiver.is_alive())
                        self.assertEqual(received[0]["raw"]["detail"]["event"], "progress")

                        duplicate_receiver = threading.Thread(target=receive_one, daemon=True)
                        duplicate_receiver.start()
                        time.sleep(0.35)
                        self.assertTrue(duplicate_receiver.is_alive())

            duplicate_receiver.join(timeout=1)
            self.assertEqual(len(received), 1)

    def test_websocket_stream_ticket_requires_api_token(self):
        with tempfile.TemporaryDirectory() as directory:
            app, _ = self.make_stub_app(Path(directory), lambda *_: {"status": "ok"})
            with TestClient(app) as client:
                response = client.post("/stream-ticket")
        self.assertEqual(response.status_code, 401)

    def test_websocket_stream_tickets_have_a_bounded_pending_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            app, _ = self.make_stub_app(Path(directory), lambda *_: {"status": "ok"})
            with TestClient(app) as client, patch("framework.api.main.MAX_PENDING_STREAM_TICKETS", 1, create=True), \
                    patch("framework.api.main.monotonic", side_effect=[10.0, 11.0, 41.0]):
                headers = {"X-Token": "test-token"}
                first = client.post("/stream-ticket", headers=headers)
                second = client.post("/stream-ticket", headers=headers)
                after_expiry = client.post("/stream-ticket", headers=headers)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)
        self.assertEqual(after_expiry.status_code, 200)

    def test_shutdown_interrupts_pending_approval_and_marks_task_for_review(self):
        with tempfile.TemporaryDirectory() as directory:
            app, store = self.make_stub_app(
                Path(directory),
                lambda request, task_id, checkpoint: (
                    checkpoint(task_id, "approved operation", "high", False)
                    or {"status": "ok", "response": "should not run"}
                ),
            )
            client = TestClient(app)
            client.__enter__()
            try:
                submitted = client.post("/task", headers={"X-Token": "test-token"}, json={
                    "task": "wait for approval", "target": "lab.local",
                })
                self.assertEqual(submitted.status_code, 202)
                task_id = submitted.json()["task_id"]
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and store.get_task(task_id)["status"] != "pending_approval":
                    time.sleep(0.01)
                self.assertEqual(store.get_task(task_id)["status"], "pending_approval")
            finally:
                client.__exit__(None, None, None)
            record = store.get_task(task_id)
        self.assertEqual(record["status"], "error")
        self.assertEqual(record["result"]["failure_class"], "interrupted_requires_review")

    def test_web_preset_uses_scan_pipeline_and_reports_live_tool_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            received = []

            def runner(request, _task_id, _checkpoint):
                received.append(request)
                return {"status": "ok", "agent": "report_writer", "response": "Local fixture report."}

            root = Path(directory)
            orchestrator = Orchestrator(logger=EventLogger(root / "events.db"))
            store = TaskStore(root / "tasks.db")
            app = create_app(
                orchestrator, store, expected_token="test-token", task_runner=runner,
                pipelines={"scan_triage_report": ("recon", "vuln_triage", "report_writer")},
            )
            with TestClient(app) as client:
                submitted = client.post("/task", headers={"X-Token": "test-token"}, json={
                    "task": "Review the web service", "target": "app.lab.local", "preset": "web",
                })
                self.assertEqual(submitted.status_code, 202)
                task_id = submitted.json()["task_id"]
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and store.get_task(task_id)["status"] not in {"completed", "error"}:
                    time.sleep(0.01)
                task_result = store.get_task(task_id)["result"]
                status = client.get("/status", headers={"X-Token": "test-token"}).json()

        self.assertEqual(received[0]["pipeline"], "scan_triage_report")
        self.assertEqual(task_result["investigation_report"]["route_kind"], "pipeline")
        self.assertFalse(status["live_tools_enabled"])

    def test_checkpoint_holds_runner_until_approval_and_blocks_unsafe_auto_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            progressed = threading.Event()

            def runner(_request, task_id, checkpoint):
                checkpoint(task_id, "Confirm the requested state change", "high", False)
                progressed.set()
                return {"status": "ok", "response": "continued"}

            app, _ = self.make_stub_app(Path(directory), runner)
            with TestClient(app) as client:
                headers = {"X-Token": "test-token"}
                created = client.post("/task", headers=headers, json={"task": "Review", "target": "lab.local"}).json()
                task_id = created["task_id"]
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and client.get(f"/task/{task_id}/status", headers=headers).json()["status"] != "pending_approval":
                    time.sleep(0.01)
                self.assertFalse(progressed.is_set())
                self.assertEqual(client.post(f"/approve/{task_id}?auto_safe=true", headers=headers).status_code, 403)
                self.assertEqual(client.post(f"/approve/{task_id}", headers=headers).status_code, 200)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and not progressed.is_set():
                    time.sleep(0.01)
                self.assertTrue(progressed.is_set())

    def test_shared_client_can_submit_and_another_client_can_approve_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            progressed = threading.Event()

            def runner(_request, task_id, checkpoint):
                checkpoint(task_id, "Review this checkpoint", "high", False)
                progressed.set()
                return {"status": "ok", "response": "continued"}

            app, _ = self.make_stub_app(Path(directory), runner)

            class TestInterfaceClient(APIClient):
                def __init__(self, transport):
                    self.connection = APIConnection("http://testserver", "test-token")
                    self._http = transport
                    self._http.headers.update({"X-Token": self.connection.token})

                def close(self):
                    pass

            with TestClient(app) as transport:
                submitter = TestInterfaceClient(transport)
                approver = TestInterfaceClient(transport)
                created = submitter.submit_task("Review", "lab.local")
                task_id = created["task_id"]

                deadline = time.monotonic() + 2
                pending = None
                while time.monotonic() < deadline:
                    status = approver.get_backend_status()
                    pending = next((task for task in status["running_tasks"] if task["task_id"] == task_id), None)
                    if pending and pending["status"] == "pending_approval":
                        break
                    time.sleep(0.01)

                self.assertIsNotNone(pending)
                self.assertEqual(pending["approval"]["risk"], "high")
                self.assertFalse(progressed.is_set())
                with patch("framework.interface.cli._create_interface_client", return_value=approver):
                    approval = CliRunner().invoke(agentctl, ["approve", task_id])
                self.assertEqual(approval.exit_code, 0, approval.output)
                self.assertIn(f"Task approved: {task_id}", approval.output)

                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and not progressed.is_set():
                    time.sleep(0.01)

                self.assertTrue(progressed.is_set())
                record = None
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    record = submitter.get_task_record(task_id)
                    if record.get("result") is not None:
                        break
                    time.sleep(0.01)
                self.assertIsNotNone(record["result"])
                self.assertEqual(record["result"]["response"], "continued")

    def test_rejecting_checkpoint_stops_runner(self):
        with tempfile.TemporaryDirectory() as directory:
            progressed = threading.Event()

            def runner(_request, task_id, checkpoint):
                checkpoint(task_id, "Confirm", "medium", False)
                progressed.set()
                return {"status": "ok", "response": "should not happen"}

            app, _ = self.make_stub_app(Path(directory), runner)
            with TestClient(app) as client:
                headers = {"X-Token": "test-token"}
                task_id = client.post("/task", headers=headers, json={"task": "Review", "target": "lab.local"}).json()["task_id"]
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and client.get(f"/task/{task_id}/status", headers=headers).json()["status"] != "pending_approval":
                    time.sleep(0.01)
                self.assertEqual(client.post(f"/reject/{task_id}", headers=headers).status_code, 200)
                deadline = time.monotonic() + 2
                status = ""
                while time.monotonic() < deadline:
                    status = client.get(f"/task/{task_id}/status", headers=headers).json()["status"]
                    if status == "rejected":
                        break
                    time.sleep(0.01)
                self.assertEqual(status, "rejected")
                self.assertFalse(progressed.is_set())


if __name__ == "__main__":
    unittest.main()
