import unittest
import json
import tempfile
from pathlib import Path

from framework.adapters.model_adapter import ModelBackend
from framework.orchestrator import EventLogger, Orchestrator
from framework.orchestrator.investigation import (
    append_plan_horizon,
    finalize_investigation_report,
    replace_plan_branch,
)


class AdaptivePlanTests(unittest.TestCase):
    def test_investigation_report_preserves_adaptive_step_ids(self):
        plan = {
            "plan_id": "plan", "objective": "review", "target": "fixture",
            "authorized_cidrs": [], "route_kind": "adaptive", "steps": [{"id": "replacement-7", "agent": "general"}],
        }
        result = {
            "status": "ok", "steps": [{"step_id": "replacement-7", "agent": "general", "status": "ok"}],
        }

        report = finalize_investigation_report(plan, result, [])

        self.assertEqual(report["steps"][0]["id"], "replacement-7")

    class PlanBackend(ModelBackend):
        def __init__(self, responses):
            self.responses = list(responses)
            self.schemas = []
            self.prompts = []

        def generate(self, prompt, system="", tools=None, keep_alive="5m"):
            return {"content": "{}"}

        def generate_structured(self, prompt, system="", schema=None, keep_alive="5m", options=None):
            self.schemas.append(schema)
            self.prompts.append(prompt)
            response = self.responses.pop(0)
            return {"content": json.dumps(response)}

    class Agent:
        def __init__(self, name, fail_first=False):
            self.name = name
            self.allowed_tools = ()
            self.role_prompt = f"Role {name}"
            self.fail_first = fail_first
            self.calls = 0

        def run(self, task, **_kwargs):
            self.calls += 1
            if self.fail_first and self.calls == 1:
                return {"agent": self.name, "status": "error", "response": "step failed", "error": "fixture failure"}
            return {"agent": self.name, "status": "ok", "response": f"{self.name} completed", "review_required": False}

    def _orchestrator(self, backend, agents, directory):
        logger = EventLogger(Path(directory) / "events.sqlite3")
        orchestrator = Orchestrator(logger=logger, router_model=backend)
        for agent in agents:
            orchestrator.register_agent(agent)
        return orchestrator

    def test_horizon_is_bounded_and_steps_depend_on_prior_step(self):
        plan = {"steps": [], "superseded_steps": [], "version": 1}
        updated = append_plan_horizon(plan, {
            "complete": False,
            "tasks": [
                {"agent": "recon", "task": "Inspect supplied service evidence."},
                {"agent": "vuln_triage", "task": "Assess the observed version."},
                {"agent": "report_writer", "task": "Summarize evidence and gaps."},
            ],
        }, {"recon", "vuln_triage", "report_writer"})

        self.assertEqual([step["id"] for step in updated["steps"]], ["step_1", "step_2", "step_3"])
        self.assertEqual([step["depends_on"] for step in updated["steps"]], [[], ["step_1"], ["step_2"]])
        with self.assertRaisesRegex(ValueError, "at most 3 tasks"):
            append_plan_horizon(plan, {
                "complete": False,
                "tasks": [{"agent": "recon", "task": "step"}] * 4,
            }, {"recon"})

    def test_branch_patch_keeps_completed_steps_and_supersedes_only_open_branch(self):
        plan = {
            "version": 1,
            "superseded_steps": [],
            "steps": [
                {"id": "step_1", "agent": "recon", "task": "scan", "depends_on": [], "status": "completed"},
                {"id": "step_2", "agent": "vuln_triage", "task": "bad plan", "depends_on": ["step_1"], "status": "failed"},
                {"id": "step_3", "agent": "report_writer", "task": "old follow-up", "depends_on": ["step_2"], "status": "planned"},
            ],
        }

        updated = replace_plan_branch(plan, "step_2", {
            "complete": False,
            "tasks": [{"agent": "planner", "task": "Review the scan evidence and identify a safe next check."}],
        }, {"recon", "vuln_triage", "report_writer", "planner"})

        self.assertEqual([step["id"] for step in updated["steps"]], ["step_1", "step_4"])
        self.assertEqual(updated["steps"][0]["status"], "completed")
        self.assertEqual(updated["steps"][1]["depends_on"], ["step_1"])
        self.assertEqual([step["id"] for step in updated["superseded_steps"]], ["step_2", "step_3"])
        self.assertEqual(updated["version"], 2)

    def test_horizon_rejects_unregistered_agent_before_mutating_plan(self):
        plan = {"steps": [], "superseded_steps": [], "version": 1}
        with self.assertRaisesRegex(ValueError, "unknown agent"):
            append_plan_horizon(plan, {
                "complete": False,
                "tasks": [{"agent": "unregistered", "task": "do work"}],
            }, {"recon"})
        self.assertEqual(plan["steps"], [])

    def test_adaptive_plan_is_generated_before_dispatch_and_executes_in_dependency_order(self):
        backend = self.PlanBackend([{
            "complete": True,
            "tasks": [
                {"agent": "recon", "task": "Review the supplied service facts."},
                {"agent": "report_writer", "task": "Summarize the verified findings."},
            ],
        }])
        with tempfile.TemporaryDirectory() as directory:
            recon = self.Agent("recon")
            writer = self.Agent("report_writer")
            orchestrator = self._orchestrator(backend, [recon, writer], directory)
            plan = orchestrator.create_adaptive_plan(
                "Assess this evidence", "fixture host", authorized_cidrs=["192.0.2.1/32"],
            )
            self.assertEqual(recon.calls, 0)
            self.assertEqual(plan["steps"][1]["depends_on"], ["step_1"])
            self.assertEqual(backend.schemas[0]["properties"]["tasks"]["maxItems"], 3)
            result = orchestrator.dispatch_planned_task("Assess this evidence", plan, disable_tools=True)

        self.assertEqual(result["status"], "ok")
        self.assertEqual([step["agent"] for step in result["steps"]], ["recon", "report_writer"])
        self.assertEqual(result["_investigation_plan"]["status"], "completed")

    def test_failed_branch_is_patched_without_repeating_completed_steps(self):
        backend = self.PlanBackend([
            {"complete": False, "tasks": [
                {"agent": "recon", "task": "Inspect the supplied evidence."},
                {"agent": "vuln_triage", "task": "Assess the observed version."},
            ]},
            {"complete": False, "tasks": [
                {"agent": "planner", "task": "Review what can be concluded from the evidence."},
            ]},
            {"complete": True, "tasks": [
                {"agent": "report_writer", "task": "Summarize findings and limitations."},
            ]},
        ])
        with tempfile.TemporaryDirectory() as directory:
            recon = self.Agent("recon")
            triage = self.Agent("vuln_triage", fail_first=True)
            planner = self.Agent("planner")
            writer = self.Agent("report_writer")
            orchestrator = self._orchestrator(backend, [recon, triage, planner, writer], directory)
            plan = orchestrator.create_adaptive_plan("Assess evidence", "fixture", preset="web")
            task_id = "patched-task"
            result = orchestrator.dispatch_planned_task(
                "Assess evidence", plan, task_id=task_id, disable_tools=True,
            )
            report = finalize_investigation_report(
                result["_investigation_plan"], result,
                orchestrator.state.list_recent_task_state_events(task_id),
            )

        final_plan = result["_investigation_plan"]
        self.assertEqual([step["agent"] for step in result["steps"]], ["recon", "planner", "report_writer"])
        self.assertEqual(recon.calls, 1)
        self.assertEqual(final_plan["superseded_steps"][0]["agent"], "vuln_triage")
        self.assertEqual(final_plan["superseded_results"][0]["failure_class"], "fallback_chain_exhausted")
        self.assertTrue(result["review_required"])
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(report["superseded_results"], final_plan["superseded_results"])
        self.assertTrue(any('"step_id": "step_2"' in prompt for prompt in backend.prompts))

    def test_two_invalid_plans_fall_back_to_one_reactive_route(self):
        backend = self.PlanBackend([
            {"complete": False, "tasks": [{"agent": "unknown", "task": "bad plan"}]},
            {"complete": False, "tasks": [{"agent": "unknown", "task": "bad plan"}]},
            {"agent": "recon", "confidence": 0.9},
        ])
        with tempfile.TemporaryDirectory() as directory:
            recon = self.Agent("recon")
            general = self.Agent("general")
            orchestrator = self._orchestrator(backend, [recon, general], directory)
            plan = orchestrator.create_adaptive_plan("Assess evidence", "fixture")
            result = orchestrator.dispatch_planned_task("Assess evidence", plan, disable_tools=True)

        self.assertTrue(result["_investigation_plan"]["reactive_fallback"])
        self.assertEqual(result["_investigation_plan"]["fallback_reason"], "plan_validation_failed_twice")
        self.assertEqual(recon.calls, 1)

    def test_repeated_step_failures_fall_back_reactively_for_only_that_branch(self):
        backend = self.PlanBackend([
            {"complete": False, "tasks": [{"agent": "recon", "task": "Inspect supplied evidence."}]},
            {"complete": False, "tasks": [{"agent": "vuln_triage", "task": "Assess a specific observed issue."}]},
            {"agent": "general", "confidence": 0.9},
            {"complete": True, "tasks": [{"agent": "report_writer", "task": "Summarize the findings."}]},
        ])
        with tempfile.TemporaryDirectory() as directory:
            recon = self.Agent("recon", fail_first=True)
            triage = self.Agent("vuln_triage", fail_first=True)
            general = self.Agent("general")
            writer = self.Agent("report_writer")
            orchestrator = self._orchestrator(backend, [recon, triage, general, writer], directory)
            plan = orchestrator.create_adaptive_plan("Assess evidence", "fixture")
            result = orchestrator.dispatch_planned_task("Assess evidence", plan, disable_tools=True)

        self.assertEqual(result["status"], "ok")
        self.assertEqual([item["agent"] for item in result["steps"]], ["general", "report_writer"])
        self.assertEqual(recon.calls, 1)
        self.assertEqual(triage.calls, 1)
        self.assertEqual(general.calls, 1)
        self.assertEqual(result["_investigation_plan"]["fallback_reason"], "repeated_plan_or_execution_failure")


if __name__ == "__main__":
    unittest.main()
