"""Specialist agent definitions."""

from .base_agent import RoleAgent, ROLE_PROMPTS, create_role_agent
from .code_auditor_agent import CodeAuditorAgent
from .log_analyst_agent import LogAnalystAgent
from .recon_agent import ReconAgent
from .report_writer_agent import ReportWriterAgent
from .threat_intel_agent import ThreatIntelAgent
from .vuln_triage_agent import VulnTriageAgent

__all__ = [
    "RoleAgent", "CodeAuditorAgent", "LogAnalystAgent", "ROLE_PROMPTS", "ReconAgent", "ReportWriterAgent",
    "ThreatIntelAgent", "VulnTriageAgent", "create_role_agent",
]
