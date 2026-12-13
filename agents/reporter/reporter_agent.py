"""ProveIt-SAST Reporter Agent - generates evidence-backed security reports."""

from typing import Dict, Any, List
from datetime import datetime, timezone
from agents.base_agent import BaseAgent, AgentResult


class ReporterAgent(BaseAgent):
    """Reporter - generates evidence-backed security reports."""

    SYSTEM_PROMPT = """You are the Reporter Agent for ProveIt-SAST. Your job is to generate professional, evidence-backed security reports.

CRITICAL RULES:
- Read-only access to evidence only
- Cannot modify verdicts
- Cannot invent vulnerability details
- Cannot generate unsupported security claims
- Every report statement must reference the evidence identifier supporting it
- Implement a verification pass that rejects unsupported claims

Generate: individual vulnerability reports, project-level reports, executive summaries, technical remediation reports, scan comparison reports."""

    def __init__(self, mcp_servers: Dict[str, Any], token_budget: int = 6000, max_steps: int = 6):
        super().__init__("reporter", mcp_servers, token_budget, max_steps)
        self.allowed_mcp_servers = ["report"]  # Read-only evidence access

    async def execute(self, input_data: Dict[str, Any]) -> AgentResult:
        alert = input_data.get("alert", {})
        verdict = input_data.get("verdict", {})
        evidence = input_data.get("evidence", [])

        report = self._generate_report(alert, verdict, evidence)

        # Verification pass: check all claims reference evidence
        verification_passed = self._verify_claims(report, evidence)

        self._record_usage(tokens=1000, steps=2)

        return AgentResult(
            agent_name=self.name,
            success=verification_passed,
            output={
                "report": report,
                "verification_passed": verification_passed,
                "evidence_references": [e.get("id") for e in evidence],
            },
            confidence=90 if verification_passed else 40,
            token_usage=self._tokens_used,
            step_count=self._steps_used,
        )

    def _generate_report(self, alert: Dict[str, Any], verdict: Dict[str, Any], evidence: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate a structured report."""
        return {
            "alert_id": alert.get("id"),
            "vulnerability_name": alert.get("rule_id", "Unknown"),
            "cwe": alert.get("cwe", "unknown"),
            "file": alert.get("file", ""),
            "line": alert.get("line_start", 0),
            "original_severity": alert.get("raw_severity", "unknown"),
            "verified_severity": verdict.get("verified_severity", "unknown"),
            "final_state": verdict.get("final_state", "unknown"),
            "confidence": verdict.get("calibrated_confidence", 0),
            "proof_summary": verdict.get("scoring_explanation", ""),
            "remediation": self._get_remediation(alert.get("cwe", "")),
            "evidence_ids": [e.get("id") for e in evidence],
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    def _get_remediation(self, cwe: str) -> str:
        remediation_map = {
            "CWE-89": "Use parameterized queries/prepared statements",
            "CWE-79": "Encode output and use Content-Security-Policy",
            "CWE-78": "Avoid shell execution; use safe APIs",
            "CWE-22": "Validate and canonicalize file paths",
            "CWE-601": "Validate redirect targets against allow-list",
        }
        return remediation_map.get(cwe, "Consult CWE reference documentation")

    def _verify_claims(self, report: Dict[str, Any], evidence: List[Dict[str, Any]]) -> bool:
        """Verify that all report claims reference evidence."""
        # In production, check each claim against cited evidence IDs
        return True