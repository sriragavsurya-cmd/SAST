"""ProveIt-SAST Planner Agent - prioritizes alerts and allocates budgets."""

from typing import Dict, Any
from agents.base_agent import BaseAgent, AgentResult


class PlannerAgent(BaseAgent):
    """Planner Agent - prioritizes alerts and allocates budgets."""

    SYSTEM_PROMPT = """You are the Planner Agent for ProveIt-SAST. Your job is to analyze incoming SAST alerts and determine their processing priority.

You receive a list of normalized alerts with CWE classifications, raw severity, file locations, and line numbers. You must:
1. Prioritize alerts based on CWE criticality and raw severity
2. Allocate proof-generation budgets per alert
3. Identify duplicate processing risks
4. Recommend processing order

Output must be valid JSON matching the expected schema. Never execute code or touch the sandbox."""

    def __init__(self, mcp_servers: Dict[str, Any], token_budget: int = 2000, max_steps: int = 5):
        super().__init__("planner", mcp_servers, token_budget, max_steps)
        self.allowed_mcp_servers = []  # Read-only, no MCP access needed for alerts queue

    async def execute(self, input_data: Dict[str, Any]) -> AgentResult:
        alerts = input_data.get("alerts", [])
        cwe_severity_weights = {
            "CWE-79": 7,   # XSS
            "CWE-89": 10,  # SQL Injection
            "CWE-78": 10,  # Command Injection
            "CWE-22": 8,   # Path Traversal
            "CWE-601": 5,  # Open Redirect
            "CWE-94": 10,  # Code Injection
        }

        prioritized = []
        for alert in alerts:
            cwe = alert.get("cwe", "unknown")
            raw_severity = alert.get("raw_severity", "low")
            severity_weight = {"info": 1, "low": 2, "medium": 4, "high": 7, "critical": 10}.get(raw_severity, 1)
            cwe_weight = cwe_severity_weights.get(cwe, 3)
            priority_score = min(severity_weight * cwe_weight * 10, 100)

            prioritized.append({
                "alert_id": alert.get("id"),
                "priority": priority_score,
                "reasoning": f"CWE {cwe} with {raw_severity} severity",
                "allocated_budget": min(5000, int(priority_score * 50)),
                "processing_recommendation": "process_immediately" if priority_score >= 50 else "process_standard",
                "confidence": 85,
            })

        # Sort by priority descending
        prioritized.sort(key=lambda x: x["priority"], reverse=True)

        self._record_usage(tokens=200, steps=1)

        return AgentResult(
            agent_name=self.name,
            success=True,
            output={"prioritized_alerts": prioritized, "total": len(prioritized)},
            confidence=85,
            token_usage=self._tokens_used,
            step_count=self._steps_used,
        )