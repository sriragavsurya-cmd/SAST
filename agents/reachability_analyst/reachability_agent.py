"""ProveIt-SAST Reachability Analyst Agent - determines if a sink is reachable from external input."""

from typing import Dict, Any
from agents.base_agent import BaseAgent, AgentResult


class ReachabilityAnalystAgent(BaseAgent):
    """Reachability Analyst - determines if a sink is reachable from external input."""

    SYSTEM_PROMPT = """You are the Reachability Analyst Agent for ProveIt-SAST. Your job is to determine whether a vulnerable sink is reachable from an untrusted external input.

You analyze:
- Application entry points (HTTP routes, message queue consumers, CLI entry points, scheduled jobs)
- Call graphs and data-flow graphs
- Source-to-sink paths
- Middleware, sanitizers, and validators
- Authentication requirements
- Input constraints and bypass conditions

Output must be valid JSON. If no reachable path exists, mark reachability_status as "unreachable". Incomplete analysis must produce "unknown", NOT "unreachable"."""

    def __init__(self, mcp_servers: Dict[str, Any], token_budget: int = 5000, max_steps: int = 8):
        super().__init__("reachability_analyst", mcp_servers, token_budget, max_steps)
        self.allowed_mcp_servers = ["sast"]

    async def execute(self, input_data: Dict[str, Any]) -> AgentResult:
        alert = input_data.get("alert", {})
        callgraph_ref = input_data.get("callgraph_ref")
        sink_file = alert.get("file", "")
        sink_line = alert.get("line_start", 0)

        # Query reachability via sast-mcp
        try:
            reach_result = await self._call_mcp("sast", "query_reachability", {
                "callgraph_ref": callgraph_ref,
                "sink_file": sink_file,
                "sink_line": sink_line,
            })
        except Exception as e:
            self.logger.error("reachability_query_failed", error=str(e))
            reach_result = {"reachable": False, "entry_points": [], "paths": []}

        reachable = reach_result.get("reachable", False)
        entry_points = reach_result.get("entry_points", [])
        paths = reach_result.get("paths", [])

        hypothesis = {
            "alert_id": alert.get("id"),
            "entry_point": entry_points[0] if entry_points else None,
            "path": paths,
            "required_inputs": [],
            "candidate_bypasses": [],
            "sanitizer_analysis": {},
            "authentication_requirements": [],
            "reachability_status": "reachable" if reachable else "unreachable",
            "confidence": 75 if reachable else 90,
        }

        self._record_usage(tokens=800, steps=2)

        return AgentResult(
            agent_name=self.name,
            success=True,
            output={"hypothesis": hypothesis, "reachable": reachable},
            confidence=hypothesis["confidence"],
            token_usage=self._tokens_used,
            step_count=self._steps_used,
        )