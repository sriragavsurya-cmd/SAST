"""ProveIt-SAST Cost Tracking Metrics.

Tracks token consumption, compute time, and cost per verdict.
"""

import structlog
from typing import Dict, Any, List

logger = structlog.get_logger("evaluation.cost_tracking")


class CostTrackingMetrics:
    """Cost and resource tracking for agent-based verification."""

    def __init__(self):
        self.samples: List[Dict[str, Any]] = []

    def add_sample(
        self,
        alert_id: str,
        agent_name: str,
        tokens_used: int,
        compute_seconds: float,
        cost_usd: float,
    ):
        """Add a cost sample for an agent execution."""
        self.samples.append({
            "alert_id": alert_id,
            "agent_name": agent_name,
            "tokens_used": tokens_used,
            "compute_seconds": compute_seconds,
            "cost_usd": cost_usd,
        })

    def compute(self) -> Dict[str, Any]:
        """Compute aggregate cost metrics."""
        if not self.samples:
            return {
                "total_tokens": 0,
                "total_cost_usd": 0.0,
                "total_compute_seconds": 0.0,
                "average_tokens_per_verdict": 0.0,
                "average_cost_per_verdict": 0.0,
                "average_compute_per_verdict": 0.0,
                "agent_breakdown": {},
            }

        total_tokens = sum(s["tokens_used"] for s in self.samples)
        total_cost = sum(s["cost_usd"] for s in self.samples)
        total_compute = sum(s["compute_seconds"] for s in self.samples)
        total_verdicts = len(set(s["alert_id"] for s in self.samples))

        # Agent breakdown
        agent_breakdown = {}
        for s in self.samples:
            agent = s["agent_name"]
            if agent not in agent_breakdown:
                agent_breakdown[agent] = {
                    "tokens_used": 0,
                    "cost_usd": 0.0,
                    "compute_seconds": 0.0,
                    "call_count": 0,
                }
            agent_breakdown[agent]["tokens_used"] += s["tokens_used"]
            agent_breakdown[agent]["cost_usd"] += s["cost_usd"]
            agent_breakdown[agent]["compute_seconds"] += s["compute_seconds"]
            agent_breakdown[agent]["call_count"] += 1

        return {
            "total_tokens": total_tokens,
            "total_cost_usd": round(total_cost, 4),
            "total_compute_seconds": round(total_compute, 2),
            "average_tokens_per_verdict": round(total_tokens / total_verdicts, 2) if total_verdicts > 0 else 0.0,
            "average_cost_per_verdict": round(total_cost / total_verdicts, 4) if total_verdicts > 0 else 0.0,
            "average_compute_per_verdict": round(total_compute / total_verdicts, 2) if total_verdicts > 0 else 0.0,
            "agent_breakdown": agent_breakdown,
        }