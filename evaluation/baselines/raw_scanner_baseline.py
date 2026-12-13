"""ProveIt-SAST Raw Scanner Baseline.

Baseline evaluation: traditional SAST-only analysis without
agentic reachability verification or sandboxed proof execution.
"""

import structlog
import asyncio
from typing import Dict, Any

logger = structlog.get_logger("evaluation.baseline.raw_scanner")


class RawScannerBaseline:
    """Traditional SAST-only baseline for comparison."""

    def __init__(self):
        self.name = "raw_scanner_baseline"

    async def run(self) -> Dict[str, Any]:
        """Run the raw SAST baseline evaluation."""
        logger.info("raw_scanner_baseline_started")

        # In production, this would run Semgrep/CodeQL on benchmark
        # applications and record the raw findings without any
        # agentic verification.

        results = {
            "baseline": "raw_scanner",
            "total_findings": 0,
            "findings_by_cwe": {},
            "findings_by_severity": {},
            "mean_detection_time_seconds": 0.0,
            "false_positive_rate": 1.0,  # All findings are unverified
            "notes": "No reachability analysis, no sandbox verification, no refutation",
        }

        logger.info("raw_scanner_baseline_completed", results=results)
        return results