"""ProveIt-SAST Evaluation Benchmark Harness.

Central research question:
"How much can agentic, evidence-gated verification reduce false-positive load
and triage time compared with static analysis alone, and how reliable is the
agent's own confidence in its verdicts?"
"""

import asyncio
import json
import structlog
from typing import Dict, Any, List, Optional
from datetime import datetime
from uuid import uuid4

from metrics.calibration import CalibrationMetrics
from metrics.precision_recall import PrecisionRecallMetrics
from metrics.cost_tracking import CostTrackingMetrics
from baselines.raw_scanner_baseline import RawScannerBaseline
from baselines.no_refuter_ablation import NoRefuterAblation

logger = structlog.get_logger("evaluation")


class BenchmarkRunner:
    """Runs the complete benchmark evaluation comparing ProveIt-SAST against baselines."""

    def __init__(self, benchmark_data_path: str = "./benchmarks"):
        self.benchmark_data_path = benchmark_data_path
        self.results: Dict[str, Any] = {}
        self.calibration = CalibrationMetrics()
        self.precision_recall = PrecisionRecallMetrics()
        self.cost_tracking = CostTrackingMetrics()
        self.raw_scanner_baseline = RawScannerBaseline()
        self.no_refuter_ablation = NoRefuterAblation()

    async def run_full_evaluation(self) -> Dict[str, Any]:
        """Run the complete benchmark evaluation."""
        logger.info("evaluation_started")

        results = {
            "timestamp": datetime.utcnow().isoformat(),
            "benchmark_id": str(uuid4()),
            "raw_sast_only": {},
            "proposed_system": {},
            "comparison": {},
            "calibration": {},
            "cost_analysis": {},
        }

        # Phase 1: Run baseline (raw SAST only)
        logger.info("phase_raw_sast_baseline")
        raw_results = await self.raw_scanner_baseline.run()
        results["raw_sast_only"] = raw_results

        # Phase 2: Run proposed system (SAST + agents + sandbox verification)
        logger.info("phase_proposed_system")
        proposed_results = await self._run_proposed_system()
        results["proposed_system"] = proposed_results

        # Phase 3: Compare results
        logger.info("phase_comparison")
        results["comparison"] = self._compare_results(raw_results, proposed_results)

        # Phase 4: Calibration analysis
        logger.info("phase_calibration")
        results["calibration"] = self.calibration.compute()

        # Phase 5: Cost analysis
        logger.info("phase_cost_analysis")
        results["cost_analysis"] = self.cost_tracking.compute()

        # Phase 6: No-refuter ablation study
        logger.info("phase_no_refuter_ablation")
        results["ablation_no_refuter"] = await self.no_refuter_ablation.run()

        self.results = results
        logger.info("evaluation_completed", benchmark_id=results["benchmark_id"])

        return results

    async def _run_proposed_system(self) -> Dict[str, Any]:
        """Run the full ProveIt-SAST pipeline on benchmark applications."""
        # This would connect to the actual ProveIt-SAST API
        # and process all alerts from benchmark testbeds
        return {
            "total_alerts": 0,
            "proven_count": 0,
            "refuted_count": 0,
            "unknown_count": 0,
            "false_positive_reduction_rate": 0.0,
            "mean_time_to_verdict_seconds": 0.0,
            "verdict_distribution": {},
            "severity_distribution": {},
            "cwe_distribution": {},
        }

    def _compare_results(
        self,
        raw_results: Dict[str, Any],
        proposed_results: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Compare baseline vs proposed system results."""
        raw_total = raw_results.get("total_alerts", 0)
        proven = proposed_results.get("proven_count", 0)
        refuted = proposed_results.get("refuted_count", 0)

        return {
            "raw_sast_findings": raw_total,
            "proven_findings": proven,
            "refuted_findings": refuted,
            "false_positive_reduction_rate": proposed_results.get("false_positive_reduction_rate", 0.0),
            "precision_improvement": 0.0,
            "recall_improvement": 0.0,
            "f1_improvement": 0.0,
            "mean_time_to_verdict_reduction": 0.0,
        }

    def save_results(self, output_path: str = "evaluation/reports") -> str:
        """Save benchmark results to a JSON file."""
        import os
        os.makedirs(output_path, exist_ok=True)

        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"{output_path}/benchmark_results_{timestamp}.json"

        with open(filename, "w") as f:
            json.dump(self.results, f, indent=2, default=str)

        logger.info("results_saved", path=filename)
        return filename


async def main():
    """Entry point for running the benchmark evaluation."""
    runner = BenchmarkRunner()
    results = await runner.run_full_evaluation()
    runner.save_results()

    print("\n" + "=" * 60)
    print("ProveIt-SAST Benchmark Evaluation Complete")
    print("=" * 60)
    print(f"Benchmark ID: {results['benchmark_id']}")
    print(f"Raw SAST findings: {results['raw_sast_only'].get('total_alerts', 0)}")
    print(f"Proven findings: {results['proposed_system'].get('proven_count', 0)}")
    print(f"Refuted findings: {results['proposed_system'].get('refuted_count', 0)}")
    print(f"False-positive reduction: {results['proposed_system'].get('false_positive_reduction_rate', 0.0)}%")
    print(f"Results saved to evaluation/reports/")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(main())