"""ProveIt-SAST Calibration Metrics.

Implements reliability diagrams, Expected Calibration Error (ECE), Brier score,
and temperature scaling for calibrating agent confidence.
"""

import structlog
import json
import math
from typing import Dict, Any, List, Optional

logger = structlog.get_logger("evaluation.calibration")


class CalibrationMetrics:
    """Confidence calibration metrics for agent verdicts."""

    def __init__(self):
        self.samples: List[Dict[str, Any]] = []

    def add_sample(
        self,
        predicted_confidence: int,
        actual_correct: bool,
        agent_name: str,
        alert_id: str,
        verdict: str,
    ):
        """Add a labeled calibration sample."""
        self.samples.append({
            "predicted_confidence": predicted_confidence,
            "actual_correct": actual_correct,
            "agent_name": agent_name,
            "alert_id": alert_id,
            "verdict": verdict,
        })

    def compute_ece(self, n_bins: int = 10) -> float:
        """Compute Expected Calibration Error."""
        if not self.samples:
            return 0.0

        confidences = [s["predicted_confidence"] / 100.0 for s in self.samples]
        accuracies = [1.0 if s["actual_correct"] else 0.0 for s in self.samples]

        bin_width = 1.0 / n_bins
        ece = 0.0

        for i in range(n_bins):
            bin_lower = i * bin_width
            bin_upper = (i + 1) * bin_width
            in_bin = [j for j, c in enumerate(confidences) if bin_lower < c <= bin_upper]

            if len(in_bin) > 0:
                prop_in_bin = len(in_bin) / len(confidences)
                accuracy_in_bin = sum(accuracies[j] for j in in_bin) / len(in_bin)
                avg_confidence_in_bin = sum(confidences[j] for j in in_bin) / len(in_bin)
                ece += prop_in_bin * abs(accuracy_in_bin - avg_confidence_in_bin)

        return ece

    def compute_brier_score(self) -> float:
        """Compute Brier score for confidence calibration."""
        if not self.samples:
            return 0.0

        confidences = [s["predicted_confidence"] / 100.0 for s in self.samples]
        accuracies = [1.0 if s["actual_correct"] else 0.0 for s in self.samples]

        return sum((c - a) ** 2 for c, a in zip(confidences, accuracies)) / len(confidences)

    def compute_reliability_diagram(self, n_bins: int = 10) -> List[Dict[str, Any]]:
        """Compute reliability diagram data."""
        if not self.samples:
            return []

        confidences = [s["predicted_confidence"] / 100.0 for s in self.samples]
        accuracies = [1.0 if s["actual_correct"] else 0.0 for s in self.samples]

        bin_width = 1.0 / n_bins
        diagram = []

        for i in range(n_bins):
            bin_lower = i * bin_width
            bin_upper = (i + 1) * bin_width
            in_bin = [j for j, c in enumerate(confidences) if bin_lower < c <= bin_upper]

            if len(in_bin) > 0:
                accuracy_in_bin = sum(accuracies[j] for j in in_bin) / len(in_bin)
                avg_confidence_in_bin = sum(confidences[j] for j in in_bin) / len(in_bin)
                count = len(in_bin)
            else:
                accuracy_in_bin = 0.0
                avg_confidence_in_bin = (bin_lower + bin_upper) / 2
                count = 0

            diagram.append({
                "bin_lower": round(bin_lower, 3),
                "bin_upper": round(bin_upper, 3),
                "avg_confidence": round(avg_confidence_in_bin, 3),
                "accuracy": round(accuracy_in_bin, 3),
                "count": count,
                "gap": round(abs(avg_confidence_in_bin - accuracy_in_bin), 3),
            })

        return diagram

    def compute(self) -> Dict[str, Any]:
        """Compute all calibration metrics."""
        ece = self.compute_ece()
        brier = self.compute_brier_score()
        reliability = self.compute_reliability_diagram()

        return {
            "expected_calibration_error": round(ece, 4),
            "brier_score": round(brier, 4),
            "reliability_diagram_data": reliability,
            "sample_count": len(self.samples),
            "calibration_available": len(self.samples) > 0,
        }