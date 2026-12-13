"""ProveIt-SAST Precision/Recall Metrics.

Computes precision, recall, F1-score for Proven vs Refuted vs Unknown verdicts
compared against labeled ground truth.
"""

import structlog
from typing import Dict, Any, List

logger = structlog.get_logger("evaluation.precision_recall")


class PrecisionRecallMetrics:
    """Precision, recall, and F1 metrics for verdict classification."""

    def __init__(self):
        self.samples: List[Dict[str, Any]] = []

    def add_sample(
        self,
        predicted_verdict: str,
        actual_verdict: str,
        alert_id: str,
    ):
        """Add a labeled sample for precision/recall computation."""
        self.samples.append({
            "predicted_verdict": predicted_verdict,
            "actual_verdict": actual_verdict,
            "alert_id": alert_id,
        })

    def compute(self, verdict_class: str = "proven") -> Dict[str, Any]:
        """Compute precision, recall, and F1 for a specific verdict class."""
        if not self.samples:
            return {
                "precision": 0.0,
                "recall": 0.0,
                "f1_score": 0.0,
                "true_positives": 0,
                "false_positives": 0,
                "false_negatives": 0,
            }

        tp = sum(1 for s in self.samples
                 if s["predicted_verdict"] == verdict_class and s["actual_verdict"] == verdict_class)
        fp = sum(1 for s in self.samples
                 if s["predicted_verdict"] == verdict_class and s["actual_verdict"] != verdict_class)
        fn = sum(1 for s in self.samples
                 if s["predicted_verdict"] != verdict_class and s["actual_verdict"] == verdict_class)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

        return {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
        }

    def compute_all(self) -> Dict[str, Any]:
        """Compute precision/recall/F1 for all verdict classes."""
        classes = ["proven", "refuted", "unknown"]
        results = {}
        for cls in classes:
            results[cls] = self.compute(cls)
        return results