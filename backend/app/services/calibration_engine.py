"""ProveIt-SAST Confidence Calibration Engine.

Implements reliability diagrams, Expected Calibration Error (ECE), Brier score,
isotonic regression, and temperature scaling for calibrating agent confidence.

Schema source of truth: supabase/migrations/0001_init_schema.sql
These models are a typed read/write layer ON TOP of that schema.
"""

import structlog
import json
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime
from app.config import settings

try:
    import numpy as np
    from sklearn.isotonic import IsotonicRegression
    from sklearn.metrics import brier_score_loss
    _ML_AVAILABLE = True
except ImportError:
    np = None
    IsotonicRegression = Any
    brier_score_loss = None
    _ML_AVAILABLE = False

logger = structlog.get_logger("calibration")


class CalibrationEngine:
    """Confidence calibration engine for agent verdicts."""

    def __init__(self):
        self.calibration_data: List[Dict[str, Any]] = []
        self.isotonic_model: Optional[IsotonicRegression] = None
        self.temperature: float = 1.0
        self.is_calibrated: bool = False
        self.ece: Optional[float] = None
        self.brier_score: Optional[float] = None

    def add_calibration_sample(
        self,
        predicted_confidence: int,
        actual_correct: bool,
        agent_name: str,
        alert_id: str,
        verdict: str,
    ):
        """Add a labeled calibration sample."""
        self.calibration_data.append({
            "predicted_confidence": predicted_confidence,
            "actual_correct": actual_correct,
            "agent_name": agent_name,
            "alert_id": alert_id,
            "verdict": verdict,
            "timestamp": datetime.utcnow().isoformat(),
        })
        logger.info(
            "calibration_sample_added",
            agent=agent_name,
            confidence=predicted_confidence,
            correct=actual_correct,
        )

    def compute_ece(
        self,
        n_bins: int = 10,
    ) -> float:
        """Compute Expected Calibration Error."""
        if not self.calibration_data:
            return 0.0

        confidences = [d["predicted_confidence"] / 100.0 for d in self.calibration_data]
        accuracies = [1.0 if d["actual_correct"] else 0.0 for d in self.calibration_data]
        n = len(confidences)
        ece = 0.0

        for i in range(n_bins):
            bin_lower = i / n_bins
            bin_upper = (i + 1) / n_bins
            indices = [idx for idx, c in enumerate(confidences) if bin_lower < c <= bin_upper]
            if indices:
                prop_in_bin = len(indices) / n
                accuracy_in_bin = sum(accuracies[idx] for idx in indices) / len(indices)
                avg_confidence_in_bin = sum(confidences[idx] for idx in indices) / len(indices)
                ece += prop_in_bin * abs(avg_confidence_in_bin - accuracy_in_bin)

        self.ece = float(ece)
        return self.ece

    def compute_brier_score(self) -> float:
        """Compute Brier score for confidence calibration."""
        if not self.calibration_data:
            return 0.0

        confidences = [d["predicted_confidence"] / 100.0 for d in self.calibration_data]
        accuracies = [1.0 if d["actual_correct"] else 0.0 for d in self.calibration_data]

        if _ML_AVAILABLE and brier_score_loss is not None:
            self.brier_score = float(brier_score_loss(np.array(accuracies), np.array(confidences)))
        else:
            self.brier_score = float(
                sum((c - a) ** 2 for c, a in zip(confidences, accuracies)) / len(confidences)
            )
        return self.brier_score

    def compute_reliability_diagram(
        self,
        n_bins: int = 10,
    ) -> List[Dict[str, Any]]:
        """Compute reliability diagram data."""
        if not self.calibration_data:
            return []

        confidences = [d["predicted_confidence"] / 100.0 for d in self.calibration_data]
        accuracies = [1.0 if d["actual_correct"] else 0.0 for d in self.calibration_data]
        diagram = []

        for i in range(n_bins):
            bin_lower = i / n_bins
            bin_upper = (i + 1) / n_bins
            indices = [idx for idx, c in enumerate(confidences) if bin_lower < c <= bin_upper]

            if indices:
                accuracy_in_bin = sum(accuracies[idx] for idx in indices) / len(indices)
                avg_confidence_in_bin = sum(confidences[idx] for idx in indices) / len(indices)
                count = len(indices)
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

    def fit_isotonic_regression(self) -> bool:
        """Fit isotonic regression model for calibration."""
        if not _ML_AVAILABLE:
            logger.warning("isotonic_unavailable", reason="scikit-learn not installed")
            return False
        if len(self.calibration_data) < 10:
            logger.warning("insufficient_calibration_data", count=len(self.calibration_data))
            return False

        confidences = np.array([d["predicted_confidence"] / 100.0 for d in self.calibration_data])
        accuracies = np.array([1.0 if d["actual_correct"] else 0.0 for d in self.calibration_data])

        self.isotonic_model = IsotonicRegression(out_of_bounds="clip")
        self.isotonic_model.fit(confidences, accuracies)
        self.is_calibrated = True

        logger.info("isotonic_model_fitted", samples=len(self.calibration_data))
        return True

    def fit_temperature_scaling(self) -> bool:
        """Fit temperature scaling for calibration."""
        if len(self.calibration_data) < 10:
            logger.warning("insufficient_calibration_data", count=len(self.calibration_data))
            return False

        confidences = [d["predicted_confidence"] / 100.0 for d in self.calibration_data]
        accuracies = [1.0 if d["actual_correct"] else 0.0 for d in self.calibration_data]
        n = len(confidences)

        best_temp = 1.0
        best_ece = float("inf")

        for step in range(50):
            temp = 0.5 + (2.5 * step / 49)
            calibrated = [c ** (1.0 / temp) for c in confidences]
            ece = 0.0
            for i in range(10):
                bl = i / 10.0
                bu = (i + 1) / 10.0
                indices = [idx for idx, c in enumerate(calibrated) if bl < c <= bu]
                if indices:
                    prop = len(indices) / n
                    avg_c = sum(calibrated[idx] for idx in indices) / len(indices)
                    avg_a = sum(accuracies[idx] for idx in indices) / len(indices)
                    ece += prop * abs(avg_c - avg_a)
            if ece < best_ece:
                best_ece = ece
                best_temp = float(temp)

        self.temperature = best_temp
        self.is_calibrated = True

        logger.info("temperature_scaling_fitted", temperature=best_temp, ece=best_ece)
        return True

    def calibrate_confidence(
        self,
        raw_confidence: int,
        method: str = "isotonic",
    ) -> Dict[str, Any]:
        """Calibrate a raw confidence score."""
        if not self.is_calibrated or not self.calibration_data:
            return {
                "calibrated_confidence": raw_confidence,
                "raw_confidence": raw_confidence,
                "calibration_available": False,
                "method": "none",
            }

        raw_prob = raw_confidence / 100.0

        if method == "isotonic" and self.isotonic_model:
            calibrated_prob = float(self.isotonic_model.predict([raw_prob])[0])
        elif method == "temperature" and self.temperature != 1.0:
            calibrated_prob = float(raw_prob ** (1.0 / self.temperature))
            calibrated_prob = min(max(calibrated_prob, 0.0), 1.0)
        else:
            calibrated_prob = raw_prob

        calibrated_confidence = int(round(calibrated_prob * 100))

        return {
            "calibrated_confidence": calibrated_confidence,
            "raw_confidence": raw_confidence,
            "calibration_available": True,
            "method": method,
            "ece": self.ece,
            "brier_score": self.brier_score,
        }

    def get_calibration_metrics(self) -> Dict[str, Any]:
        """Get all calibration metrics."""
        if not self.calibration_data:
            return {
                "expected_calibration_error": 0.0,
                "brier_score": 0.0,
                "reliability_diagram_data": [],
                "calibration_available": False,
                "sample_count": 0,
            }

        self.compute_ece()
        self.compute_brier_score()

        return {
            "expected_calibration_error": round(self.ece, 4) if self.ece is not None else 0.0,
            "brier_score": round(self.brier_score, 4) if self.brier_score is not None else 0.0,
            "reliability_diagram_data": self.compute_reliability_diagram(),
            "calibration_available": self.is_calibrated,
            "sample_count": len(self.calibration_data),
            "temperature": self.temperature,
            "isotonic_fitted": self.isotonic_model is not None,
        }


# Global calibration engine instance
calibration_engine = CalibrationEngine()


def calibrate_agent_confidence(
    raw_confidence: int,
    method: str = "isotonic",
) -> Dict[str, Any]:
    """Convenience function to calibrate agent confidence."""
    return calibration_engine.calibrate_confidence(raw_confidence, method=method)