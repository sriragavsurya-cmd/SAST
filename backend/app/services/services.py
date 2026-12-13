"""ProveIt-SAST Services - Build, Scoring, Proof Execution, Reachability."""

import structlog
import hashlib
import json
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from uuid import uuid4

logger = structlog.get_logger("services")


# =============================================================================
# Build Service
# =============================================================================

class BuildService:
    """Service for building reproducible Docker images for sandboxed execution."""

    def __init__(self, docker_client=None):
        self.docker = docker_client
        self.build_cache: Dict[str, Dict[str, Any]] = {}

    async def resolve_build(self, project_id: str, commit_sha: str) -> Dict[str, Any]:
        """Resolve build instructions for a project at a commit."""
        cache_key = f"{project_id}:{commit_sha}"
        if cache_key in self.build_cache:
            return self.build_cache[cache_key]

        build_plan = {
            "project_id": project_id,
            "commit_sha": commit_sha,
            "dockerfile_path": None,
            "dockerfile_content": self._infer_dockerfile(),
            "buildpack_plan": {"builder": "heroku/python"},
        }

        self.build_cache[cache_key] = build_plan
        return build_plan

    async def build_image(self, build_plan: Dict[str, Any], commit_sha: str) -> Dict[str, Any]:
        """Build a Docker image from a build plan."""
        project_id = build_plan.get("project_id")
        cache_key = f"{project_id}:{commit_sha}"

        if cache_key in self.build_cache and "image_digest" in self.build_cache[cache_key]:
            return {"image_digest": self.build_cache[cache_key]["image_digest"], "cached": True}

        # In production, call Docker API to build
        image_digest = f"sha256:{hashlib.sha256(f'{project_id}:{commit_sha}'.encode()).hexdigest()}"

        self.build_cache[cache_key] = {
            **build_plan,
            "image_digest": image_digest,
            "status": "built",
            "built_at": datetime.now(timezone.utc).isoformat(),
        }

        return {"image_digest": image_digest, "cached": False}

    def _infer_dockerfile(self) -> str:
        """Infer a Dockerfile when none is declared."""
        return """FROM python:3.11-slim
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt 2>/dev/null || true
CMD ["python", "app.py"]"""


# =============================================================================
# Scoring Service
# =============================================================================

class ScoringService:
    """Service for computing verified severity and calibrated confidence."""

    SEVERITY_WEIGHTS = {"info": 1, "low": 2, "medium": 4, "high": 7, "critical": 10}

    IMPACT_WEIGHTS = {
        "data_read": 2,
        "data_written": 3,
        "command_executed": 4,
        "denial_of_service": 3,
    }

    def compute_verified_severity(
        self,
        cwe_base_severity: str,
        demonstrated_impact: Dict[str, bool],
        reachability_constraints: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Compute verified severity from CWE base, impact, and constraints."""
        base_score = self.SEVERITY_WEIGHTS.get(cwe_base_severity, 1)

        impact_score = 0
        for impact, weight in self.IMPACT_WEIGHTS.items():
            if demonstrated_impact.get(impact, False):
                impact_score += weight

        # Reachability constraints reduce score
        constraint_penalty = 0
        if reachability_constraints.get("authentication_required", False):
            constraint_penalty += 1
        if reachability_constraints.get("configuration_required", False):
            constraint_penalty += 1

        final_score = min(base_score + impact_score - constraint_penalty, 10)

        severity = self._score_to_severity(final_score)

        return {
            "verified_severity": severity,
            "score": final_score,
            "base_score": base_score,
            "impact_score": impact_score,
            "constraint_penalty": constraint_penalty,
            "explanation": f"CWE base: {base_score}, Impact: +{impact_score}, Constraints: -{constraint_penalty} = {final_score}",
        }

    def compute_calibrated_confidence(
        self,
        raw_confidence: int,
        calibration_data: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Compute calibrated confidence (isotonic regression or temperature scaling placeholder)."""
        if not calibration_data:
            return {
                "calibrated_confidence": raw_confidence,
                "raw_confidence": raw_confidence,
                "calibration_available": False,
                "method": "none",
            }

        # In production, apply isotonic regression or temperature scaling
        calibrated = min(max(raw_confidence, 0), 100)

        return {
            "calibrated_confidence": calibrated,
            "raw_confidence": raw_confidence,
            "calibration_available": True,
            "method": "isotonic_regression",
        }

    @staticmethod
    def _score_to_severity(score: float) -> str:
        if score >= 9.0:
            return "critical"
        elif score >= 7.0:
            return "high"
        elif score >= 5.0:
            return "medium"
        elif score >= 2.0:
            return "low"
        return "info"


# =============================================================================
# Proof Execution Service
# =============================================================================

class ProofExecutionService:
    """Service for executing proofs in sandboxes and capturing evidence."""

    def __init__(self, docker_client=None):
        self.docker = docker_client
        self.active_executions: Dict[str, Dict[str, Any]] = {}

    async def execute_proof(
        self,
        sandbox_id: str,
        payload: Dict[str, Any],
        mode: str = "verify",
    ) -> Dict[str, Any]:
        """Execute a proof in a sandbox and capture evidence."""
        execution_id = str(uuid4())
        started_at = datetime.now(timezone.utc)

        self.active_executions[execution_id] = {
            "id": execution_id,
            "sandbox_id": sandbox_id,
            "payload": payload,
            "mode": mode,
            "status": "running",
            "started_at": started_at.isoformat(),
        }

        # In production, use Docker API to execute in sandbox
        # For now, simulate
        result = "not_fired"
        transcript = f"Proof execution transcript for {execution_id}"

        completed_at = datetime.now(timezone.utc)

        self.active_executions[execution_id].update({
            "status": "completed",
            "result": result,
            "completed_at": completed_at.isoformat(),
            "transcript": transcript,
        })

        return {
            "execution_id": execution_id,
            "result": result,
            "transcript_ref": transcript,
            "execution_time_ms": (completed_at - started_at).total_seconds() * 1000,
            "sandbox_id": sandbox_id,
        }

    async def capture_evidence(
        self,
        execution_id: str,
        evidence_type: str,
        content: Any,
    ) -> Dict[str, Any]:
        """Capture evidence from an execution."""
        content_str = json.dumps(content, default=str)
        content_hash = hashlib.sha256(content_str.encode()).hexdigest()

        return {
            "execution_id": execution_id,
            "evidence_type": evidence_type,
            "content_hash": content_hash,
            "size_bytes": len(content_str),
            "captured_at": datetime.now(timezone.utc).isoformat(),
        }


# =============================================================================
# Reachability Service
# =============================================================================

class ReachabilityService:
    """Service for building call graphs and querying reachability."""

    def __init__(self):
        self.callgraphs: Dict[str, Dict[str, Any]] = {}

    async def build_callgraph(
        self,
        project_id: str,
        commit_sha: str,
        language: str,
    ) -> Dict[str, Any]:
        """Build a call graph for a project."""
        cache_key = f"{project_id}:{commit_sha}:{language}"

        if cache_key in self.callgraphs:
            return self.callgraphs[cache_key]

        callgraph = {
            "callgraph_ref": str(uuid4()),
            "project_id": project_id,
            "commit_sha": commit_sha,
            "language": language,
            "nodes": [],
            "edges": [],
            "entry_points": [],
            "built_at": datetime.now(timezone.utc).isoformat(),
        }

        self.callgraphs[cache_key] = callgraph
        return callgraph

    async def query_reachability(
        self,
        callgraph_ref: str,
        sink_file: str,
        sink_line: int,
    ) -> Dict[str, Any]:
        """Query reachability from entry points to a sink."""
        # Find the callgraph
        callgraph = None
        for cg in self.callgraphs.values():
            if cg["callgraph_ref"] == callgraph_ref:
                callgraph = cg
                break

        if not callgraph:
            return {"reachable": False, "entry_points": [], "paths": []}

        # In production, perform actual graph traversal
        return {"reachable": False, "entry_points": [], "paths": []}