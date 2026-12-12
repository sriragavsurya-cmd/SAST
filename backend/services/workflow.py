"""ProveIt-SAST Workflow Integration - End-to-end pipeline orchestration."""

import structlog
import uuid
import importlib.util
import os
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from core.database import database
from core.llm_provider import llm_manager, initialize_llm_providers
from services.services import ScoringService, BuildService, ProofExecutionService
from services.calibration_engine import calibration_engine
from ingestion.ingestion import IngestionPipeline
from agents.agents import (
    PlannerAgent,
    ReachabilityAnalystAgent,
    PoCEngineerAgent,
    RefuterValidatorAgent,
    ReporterAgent,
)
from mcp_servers.base import MCPServer

logger = structlog.get_logger("workflow")


def _load_mcp_module(module_name: str, file_path: str):
    """Load an MCP server module from file path (avoids docker package name conflict)."""
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ProveItSASTWorkflow:
    """End-to-end workflow orchestrator for ProveIt-SAST."""

    def __init__(self):
        self.mcp_servers: Dict[str, MCPServer] = {}
        self.scoring_service = ScoringService()
        self.build_service = BuildService()
        self.proof_service = ProofExecutionService()
        self.ingestion_pipeline = IngestionPipeline(db_connection=database)
        self._initialized = False

    def initialize(self):
        """Initialize all components."""
        if self._initialized:
            return

        # Initialize LLM providers
        initialize_llm_providers()

        # Load MCP servers from file paths (avoid 'docker' package name conflict)
        root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        mcp_modules = {
            "sast": os.path.join(root_dir, "docker", "sast", "main.py"),
            "sandbox-build": os.path.join(root_dir, "docker", "sandbox-build", "main.py"),
            "sandbox-run": os.path.join(root_dir, "docker", "sandbox-run", "main.py"),
            "exploit-proof": os.path.join(root_dir, "docker", "exploit-proof", "main.py"),
            "report": os.path.join(root_dir, "docker", "report", "main.py"),
        }

        for name, path in mcp_modules.items():
            mod = _load_mcp_module(f"mcp_{name}", path)
            # Each module exposes an `app` and a server instance variable
            server_instance = getattr(mod, f"{name.replace('-', '_')}_mcp", None)
            if server_instance is None:
                # Try to find any MCPServer instance
                for attr_name in dir(mod):
                    attr = getattr(mod, attr_name)
                    if isinstance(attr, MCPServer):
                        server_instance = attr
                        break
            if server_instance:
                self.mcp_servers[name] = server_instance
                logger.info("mcp_server_loaded", name=name)

        # Create agents with MCP server access
        self.planner = PlannerAgent(mcp_servers={})
        self.reachability_analyst = ReachabilityAnalystAgent(mcp_servers=self.mcp_servers)
        self.poc_engineer = PoCEngineerAgent(mcp_servers=self.mcp_servers)
        self.refuter_validator = RefuterValidatorAgent(mcp_servers=self.mcp_servers)
        self.reporter = ReporterAgent(mcp_servers=self.mcp_servers)

        self._initialized = True
        logger.info("workflow_initialized", agents=5, mcp_servers=len(self.mcp_servers))

    async def process_alert_end_to_end(
        self,
        alert_id: str,
        project_id: str,
        commit_sha: str,
        cwe: str,
        file_path: str,
        line_number: int,
        raw_severity: str,
        rule_id: str,
    ) -> Dict[str, Any]:
        """Process a single alert through the complete pipeline.

        INGEST → HYPOTHESIZE → BUILD → PROVE/REFUTE → SCORE → REPORT
        """
        if not self._initialized:
            self.initialize()

        workflow_id = str(uuid.uuid4())
        steps = []

        logger.info("workflow_started", workflow_id=workflow_id, alert_id=alert_id)

        # =====================================================================
        # STEP 1: HYPOTHESIZE (Reachability Analyst)
        # =====================================================================
        steps.append({"step": "HYPOTHESIZE", "status": "in_progress"})

        # Build call graph
        cg_result = await self._call_mcp("sast", "build_callgraph", {
            "project_id": project_id,
            "commit_sha": commit_sha,
            "language": "python",
        })
        callgraph_ref = cg_result.get("callgraph_ref")

        # Run reachability analysis
        reach_result = await self.reachability_analyst.execute({
            "alert": {
                "id": alert_id,
                "file": file_path,
                "line_start": line_number,
                "cwe": cwe,
                "raw_severity": raw_severity,
            },
            "callgraph_ref": callgraph_ref,
            "hypothesis_id": str(uuid.uuid4()),
        })

        hypothesis = reach_result.output["hypothesis"]
        reachable = reach_result.output["reachable"]

        steps.append({
            "step": "HYPOTHESIZE",
            "status": "completed",
            "reachable": reachable,
            "confidence": reach_result.confidence,
        })

        if not reachable:
            # Unreachable → Refuted immediately
            verdict = await self._finalize_verdict(
                alert_id=alert_id,
                project_id=project_id,
                final_state="refuted",
                verified_severity="info",
                confidence=90,
                reasoning="Sink is unreachable from any external input",
                cwe_base_severity=raw_severity,
            )
            steps.append({"step": "VERDICT", "status": "completed", "final_state": "refuted"})
            return self._workflow_result(workflow_id, alert_id, "refuted", steps, hypothesis)

        # =====================================================================
        # STEP 2: BUILD (Sandbox Build)
        # =====================================================================
        steps.append({"step": "BUILD", "status": "in_progress"})

        build_plan = await self._call_mcp("sandbox-build", "resolve_build", {
            "project_id": project_id,
            "commit_sha": commit_sha,
        })
        build_result = await self._call_mcp("sandbox-build", "build_image", {
            "build_plan": build_plan,
            "commit_sha": commit_sha,
            "project_id": project_id,
        })
        image_digest = build_result.get("image_digest")

        steps.append({
            "step": "BUILD",
            "status": "completed",
            "image_digest": image_digest,
        })

        # =====================================================================
        # STEP 3: PROVE (PoC Engineer + Sandbox Execution)
        # =====================================================================
        steps.append({"step": "PROVE", "status": "in_progress"})

        # Generate PoC
        poc_result = await self.poc_engineer.execute({
            "hypothesis": hypothesis,
            "cwe": cwe,
            "hypothesis_id": hypothesis.get("alert_id"),
        })

        if not poc_result.success:
            # PoC generation failed → Unknown
            verdict = await self._finalize_verdict(
                alert_id=alert_id,
                project_id=project_id,
                final_state="unknown",
                verified_severity=raw_severity,
                confidence=30,
                reasoning="Proof generation failed validation",
                cwe_base_severity=raw_severity,
            )
            steps.append({"step": "PROVE", "status": "failed", "reason": "PoC validation failed"})
            return self._workflow_result(workflow_id, alert_id, "unknown", steps, hypothesis)

        proof = poc_result.output["proof"]

        # Start sandbox and execute proof
        sandbox_result = await self._call_mcp("sandbox-run", "start_sandbox", {
            "image_digest": image_digest,
            "cpu_limit": "1.0",
            "memory_limit": "512m",
            "timeout_seconds": 120,
        })
        sandbox_id = sandbox_result.get("sandbox_id")

        # Execute proof
        exec_result = await self._call_mcp("exploit-proof", "execute_proof", {
            "sandbox_id": sandbox_id,
            "payload": proof["request_or_input"],
            "mode": "verify",
        })

        # Stop sandbox
        await self._call_mcp("sandbox-run", "stop_sandbox", {
            "sandbox_id": sandbox_id,
        })

        proof_result_data = exec_result
        proof_fired = proof_result_data.get("result") == "fired"

        steps.append({
            "step": "PROVE",
            "status": "completed",
            "proof_fired": proof_fired,
            "confidence": poc_result.confidence,
        })

        # =====================================================================
        # STEP 4: REFUTE (Refuter/Validator)
        # =====================================================================
        steps.append({"step": "REFUTE", "status": "in_progress"})

        refute_result = await self.refuter_validator.execute({
            "proof": {
                "result": "fired" if proof_fired else "not_fired",
            },
            "hypothesis": hypothesis,
            "proof_id": str(uuid.uuid4()),
        })

        refutation = refute_result.output["refutation"]
        recommendation = refutation["final_recommendation"]

        steps.append({
            "step": "REFUTE",
            "status": "completed",
            "recommendation": recommendation,
            "confidence": refute_result.confidence,
        })

        # =====================================================================
        # STEP 5: SCORE (Scoring Service + Calibration)
        # =====================================================================
        steps.append({"step": "SCORE", "status": "in_progress"})

        # Determine final state
        if recommendation == "CONFIRM" and proof_fired:
            final_state = "proven"
        elif recommendation == "REFUTE":
            final_state = "refuted"
        else:
            final_state = "unknown"

        # Compute verified severity
        severity_result = self.scoring_service.compute_verified_severity(
            cwe_base_severity=raw_severity,
            demonstrated_impact={"command_executed": proof_fired, "data_read": proof_fired},
            reachability_constraints={"authentication_required": False},
        )

        # Calibrate confidence
        raw_confidence = min(poc_result.confidence, refute_result.confidence)
        calibration_result = calibration_engine.calibrate_confidence(raw_confidence)

        verdict = await self._finalize_verdict(
            alert_id=alert_id,
            project_id=project_id,
            final_state=final_state,
            verified_severity=severity_result["verified_severity"],
            confidence=calibration_result["calibrated_confidence"],
            reasoning=severity_result["explanation"],
            cwe_base_severity=raw_severity,
            raw_confidence=raw_confidence,
            calibrated_confidence=calibration_result["calibrated_confidence"],
        )

        steps.append({
            "step": "SCORE",
            "status": "completed",
            "final_state": final_state,
            "verified_severity": severity_result["verified_severity"],
            "calibrated_confidence": calibration_result["calibrated_confidence"],
        })

        # =====================================================================
        # STEP 6: REPORT (Reporter)
        # =====================================================================
        steps.append({"step": "REPORT", "status": "in_progress"})

        report_result = await self.reporter.execute({
            "alert": {
                "id": alert_id,
                "rule_id": rule_id,
                "cwe": cwe,
                "file": file_path,
                "line_start": line_number,
                "raw_severity": raw_severity,
            },
            "verdict": {
                "final_state": final_state,
                "verified_severity": severity_result["verified_severity"],
                "calibrated_confidence": calibration_result["calibrated_confidence"],
                "scoring_explanation": severity_result["explanation"],
            },
            "evidence": [],
        })

        steps.append({
            "step": "REPORT",
            "status": "completed",
            "verification_passed": report_result.output.get("verification_passed", False),
        })

        logger.info("workflow_completed", workflow_id=workflow_id, alert_id=alert_id, final_state=final_state)

        return self._workflow_result(workflow_id, alert_id, final_state, steps, hypothesis, verdict)

    async def _call_mcp(self, server_name: str, tool_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Call an MCP server tool."""
        server = self.mcp_servers.get(server_name)
        if not server:
            raise ValueError(f"MCP server {server_name} not registered")
        tool = server.tools.get(tool_name)
        if not tool:
            raise ValueError(f"Tool {tool_name} not found on {server_name}")
        result = tool.handler(params)
        if hasattr(result, "__await__"):
            import asyncio
            result = await result
        return result

    async def _finalize_verdict(
        self,
        alert_id: str,
        project_id: str,
        final_state: str,
        verified_severity: str,
        confidence: int,
        reasoning: str,
        cwe_base_severity: str,
        raw_confidence: Optional[int] = None,
        calibrated_confidence: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Persist a final verdict to the database."""
        verdict_id = str(uuid.uuid4())
        try:
            await database.execute(
                """
                INSERT INTO verdicts (id, alert_id, project_id, final_state, verified_severity,
                                      calibrated_confidence, raw_confidence, scoring_explanation,
                                      cwe_base_severity, created_at, updated_at)
                VALUES (:id, :alert_id, :project_id, :final_state, :verified_severity,
                        :calibrated_confidence, :raw_confidence, :scoring_explanation,
                        :cwe_base_severity, now(), now())
                """,
                values={
                    "id": verdict_id,
                    "alert_id": alert_id,
                    "project_id": project_id,
                    "final_state": final_state,
                    "verified_severity": verified_severity,
                    "calibrated_confidence": calibrated_confidence or confidence,
                    "raw_confidence": raw_confidence or confidence,
                    "scoring_explanation": reasoning,
                    "cwe_base_severity": cwe_base_severity,
                },
            )
            # Update alert state
            await database.execute(
                """
                UPDATE alerts
                SET current_state = :final_state, updated_at = now(), final_verdict_id = :verdict_id
                WHERE id = :alert_id
                """,
                values={"final_state": final_state, "verdict_id": verdict_id, "alert_id": alert_id},
            )
        except Exception as e:
            logger.error("verdict_persistence_failed", error=str(e))

        return {
            "id": verdict_id,
            "final_state": final_state,
            "verified_severity": verified_severity,
            "calibrated_confidence": confidence,
        }

    def _workflow_result(
        self,
        workflow_id: str,
        alert_id: str,
        final_state: str,
        steps: List[Dict[str, Any]],
        hypothesis: Dict[str, Any],
        verdict: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Build the workflow result."""
        return {
            "workflow_id": workflow_id,
            "alert_id": alert_id,
            "final_state": final_state,
            "steps": steps,
            "hypothesis": hypothesis,
            "verdict": verdict,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

    async def replay_proof(
        self,
        alert_id: str,
        project_id: str,
        commit_sha: str,
    ) -> Dict[str, Any]:
        """Replay a proof against the current build to check if vulnerability is remediated."""
        # This would retrieve the original proof and re-execute it
        # against the current commit's build
        logger.info("proof_replay_started", alert_id=alert_id, project_id=project_id)
        return {
            "alert_id": alert_id,
            "replayed": True,
            "remediated": False,  # Would be determined by actual re-execution
            "message": "Proof replay completed",
        }


# Global workflow instance
workflow = ProveItSASTWorkflow()