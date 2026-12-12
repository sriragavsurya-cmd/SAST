"""ProveIt-SAST Orchestrator Routes."""

from fastapi import APIRouter, Depends, HTTPException, status
from typing import List, Optional, Dict, Any
from uuid import UUID
import structlog

from core.database import database
from api_gateway import schemas
from api_gateway.auth import get_current_user, require_security_engineer
from services.workflow import workflow

logger = structlog.get_logger("orchestrator")

router = APIRouter()


@router.post("/process", response_model=schemas.OrchestrationResponse)
async def process_alert(
    request: schemas.OrchestrationRequest,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Trigger orchestration processing for an alert."""
    # Get current alert state
    query = "SELECT current_state FROM alerts WHERE id = :alert_id"
    row = await database.fetch_one(query=query, values={"alert_id": str(request.alert_id)})
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    previous_state = schemas.AlertState(row["current_state"])

    # Determine next state based on action
    action_to_state = {
        schemas.AgentAction.INGEST: schemas.AlertState.NEW,
        schemas.AgentAction.HYPOTHESIZE: schemas.AlertState.HYPOTHESIZING,
        schemas.AgentAction.BUILD: schemas.AlertState.BUILDING,
        schemas.AgentAction.PROVE: schemas.AlertState.PROVING,
        schemas.AgentAction.REFUTE: schemas.AlertState.REFUTED,
        schemas.AgentAction.SCORE: schemas.AlertState.PROVEN,
        schemas.AgentAction.REPORT: schemas.AlertState.PROVEN,
    }

    next_state = action_to_state.get(request.action, previous_state)

    # Update alert state
    update_query = """
        UPDATE alerts
        SET current_state = :current_state, previous_state = :previous_state,
            processing_timestamp = now(), assigned_agent = :actor, updated_at = now()
        WHERE id = :alert_id
        RETURNING id
    """
    await database.execute(
        query=update_query,
        values={
            "alert_id": str(request.alert_id),
            "current_state": next_state,
            "previous_state": previous_state,
            "actor": current_user.username or "system",
        },
    )

    return schemas.OrchestrationResponse(
        alert_id=request.alert_id,
        previous_state=previous_state,
        current_state=next_state,
        success=True,
        message=f"Alert transitioned from {previous_state} to {next_state}",
        evidence_ids=[],
    )


@router.post("/workflow/process-alert")
async def process_alert_full_workflow(
    request: Dict[str, Any],
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Run the complete end-to-end workflow for an alert."""
    result = await workflow.process_alert_end_to_end(
        alert_id=request.get("alert_id"),
        project_id=request.get("project_id"),
        commit_sha=request.get("commit_sha"),
        cwe=request.get("cwe", "unknown"),
        file_path=request.get("file_path", ""),
        line_number=request.get("line_number", 0),
        raw_severity=request.get("raw_severity", "medium"),
        rule_id=request.get("rule_id", "unknown"),
    )
    return result


@router.post("/workflow/replay-proof")
async def replay_proof(
    request: Dict[str, Any],
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Replay a proof against the current build to check remediation."""
    result = await workflow.replay_proof(
        alert_id=request.get("alert_id"),
        project_id=request.get("project_id"),
        commit_sha=request.get("commit_sha", ""),
    )
    return result


@router.get("/state/{alert_id}")
async def get_alert_state(
    alert_id: UUID,
    current_user: schemas.TokenData = Depends(get_current_user),
):
    """Get the current processing state of an alert."""
    query = "SELECT current_state, previous_state FROM alerts WHERE id = :alert_id"
    row = await database.fetch_one(query=query, values={"alert_id": str(alert_id)})
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return {"alert_id": str(alert_id), "current_state": row["current_state"], "previous_state": row["previous_state"]}


@router.get("/transitions")
async def list_valid_transitions():
    """List all valid state transitions."""
    from orchestrator.main import STATE_TRANSITIONS, VALID_STATES
    return {
        "valid_states": list(VALID_STATES),
        "transitions": [
            {"from": k[0], "action": k[1], "to": v} for k, v in STATE_TRANSITIONS.items()
        ],
    }