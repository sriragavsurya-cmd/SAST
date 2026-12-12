"""ProveIt-SAST Orchestrator - Finite State Machine for Alert Lifecycle."""

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
from typing import Dict, Any, Optional, List
from uuid import UUID
from datetime import datetime
import structlog
import uuid

from core.config import settings
from core.database import database
from core.logging import get_logger

logger = get_logger("orchestrator")

app = FastAPI(title="ProveIt-SAST Orchestrator", version="1.0.0")

# State transition rules: (from_state, action) -> to_state
STATE_TRANSITIONS = {
    ("new", "ingest"): "new",
    ("new", "hypothesize"): "hypothesizing",
    ("hypothesizing", "build"): "building",
    ("hypothesizing", "refute"): "refuted",  # unreachable -> refuted
    ("building", "prove"): "proving",
    ("proving", "refute"): "refuted",
    ("proving", "score"): "proven",
    ("proven", "report"): "proven",
    ("refuted", "report"): "refuted",
    ("unknown", "report"): "unknown",
}

VALID_STATES = {"new", "hypothesizing", "building", "proving", "proven", "refuted", "unknown"}


class StateTransitionRequest(BaseModel):
    alert_id: UUID
    action: str
    actor: str
    details: Optional[Dict[str, Any]] = None


class StateTransitionResponse(BaseModel):
    alert_id: UUID
    previous_state: str
    current_state: str
    success: bool
    message: str


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "orchestrator"}


@app.post("/transition", response_model=StateTransitionResponse)
async def transition_state(request: StateTransitionRequest):
    """Perform a deterministic state transition for an alert."""
    # Get current state from database
    query = "SELECT current_state FROM alerts WHERE id = :alert_id"
    row = await database.fetch_one(query=query, values={"alert_id": str(request.alert_id)})
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    previous_state = row["current_state"]
    action = request.action.lower()

    # Look up transition
    next_state = STATE_TRANSITIONS.get((previous_state, action))
    if next_state is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid transition: {previous_state} --{action}--> ?",
        )

    # Log the transition to audit_log
    audit_id = str(uuid.uuid4())
    audit_query = """
        INSERT INTO audit_log (id, actor, action, target_table, target_id, prev_hash, hash, details)
        VALUES (:id, :actor, :action, :target_table, :target_id, :prev_hash, :hash, :details)
    """
    import hashlib
    prev_hash = "genesis"
    hash_input = f"{audit_id}{request.actor}{action}{request.alert_id}{previous_hash := prev_hash}"
    new_hash = hashlib.sha256(hash_input.encode()).hexdigest()

    await database.execute(
        query=audit_query,
        values={
            "id": audit_id,
            "actor": request.actor,
            "action": f"state_transition:{action}",
            "target_table": "alerts",
            "target_id": str(request.alert_id),
            "prev_hash": prev_hash,
            "hash": new_hash,
            "details": {"from_state": previous_state, "to_state": next_state, **(request.details or {})},
        },
    )

    # Update the alert state
    update_query = """
        UPDATE alerts
        SET current_state = :current_state, previous_state = :previous_state,
            processing_timestamp = now(), assigned_agent = :actor, updated_at = now()
        WHERE id = :alert_id
    """
    await database.execute(
        query=update_query,
        values={
            "alert_id": str(request.alert_id),
            "current_state": next_state,
            "previous_state": previous_state,
            "actor": request.actor,
        },
    )

    logger.info(
        "state_transition",
        alert_id=str(request.alert_id),
        from_state=previous_state,
        to_state=next_state,
        actor=request.actor,
    )

    return StateTransitionResponse(
        alert_id=request.alert_id,
        previous_state=previous_state,
        current_state=next_state,
        success=True,
        message=f"Transitioned from {previous_state} to {next_state}",
    )


@app.get("/state/{alert_id}")
async def get_state(alert_id: UUID):
    """Get the current state of an alert."""
    query = "SELECT current_state, previous_state FROM alerts WHERE id = :alert_id"
    row = await database.fetch_one(query=query, values={"alert_id": str(alert_id)})
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return {"alert_id": str(alert_id), "current_state": row["current_state"], "previous_state": row["previous_state"]}


@app.get("/transitions")
async def list_valid_transitions():
    """List all valid state transitions."""
    return {
        "valid_states": list(VALID_STATES),
        "transitions": [
            {"from": k[0], "action": k[1], "to": v} for k, v in STATE_TRANSITIONS.items()
        ],
    }