"""ProveIt-SAST Alert Routes."""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from typing import List, Optional
from uuid import UUID
import structlog

from core.database import database
from api_gateway import schemas
from api_gateway.auth import get_current_user, require_security_engineer, require_developer, require_auditor

logger = structlog.get_logger("alerts")

router = APIRouter()


@router.get("/", response_model=List[schemas.AlertResponse])
async def list_alerts(
    project_id: Optional[UUID] = Query(None),
    state: Optional[schemas.AlertState] = Query(None),
    cwe: Optional[str] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """List alerts with optional filtering."""
    conditions = []
    values = {"skip": skip, "limit": limit}
    if project_id:
        conditions.append("project_id = :project_id")
        values["project_id"] = str(project_id)
    if state:
        conditions.append("current_state = :state")
        values["state"] = state
    if cwe:
        conditions.append("cwe = :cwe")
        values["cwe"] = cwe
    where_clause = " AND ".join(conditions) if conditions else "1=1"
    query = f"""
        SELECT id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end, raw_severity,
               message, data_flow_steps, dedup_group_id, current_state, previous_state, assigned_agent,
               processing_budget, error_info, final_verdict_id, processing_timestamp, created_at, updated_at
        FROM alerts
        WHERE {where_clause}
        ORDER BY created_at DESC
        LIMIT :limit OFFSET :skip
    """
    rows = await database.fetch_all(query=query, values=values)
    return [dict(row) for row in rows]


@router.get("/{alert_id}", response_model=schemas.AlertResponse)
async def get_alert(
    alert_id: UUID,
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get an alert by ID."""
    query = """
        SELECT id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end, raw_severity,
               message, data_flow_steps, dedup_group_id, current_state, previous_state, assigned_agent,
               processing_budget, error_info, final_verdict_id, processing_timestamp, created_at, updated_at
        FROM alerts WHERE id = :alert_id
    """
    row = await database.fetch_one(query=query, values={"alert_id": str(alert_id)})
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return dict(row)


@router.put("/{alert_id}", response_model=schemas.AlertResponse)
async def update_alert(
    alert_id: UUID,
    alert_update: schemas.AlertUpdate,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Update an alert's state."""
    update_fields = []
    values = {"alert_id": str(alert_id)}
    for field, value in alert_update.model_dump(exclude_unset=True).items():
        if value is not None:
            update_fields.append(f"{field} = :{field}")
            values[field] = value
    if not update_fields:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No fields to update")
    update_fields.append("updated_at = now()")
    query = f"""
        UPDATE alerts
        SET {', '.join(update_fields)}
        WHERE id = :alert_id
        RETURNING id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end, raw_severity,
               message, data_flow_steps, dedup_group_id, current_state, previous_state, assigned_agent,
               processing_budget, error_info, final_verdict_id, processing_timestamp, created_at, updated_at
    """
    row = await database.fetch_one(query=query, values=values)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return dict(row)