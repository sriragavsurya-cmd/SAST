"""ProveIt-SAST Reports Routes."""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from typing import List, Optional
from uuid import UUID
import structlog

from core.database import database
from api_gateway import schemas
from api_gateway.auth import get_current_user, require_developer, require_security_engineer

logger = structlog.get_logger("reports")

router = APIRouter()


@router.get("/", response_model=List[schemas.ReportResponse])
async def list_reports(
    project_id: Optional[UUID] = Query(None),
    alert_id: Optional[UUID] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """List reports."""
    conditions = []
    values = {"skip": skip, "limit": limit}
    if project_id:
        conditions.append("project_id = :project_id")
        values["project_id"] = str(project_id)
    if alert_id:
        conditions.append("alert_id = :alert_id")
        values["alert_id"] = str(alert_id)
    where_clause = " AND ".join(conditions) if conditions else "1=1"
    query = f"""
        SELECT id, project_id, alert_id, markdown_body, executive_summary, generated_at,
               verification_passed, evidence_references
        FROM reports
        WHERE {where_clause}
        ORDER BY generated_at DESC
        LIMIT :limit OFFSET :skip
    """
    rows = await database.fetch_all(query=query, values=values)
    return [dict(row) for row in rows]


@router.get("/{report_id}", response_model=schemas.ReportResponse)
async def get_report(
    report_id: UUID,
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get a report by ID."""
    query = """
        SELECT id, project_id, alert_id, markdown_body, executive_summary, generated_at,
               verification_passed, evidence_references
        FROM reports WHERE id = :report_id
    """
    row = await database.fetch_one(query=query, values={"report_id": str(report_id)})
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return dict(row)


@router.post("/", response_model=schemas.ReportResponse, status_code=status.HTTP_201_CREATED)
async def create_report(
    report: schemas.ReportCreate,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Create a new report."""
    query = """
        INSERT INTO reports (project_id, alert_id, markdown_body, executive_summary,
                             verification_passed, evidence_references)
        VALUES (:project_id, :alert_id, :markdown_body, :executive_summary,
                :verification_passed, :evidence_references)
        RETURNING id, project_id, alert_id, markdown_body, executive_summary, generated_at,
               verification_passed, evidence_references
    """
    values = {
        "project_id": str(report.project_id),
        "alert_id": str(report.alert_id) if report.alert_id else None,
        "markdown_body": report.markdown_body,
        "executive_summary": report.executive_summary,
        "verification_passed": report.verification_passed,
        "evidence_references": [str(r) for r in (report.evidence_references or [])],
    }
    row = await database.fetch_one(query=query, values=values)
    if not row:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to create report")
    return dict(row)