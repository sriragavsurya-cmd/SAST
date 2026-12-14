"""ProveIt-SAST Evidence Routes."""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from typing import List, Optional
from uuid import UUID
import structlog

from app.database import database
from app import schemas
from app.auth import get_current_user, require_developer, require_security_engineer

logger = structlog.get_logger("evidence")

router = APIRouter()


@router.get("/", response_model=List[schemas.EvidenceResponse])
async def list_evidence(
    project_id: Optional[UUID] = Query(None),
    owner_type: Optional[str] = Query(None),
    owner_id: Optional[UUID] = Query(None),
    alert_id: Optional[UUID] = Query(None),
    kind: Optional[schemas.EvidenceKind] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """List evidence records."""
    conditions = []
    values = {"skip": skip, "limit": limit}
    if project_id:
        conditions.append("project_id = :project_id")
        values["project_id"] = str(project_id)
    if owner_type:
        conditions.append("owner_type = :owner_type")
        values["owner_type"] = owner_type
    effective_owner_id = owner_id or alert_id
    if effective_owner_id:
        conditions.append("owner_id = :owner_id")
        values["owner_id"] = str(effective_owner_id)
    if kind:
        conditions.append("kind = :kind")
        values["kind"] = kind
    where_clause = " AND ".join(conditions) if conditions else "1=1"
    query = f"""
        SELECT id, owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes, created_at
        FROM evidence
        WHERE {where_clause}
        ORDER BY created_at DESC
        LIMIT :limit OFFSET :skip
    """
    rows = await database.fetch_all(query=query, values=values)
    return [dict(row) for row in rows]


@router.get("/{evidence_id}", response_model=schemas.EvidenceResponse)
async def get_evidence(
    evidence_id: UUID,
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get evidence by ID."""
    query = """
        SELECT id, owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes, created_at
        FROM evidence WHERE id = :evidence_id
    """
    row = await database.fetch_one(query=query, values={"evidence_id": str(evidence_id)})
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")
    return dict(row)


@router.post("/", response_model=schemas.EvidenceResponse, status_code=status.HTTP_201_CREATED)
async def create_evidence(
    evidence: schemas.EvidenceCreate,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Create a new evidence record."""
    query = """
        INSERT INTO evidence (owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes)
        VALUES (:owner_type, :owner_id, :project_id, :kind, :storage_path, :content_hash, :size_bytes)
        RETURNING id, owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes, created_at
    """
    values = {
        "owner_type": evidence.owner_type,
        "owner_id": str(evidence.owner_id),
        "project_id": str(evidence.project_id),
        "kind": evidence.kind,
        "storage_path": evidence.storage_path,
        "content_hash": evidence.content_hash,
        "size_bytes": evidence.size_bytes,
    }
    row = await database.fetch_one(query=query, values=values)
    if not row:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to create evidence")
    return dict(row)