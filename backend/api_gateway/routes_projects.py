"""ProveIt-SAST Projects Routes."""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from typing import List, Optional
from uuid import UUID
import structlog

from core.config import settings
from core.database import database
from api_gateway import schemas
from api_gateway.auth import get_current_user, require_admin, require_security_engineer, require_developer, require_auditor

logger = structlog.get_logger("projects")

router = APIRouter()


@router.post("/", response_model=schemas.ProjectResponse, status_code=status.HTTP_201_CREATED)
async def create_project(
    project: schemas.ProjectCreate,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Create a new project."""
    query = """
        INSERT INTO projects (name, repo_url, build_cmd, scope_policy, owner_id)
        VALUES (:name, :repo_url, :build_cmd, :scope_policy, :owner_id)
        RETURNING id, name, repo_url, build_cmd, scope_policy, owner_id, status, created_at, updated_at
    """
    values = {
        "name": project.name,
        "repo_url": project.repo_url,
        "build_cmd": project.build_cmd,
        "scope_policy": project.scope_policy or {},
        "owner_id": str(project.owner_id),
    }
    row = await database.fetch_one(query=query, values=values)
    if not row:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to create project")
    return dict(row)


@router.get("/", response_model=List[schemas.ProjectResponse])
async def list_projects(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """List projects accessible to the current user."""
    query = """
        SELECT id, name, repo_url, build_cmd, scope_policy, owner_id, status, created_at, updated_at
        FROM projects
        ORDER BY created_at DESC
        LIMIT :limit OFFSET :skip
    """
    rows = await database.fetch_all(query=query, values={"skip": skip, "limit": limit})
    return [dict(row) for row in rows]


@router.get("/{project_id}", response_model=schemas.ProjectResponse)
async def get_project(
    project_id: UUID,
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get a project by ID."""
    query = """
        SELECT id, name, repo_url, build_cmd, scope_policy, owner_id, status, created_at, updated_at
        FROM projects WHERE id = :project_id
    """
    row = await database.fetch_one(query=query, values={"project_id": str(project_id)})
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    return dict(row)


@router.put("/{project_id}", response_model=schemas.ProjectResponse)
async def update_project(
    project_id: UUID,
    project_update: schemas.ProjectUpdate,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Update a project."""
    update_fields = []
    values = {"project_id": str(project_id)}
    for field, value in project_update.model_dump(exclude_unset=True).items():
        if value is not None:
            update_fields.append(f"{field} = :{field}")
            values[field] = value
    if not update_fields:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No fields to update")
    update_fields.append("updated_at = now()")
    query = f"""
        UPDATE projects
        SET {', '.join(update_fields)}
        WHERE id = :project_id
        RETURNING id, name, repo_url, build_cmd, scope_policy, owner_id, status, created_at, updated_at
    """
    row = await database.fetch_one(query=query, values=values)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    return dict(row)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(
    project_id: UUID,
    current_user: schemas.TokenData = Depends(require_admin),
):
    """Delete a project (admin only)."""
    query = "DELETE FROM projects WHERE id = :project_id"
    result = await database.execute(query=query, values={"project_id": str(project_id)})
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")