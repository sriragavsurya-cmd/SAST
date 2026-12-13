"""ProveIt-SAST Alert Repository - Database operations for alerts."""

from typing import Dict, Any, List, Optional
from uuid import UUID
from app.database import database


class AlertsRepository:
    """Repository for alert CRUD operations."""

    async def create(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new alert."""
        query = """
            INSERT INTO alerts (id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end,
                                raw_severity, message, data_flow_steps, dedup_group_id, current_state,
                                created_at, updated_at)
            VALUES (:id, :scan_run_id, :project_id, :rule_id, :cwe, :file, :line_start, :line_end,
                    :raw_severity, :message, :data_flow_steps, :dedup_group_id, 'new', now(), now())
            RETURNING *
        """
        row = await database.fetch_one(query=query, values=alert_data)
        return dict(row) if row else {}

    async def get_by_id(self, alert_id: UUID) -> Optional[Dict[str, Any]]:
        """Get an alert by ID."""
        query = "SELECT * FROM alerts WHERE id = :alert_id"
        row = await database.fetch_one(query=query, values={"alert_id": str(alert_id)})
        return dict(row) if row else None

    async def list_by_project(
        self,
        project_id: UUID,
        state: Optional[str] = None,
        cwe: Optional[str] = None,
        skip: int = 0,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List alerts for a project with optional filtering."""
        conditions = ["project_id = :project_id"]
        values = {"project_id": str(project_id), "skip": skip, "limit": limit}
        if state:
            conditions.append("current_state = :state")
            values["state"] = state
        if cwe:
            conditions.append("cwe = :cwe")
            values["cwe"] = cwe
        where_clause = " AND ".join(conditions)
        query = f"""
            SELECT * FROM alerts
            WHERE {where_clause}
            ORDER BY created_at DESC
            LIMIT :limit OFFSET :skip
        """
        rows = await database.fetch_all(query=query, values=values)
        return [dict(row) for row in rows]

    async def update_state(
        self,
        alert_id: UUID,
        current_state: str,
        previous_state: Optional[str] = None,
        assigned_agent: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Update an alert's processing state."""
        query = """
            UPDATE alerts
            SET current_state = :current_state, previous_state = :previous_state,
                assigned_agent = :assigned_agent, updated_at = now()
            WHERE id = :alert_id
            RETURNING *
        """
        row = await database.fetch_one(
            query=query,
            values={
                "alert_id": str(alert_id),
                "current_state": current_state,
                "previous_state": previous_state,
                "assigned_agent": assigned_agent,
            },
        )
        return dict(row) if row else None