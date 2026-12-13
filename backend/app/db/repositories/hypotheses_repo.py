"""ProveIt-SAST Hypothesis Repository - Database operations for reachability hypotheses."""

from typing import Dict, Any, List, Optional
from uuid import UUID
from app.database import database


class HypothesesRepository:
    """Repository for hypothesis CRUD operations."""

    async def create(self, hypothesis_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new hypothesis."""
        query = """
            INSERT INTO hypotheses (id, alert_id, project_id, entry_point, path,
                                    required_inputs, candidate_bypasses, sanitizer_analysis,
                                    authentication_requirements, reachability_status, confidence,
                                    created_at, updated_at)
            VALUES (:id, :alert_id, :project_id, :entry_point, :path,
                    :required_inputs, :candidate_bypasses, :sanitizer_analysis,
                    :authentication_requirements, :reachability_status, :confidence,
                    now(), now())
            RETURNING *
        """
        row = await database.fetch_one(query=query, values=hypothesis_data)
        return dict(row) if row else {}

    async def get_by_id(self, hypothesis_id: UUID) -> Optional[Dict[str, Any]]:
        """Get a hypothesis by ID."""
        query = "SELECT * FROM hypotheses WHERE id = :hypothesis_id"
        row = await database.fetch_one(query=query, values={"hypothesis_id": str(hypothesis_id)})
        return dict(row) if row else None

    async def get_by_alert(self, alert_id: UUID) -> Optional[Dict[str, Any]]:
        """Get hypothesis by alert ID."""
        query = "SELECT * FROM hypotheses WHERE alert_id = :alert_id"
        row = await database.fetch_one(query=query, values={"alert_id": str(alert_id)})
        return dict(row) if row else None

    async def update(self, hypothesis_id: UUID, update_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Update a hypothesis."""
        set_clauses = []
        values = {"hypothesis_id": str(hypothesis_id)}
        for field, value in update_data.items():
            if field not in ("id", "created_at"):
                set_clauses.append(f"{field} = :{field}")
                values[field] = value
        if not set_clauses:
            return await self.get_by_id(hypothesis_id)
        set_clauses.append("updated_at = now()")
        query = f"""
            UPDATE hypotheses
            SET {', '.join(set_clauses)}
            WHERE id = :hypothesis_id
            RETURNING *
        """
        row = await database.fetch_one(query=query, values=values)
        return dict(row) if row else None