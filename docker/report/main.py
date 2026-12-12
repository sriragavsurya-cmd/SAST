"""ProveIt-SAST report-mcp - CWE/CVSS Mapping and Evidence Bundle MCP Server."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "backend")))

import json
import structlog
import uuid
from typing import Dict, Any, List, Optional
from mcp_servers.base import MCPServer

logger = structlog.get_logger("mcp.report")

# CWE reference data (subset for demonstration)
CWE_DATA = {
    "CWE-79": {"name": "Cross-site Scripting", "base_severity": "high", "description": "Improper neutralization of input during web page generation", "remediation": "Encode untrusted data before rendering; use Content-Security-Policy headers"},
    "CWE-89": {"name": "SQL Injection", "base_severity": "critical", "description": "Improper neutralization of special elements used in SQL commands", "remediation": "Use parameterized queries/prepared statements; avoid dynamic SQL"},
    "CWE-78": {"name": "OS Command Injection", "base_severity": "critical", "description": "Improper neutralization of special elements used in OS commands", "remediation": "Avoid passing untrusted input to system shells; use allow-listed APIs"},
    "CWE-22": {"name": "Path Traversal", "base_severity": "high", "description": "Improper limitation of a pathname to a restricted directory", "remediation": "Validate and canonicalize file paths; use allow-listed directories"},
    "CWE-601": {"name": "Open Redirect", "base_severity": "medium", "description": "Redirects to untrusted URLs", "remediation": "Validate redirect targets against an allow-list"},
    "CWE-94": {"name": "Code Injection", "base_severity": "critical", "description": "Improper control of code generation", "remediation": "Avoid eval() and similar; use safe parsing APIs"},
}


def create_report_mcp() -> MCPServer:
    """Create and configure the report-mcp server."""
    server = MCPServer(name="report-mcp", port=8105)

    # Tool: map_cwe
    async def map_cwe_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        cwe_id = params.get("cwe_id", "")

        logger.info("map_cwe", cwe_id=cwe_id)

        cwe_info = CWE_DATA.get(cwe_id, {
            "name": "Unknown CWE",
            "base_severity": "medium",
            "description": "No reference data available for this CWE",
            "remediation": "Consult CWE reference documentation",
        })

        return {
            "cwe_id": cwe_id,
            "name": cwe_info["name"],
            "base_severity": cwe_info["base_severity"],
            "description": cwe_info["description"],
            "remediation_template": cwe_info["remediation"],
        }

    server.register_tool(
        name="map_cwe",
        description="Map a CWE ID to its description and remediation template",
        input_schema={
            "type": "object",
            "properties": {
                "cwe_id": {"type": "string", "description": "CWE identifier (e.g., CWE-89)"},
            },
            "required": ["cwe_id"],
        },
        handler=map_cwe_handler,
    )

    # Tool: score_cvss
    async def score_cvss_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        impact_vector = params.get("impact_vector", {})

        logger.info("score_cvss", impact_vector=impact_vector)

        # Deterministic CVSS-like scoring
        base_score = 0.0

        # Impact factors
        impact = impact_vector.get("impact", "none")
        if impact == "critical":
            base_score += 9.0
        elif impact == "high":
            base_score += 7.0
        elif impact == "medium":
            base_score += 5.0
        elif impact == "low":
            base_score += 2.0

        # Reachability
        reachable = impact_vector.get("reachable", False)
        if reachable:
            base_score += 1.0

        # Authentication required
        auth_required = impact_vector.get("authentication_required", True)
        if not auth_required:
            base_score += 1.0

        # Cap at 10
        base_score = min(base_score, 10.0)

        return {
            "cvss_score": round(base_score, 1),
            "severity": _score_to_severity(base_score),
            "impact_vector": impact_vector,
            "calculation_method": "deterministic",
        }

    server.register_tool(
        name="score_cvss",
        description="Calculate a deterministic CVSS-like score from an impact vector",
        input_schema={
            "type": "object",
            "properties": {
                "impact_vector": {"type": "object", "description": "Impact vector with impact, reachable, authentication_required fields"},
            },
            "required": ["impact_vector"],
        },
        handler=score_cvss_handler,
    )

    # Tool: assemble_evidence_bundle
    async def assemble_evidence_bundle_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        alert_id = params.get("alert_id")

        logger.info("assemble_evidence_bundle", alert_id=alert_id)

        # In production, query the database for all evidence tied to this alert
        bundle_id = str(uuid.uuid4())

        return {
            "bundle_id": bundle_id,
            "alert_id": alert_id,
            "evidence_refs": [],
            "evidence_count": 0,
            "message": "Evidence bundle assembled",
        }

    server.register_tool(
        name="assemble_evidence_bundle",
        description="Assemble all evidence references for a given alert",
        input_schema={
            "type": "object",
            "properties": {
                "alert_id": {"type": "string", "description": "Alert ID"},
            },
            "required": ["alert_id"],
        },
        handler=assemble_evidence_bundle_handler,
    )

    return server


def _score_to_severity(score: float) -> str:
    """Convert a numeric score to a severity label."""
    if score >= 9.0:
        return "critical"
    elif score >= 7.0:
        return "high"
    elif score >= 5.0:
        return "medium"
    elif score >= 2.0:
        return "low"
    return "info"


report_mcp = create_report_mcp()
app = report_mcp.app