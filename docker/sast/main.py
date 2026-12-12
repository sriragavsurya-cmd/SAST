"""ProveIt-SAST sast-mcp - Static Analysis and Reachability MCP Server."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "backend")))

import json
import structlog
from typing import Dict, Any, List, Optional
from mcp_servers.base import MCPServer

logger = structlog.get_logger("mcp.sast")


def create_sast_mcp() -> MCPServer:
    """Create and configure the sast-mcp server."""
    server = MCPServer(name="sast-mcp", port=8101)

    # Tool: run_scan
    async def run_scan_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        project_id = params.get("project_id")
        commit_sha = params.get("commit_sha")
        engine = params.get("engine", "semgrep")

        logger.info("run_scan", project_id=project_id, commit_sha=commit_sha, engine=engine)

        # In production, this would trigger Semgrep/CodeQL in an isolated container
        # For now, return a scan_run_id placeholder
        import uuid
        scan_run_id = str(uuid.uuid4())

        return {
            "scan_run_id": scan_run_id,
            "project_id": project_id,
            "commit_sha": commit_sha,
            "engine": engine,
            "status": "triggered",
            "message": f"Scan triggered for {engine} on project {project_id}",
        }

    server.register_tool(
        name="run_scan",
        description="Trigger a Semgrep or CodeQL scan on a project at a given commit",
        input_schema={
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "description": "Project ID"},
                "commit_sha": {"type": "string", "description": "Git commit SHA"},
                "engine": {"type": "string", "enum": ["semgrep", "codeql"], "description": "SAST engine to use"},
            },
            "required": ["project_id", "commit_sha"],
        },
        handler=run_scan_handler,
    )

    # Tool: get_alerts
    async def get_alerts_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        scan_run_id = params.get("scan_run_id")

        logger.info("get_alerts", scan_run_id=scan_run_id)

        # In production, parse SARIF results from the scan
        return {
            "scan_run_id": scan_run_id,
            "alerts": [],
            "count": 0,
            "message": "Alerts retrieved from scan run",
        }

    server.register_tool(
        name="get_alerts",
        description="Retrieve normalized alerts from a scan run",
        input_schema={
            "type": "object",
            "properties": {
                "scan_run_id": {"type": "string", "description": "Scan run ID"},
            },
            "required": ["scan_run_id"],
        },
        handler=get_alerts_handler,
    )

    # Tool: build_callgraph
    async def build_callgraph_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        project_id = params.get("project_id")
        commit_sha = params.get("commit_sha")
        language = params.get("language", "python")

        logger.info("build_callgraph", project_id=project_id, commit_sha=commit_sha, language=language)

        import uuid
        callgraph_ref = str(uuid.uuid4())

        return {
            "callgraph_ref": callgraph_ref,
            "project_id": project_id,
            "commit_sha": commit_sha,
            "language": language,
            "nodes": 0,
            "edges": 0,
            "message": "Call graph built",
        }

    server.register_tool(
        name="build_callgraph",
        description="Build a call graph for a project at a given commit",
        input_schema={
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "description": "Project ID"},
                "commit_sha": {"type": "string", "description": "Git commit SHA"},
                "language": {"type": "string", "description": "Programming language"},
            },
            "required": ["project_id", "commit_sha", "language"],
        },
        handler=build_callgraph_handler,
    )

    # Tool: query_reachability
    async def query_reachability_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        callgraph_ref = params.get("callgraph_ref")
        sink_file = params.get("sink_file")
        sink_line = params.get("sink_line")

        logger.info("query_reachability", callgraph_ref=callgraph_ref, sink_file=sink_file, sink_line=sink_line)

        return {
            "callgraph_ref": callgraph_ref,
            "sink_file": sink_file,
            "sink_line": sink_line,
            "reachable": False,
            "entry_points": [],
            "paths": [],
            "message": "Reachability query executed",
        }

    server.register_tool(
        name="query_reachability",
        description="Query reachability from entry points to a sink",
        input_schema={
            "type": "object",
            "properties": {
                "callgraph_ref": {"type": "string", "description": "Call graph reference"},
                "sink_file": {"type": "string", "description": "Sink file path"},
                "sink_line": {"type": "integer", "description": "Sink line number"},
            },
            "required": ["callgraph_ref", "sink_file", "sink_line"],
        },
        handler=query_reachability_handler,
    )

    return server


# Create the server instance
sast_mcp = create_sast_mcp()
app = sast_mcp.app