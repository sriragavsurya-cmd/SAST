"""ProveIt-SAST sandbox-run-mcp - Docker Container Runtime MCP Server."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "backend")))

import json
import structlog
import uuid
from typing import Dict, Any, List, Optional
from mcp_servers.base import MCPServer

logger = structlog.get_logger("mcp.sandbox-run")

# In-memory registry of active sandboxes (production: use Docker API directly)
active_sandboxes: Dict[str, Dict[str, Any]] = {}


def create_sandbox_run_mcp() -> MCPServer:
    """Create and configure the sandbox-run-mcp server."""
    server = MCPServer(name="sandbox-run-mcp", port=8103)

    # Tool: start_sandbox
    async def start_sandbox_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        image_digest = params.get("image_digest")
        cpu_limit = params.get("cpu_limit", "1.0")
        memory_limit = params.get("memory_limit", "512m")
        timeout = params.get("timeout_seconds", 120)

        logger.info("start_sandbox", image_digest=image_digest, cpu_limit=cpu_limit, memory_limit=memory_limit)

        sandbox_id = str(uuid.uuid4())
        active_sandboxes[sandbox_id] = {
            "id": sandbox_id,
            "image_digest": image_digest,
            "status": "running",
            "cpu_limit": cpu_limit,
            "memory_limit": memory_limit,
            "timeout_seconds": timeout,
            "created_at": __import__("datetime").datetime.utcnow().isoformat(),
            "processes": [],
            "logs": [],
        }

        return {
            "sandbox_id": sandbox_id,
            "image_digest": image_digest,
            "status": "running",
            "message": "Sandbox started",
        }

    server.register_tool(
        name="start_sandbox",
        description="Start an isolated Docker sandbox from an image",
        input_schema={
            "type": "object",
            "properties": {
                "image_digest": {"type": "string", "description": "Docker image digest"},
                "cpu_limit": {"type": "string", "description": "CPU limit"},
                "memory_limit": {"type": "string", "description": "Memory limit"},
                "timeout_seconds": {"type": "integer", "description": "Execution timeout in seconds"},
            },
            "required": ["image_digest"],
        },
        handler=start_sandbox_handler,
    )

    # Tool: stop_sandbox
    async def stop_sandbox_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        sandbox_id = params.get("sandbox_id")

        logger.info("stop_sandbox", sandbox_id=sandbox_id)

        if sandbox_id in active_sandboxes:
            active_sandboxes[sandbox_id]["status"] = "stopped"
            # In production: destroy the container
            del active_sandboxes[sandbox_id]

        return {
            "sandbox_id": sandbox_id,
            "ack": True,
            "message": "Sandbox stopped and destroyed",
        }

    server.register_tool(
        name="stop_sandbox",
        description="Stop and destroy a sandbox container",
        input_schema={
            "type": "object",
            "properties": {
                "sandbox_id": {"type": "string", "description": "Sandbox ID"},
            },
            "required": ["sandbox_id"],
        },
        handler=stop_sandbox_handler,
    )

    # Tool: inspect_sandbox
    async def inspect_sandbox_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        sandbox_id = params.get("sandbox_id")

        logger.info("inspect_sandbox", sandbox_id=sandbox_id)

        if sandbox_id not in active_sandboxes:
            return {"sandbox_id": sandbox_id, "found": False}

        sb = active_sandboxes[sandbox_id]
        return {
            "sandbox_id": sandbox_id,
            "found": True,
            "status": sb["status"],
            "process_list": sb["processes"],
            "logs": sb["logs"],
            "image_digest": sb["image_digest"],
        }

    server.register_tool(
        name="inspect_sandbox",
        description="Inspect a running sandbox (processes, logs)",
        input_schema={
            "type": "object",
            "properties": {
                "sandbox_id": {"type": "string", "description": "Sandbox ID"},
            },
            "required": ["sandbox_id"],
        },
        handler=inspect_sandbox_handler,
    )

    return server


sandbox_run_mcp = create_sandbox_run_mcp()
app = sandbox_run_mcp.app