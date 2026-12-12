"""ProveIt-SAST MCP Routes."""

from fastapi import APIRouter, Depends, HTTPException, status
from typing import Dict, Any, List, Optional
from uuid import UUID
import structlog
import httpx

from core.config import settings
from api_gateway.auth import get_current_user, require_security_engineer

logger = structlog.get_logger("mcp")

router = APIRouter()

MCP_SERVERS = {
    "sast": settings.sast_mcp_url,
    "sandbox-build": settings.sandbox_build_mcp_url,
    "sandbox-run": settings.sandbox_run_mcp_url,
    "exploit-proof": settings.exploit_proof_mcp_url,
    "report": settings.report_mcp_url,
}


@router.get("/servers")
async def list_mcp_servers(
    current_user: str = Depends(get_current_user),
):
    """List available MCP servers and their status."""
    servers = []
    for name, url in MCP_SERVERS.items():
        servers.append({"name": name, "url": url, "status": "unknown"})
    return servers


@router.get("/servers/{server_name}/health")
async def mcp_server_health(
    server_name: str,
    current_user: str = Depends(get_current_user),
):
    """Check health of an MCP server."""
    if server_name not in MCP_SERVERS:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="MCP server not found")
    url = MCP_SERVERS[server_name]
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{url}/health")
            return {"server": server_name, "url": url, "status": resp.status_code == 200, "response": resp.json() if resp.status_code == 200 else None}
    except Exception as e:
        return {"server": server_name, "url": url, "status": False, "error": str(e)}


@router.post("/servers/{server_name}/call")
async def call_mcp_tool(
    server_name: str,
    tool_name: str,
    parameters: Dict[str, Any],
    current_user: str = Depends(require_security_engineer),
):
    """Call a tool on an MCP server."""
    if server_name not in MCP_SERVERS:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="MCP server not found")
    url = MCP_SERVERS[server_name]
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(f"{url}/tools/{tool_name}", json=parameters)
            return resp.json()
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"MCP server error: {str(e)}")