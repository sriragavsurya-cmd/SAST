"""ProveIt-SAST MCP Server Base Class."""

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
from typing import Dict, Any, List, Optional, Callable
from datetime import datetime
import structlog
import hashlib
import json
import uuid


class MCPTool(BaseModel):
    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Callable


class MCPServer:
    """Base class for ProveIt-SAST MCP servers."""

    def __init__(self, name: str, port: int, version: str = "1.0.0"):
        self.name = name
        self.port = port
        self.version = version
        self.tools: Dict[str, MCPTool] = {}
        self.app = FastAPI(title=f"{name} MCP Server", version=version)
        self.logger = structlog.get_logger(f"mcp.{name}")
        self._setup_routes()

    def register_tool(self, name: str, description: str, input_schema: Dict[str, Any], handler: Callable):
        """Register a tool on this MCP server."""
        self.tools[name] = MCPTool(
            name=name,
            description=description,
            input_schema=input_schema,
            handler=handler,
        )
        self.logger.info("tool_registered", tool=name)

    def _setup_routes(self):
        @self.app.get("/health")
        async def health():
            return {"status": "healthy", "server": self.name, "version": self.version, "tools": list(self.tools.keys())}

        @self.app.get("/tools")
        async def list_tools():
            return {
                "server": self.name,
                "tools": [
                    {
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.input_schema,
                    }
                    for t in self.tools.values()
                ],
            }

        @self.app.post("/tools/{tool_name}")
        async def call_tool(tool_name: str, request: Request):
            if tool_name not in self.tools:
                raise HTTPException(status_code=404, detail=f"Tool {tool_name} not found")
            tool = self.tools[tool_name]
            body = await request.json()

            # Audit log the call
            actor = body.get("actor", "unknown")
            tool_input = {k: v for k, v in body.items() if k != "actor"}

            self.logger.info(
                "mcp_tool_called",
                server=self.name,
                tool=tool_name,
                actor=actor,
                input=tool_input,
            )

            try:
                result = tool.handler(tool_input)
                if hasattr(result, "__await__"):
                    result = await result

                # Compute audit hash
                audit_data = {
                    "server": self.name,
                    "tool": tool_name,
                    "actor": actor,
                    "input": tool_input,
                    "output": result,
                    "timestamp": datetime.utcnow().isoformat(),
                }
                audit_hash = hashlib.sha256(json.dumps(audit_data, sort_keys=True, default=str).encode()).hexdigest()

                self.logger.info(
                    "mcp_tool_completed",
                    server=self.name,
                    tool=tool_name,
                    actor=actor,
                    audit_hash=audit_hash,
                )

                return {
                    "success": True,
                    "result": result,
                    "audit_hash": audit_hash,
                    "timestamp": datetime.utcnow().isoformat(),
                }
            except Exception as e:
                self.logger.error(
                    "mcp_tool_error",
                    server=self.name,
                    tool=tool_name,
                    actor=actor,
                    error=str(e),
                )
                raise HTTPException(status_code=500, detail=str(e))

    def run(self):
        """Run the MCP server."""
        import uvicorn
        uvicorn.run(self.app, host="0.0.0.0", port=self.port)