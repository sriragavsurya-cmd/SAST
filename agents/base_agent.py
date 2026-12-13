"""ProveIt-SAST Agent Base Class with LLM Provider Integration."""

from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List, Type
from pydantic import BaseModel
import structlog
import json
import hashlib
from datetime import datetime, timezone
import asyncio

from core.llm_provider import llm_manager, LLMResponse


class AgentResult(BaseModel):
    agent_name: str
    success: bool
    output: Dict[str, Any]
    confidence: int
    token_usage: Optional[int] = None
    step_count: int = 0
    error: Optional[str] = None


class BaseAgent(ABC):
    """Base class for all ProveIt-SAST agents with LLM provider integration."""

    def __init__(
        self,
        name: str,
        mcp_servers: Dict[str, Any],
        token_budget: int = 5000,
        max_steps: int = 10,
        llm_provider_name: str = "mock",
        llm_model: str = "mock-model",
    ):
        self.name = name
        self.mcp_servers = mcp_servers
        self.token_budget = token_budget
        self.max_steps = max_steps
        self.llm_provider_name = llm_provider_name
        self.llm_model = llm_model
        self.logger = structlog.get_logger(f"agent.{name}")
        self._tokens_used = 0
        self._steps_used = 0
        self._llm_calls = 0

    @abstractmethod
    async def execute(self, input_data: Dict[str, Any]) -> AgentResult:
        """Execute the agent's primary task."""
        pass

    def _check_budget(self) -> bool:
        """Check if the agent is within budget."""
        return self._tokens_used < self.token_budget and self._steps_used < self.max_steps

    def _record_usage(self, tokens: int, steps: int = 1):
        """Record token and step usage."""
        self._tokens_used += tokens
        self._steps_used += steps

    async def _call_mcp(self, server_name: str, tool_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Call an MCP server tool."""
        if server_name not in self.mcp_servers:
            raise ValueError(f"Agent {self.name} does not have access to MCP server {server_name}")
        server = self.mcp_servers[server_name]
        if tool_name not in server.tools:
            raise ValueError(f"Tool {tool_name} not found on MCP server {server_name}")
        tool = server.tools[tool_name]
        result = tool.handler(params)
        if hasattr(result, "__await__"):
            result = await result
        return result

    async def _call_llm(
        self,
        messages: List[Dict[str, str]],
        response_format: Optional[Type[BaseModel]] = None,
    ) -> LLMResponse:
        """Call the LLM provider for this agent."""
        self._llm_calls += 1
        response = await llm_manager.complete_for_agent(
            agent_name=self.name,
            messages=messages,
            response_format=response_format,
        )
        self._record_usage(response.tokens_used, steps=1)
        return response

    def _compute_confidence_hash(self, output: Dict[str, Any]) -> str:
        """Compute a hash of the output for audit purposes."""
        return hashlib.sha256(json.dumps(output, sort_keys=True, default=str).encode()).hexdigest()[:16]