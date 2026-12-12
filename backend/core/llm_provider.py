"""ProveIt-SAST LLM Provider Layer - Provider-agnostic LLM integration with agent-specific configuration."""

import structlog
import json
import asyncio
import time
from typing import Dict, Any, Optional, List, Type, TypeVar
from pydantic import BaseModel
from datetime import datetime, timezone
from core.config import settings

logger = structlog.get_logger("llm")

T = TypeVar("T", bound=BaseModel)


class LLMResponse(BaseModel):
    """Standardized LLM response."""
    content: str
    model: str
    provider: str
    tokens_used: int
    cost_usd: float
    latency_ms: float
    structured_output: Optional[Dict[str, Any]] = None
    raw_response: Optional[Any] = None


class LLMProviderConfig(BaseModel):
    """Configuration for an LLM provider."""
    provider: str
    model: str
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    temperature: float = 0.1
    max_tokens: int = 4000
    timeout_seconds: int = 120


class LLMProvider:
    """Base class for LLM providers."""

    def __init__(self, config: LLMProviderConfig):
        self.config = config
        self.logger = structlog.get_logger(f"llm.{config.provider}")

    async def complete(
        self,
        messages: List[Dict[str, str]],
        response_format: Optional[Type[BaseModel]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> LLMResponse:
        """Generate a completion. Must be implemented by subclasses."""
        raise NotImplementedError

    def estimate_cost(self, tokens: int) -> float:
        """Estimate cost in USD for token count. Override in subclasses."""
        return 0.0


class NVIDIAProvider(LLMProvider):
    """NVIDIA Nemotron model provider."""

    async def complete(
        self,
        messages: List[Dict[str, str]],
        response_format: Optional[Type[BaseModel]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> LLMResponse:
        """Complete using NVIDIA Nemotron via OpenAI-compatible API."""
        import httpx

        start_time = time.time()
        temp = temperature if temperature is not None else self.config.temperature
        max_toks = max_tokens if max_tokens is not None else self.config.max_tokens

        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }

        payload = {
            "model": self.config.model,
            "messages": messages,
            "temperature": temp,
            "max_tokens": max_toks,
            "stream": False,
        }

        if response_format:
            payload["response_format"] = {"type": "json_object"}

        try:
            async with httpx.AsyncClient(timeout=self.config.timeout_seconds) as client:
                resp = await client.post(
                    f"{self.config.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()

            content = data["choices"][0]["message"]["content"]
            tokens_used = data.get("usage", {}).get("total_tokens", 0)
            latency_ms = (time.time() - start_time) * 1000

            structured = None
            if response_format:
                try:
                    parsed = response_format.model_validate_json(content)
                    structured = parsed.model_dump()
                except Exception as e:
                    self.logger.warning("structured_parse_failed", error=str(e))
                    structured = {"raw": content, "parse_error": str(e)}

            return LLMResponse(
                content=content,
                model=self.config.model,
                provider="nvidia",
                tokens_used=tokens_used,
                cost_usd=self.estimate_cost(tokens_used),
                latency_ms=latency_ms,
                structured_output=structured,
                raw_response=data,
            )
        except Exception as e:
            self.logger.error("nvidia_completion_failed", error=str(e))
            raise

    def estimate_cost(self, tokens: int) -> float:
        """Estimate NVIDIA Nemotron cost."""
        # NVIDIA API pricing varies; this is a placeholder
        return tokens * 0.0001 / 1000


class MockProvider(LLMProvider):
    """Mock provider for testing without API credentials."""

    async def complete(
        self,
        messages: List[Dict[str, str]],
        response_format: Optional[Type[BaseModel]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> LLMResponse:
        """Return a mock response."""
        await asyncio.sleep(0.1)  # Simulate latency
        content = json.dumps({"status": "mock", "response": "placeholder"})

        structured = None
        if response_format:
            try:
                parsed = response_format.model_validate_json(content)
                structured = parsed.model_dump()
            except Exception:
                structured = {"status": "mock"}

        return LLMResponse(
            content=content,
            model=self.config.model,
            provider="mock",
            tokens_used=100,
            cost_usd=0.0,
            latency_ms=100.0,
            structured_output=structured,
        )


class LLMManager:
    """Manages LLM providers for different agent roles."""

    def __init__(self):
        self.providers: Dict[str, LLMProvider] = {}
        self.agent_configs: Dict[str, LLMProviderConfig] = {}
        self.execution_log: List[Dict[str, Any]] = []
        self.total_tokens = 0
        self.total_cost = 0.0

    def register_provider(self, name: str, provider: LLMProvider):
        """Register an LLM provider."""
        self.providers[name] = provider
        logger.info("provider_registered", name=name)

    def configure_agent(
        self,
        agent_name: str,
        provider_name: str,
        model: str,
        token_budget: int = 5000,
        max_steps: int = 10,
    ):
        """Configure an agent's LLM settings."""
        provider = self.providers.get(provider_name)
        if not provider:
            raise ValueError(f"Provider {provider_name} not registered")

        self.agent_configs[agent_name] = LLMProviderConfig(
            provider=provider_name,
            model=model,
            api_key=provider.config.api_key,
            base_url=provider.config.base_url,
            max_tokens=min(token_budget, provider.config.max_tokens),
        )
        logger.info("agent_configured", agent=agent_name, provider=provider_name, model=model)

    async def complete_for_agent(
        self,
        agent_name: str,
        messages: List[Dict[str, str]],
        response_format: Optional[Type[BaseModel]] = None,
    ) -> LLMResponse:
        """Complete a request for a specific agent with budget tracking."""
        config = self.agent_configs.get(agent_name)
        if not config:
            raise ValueError(f"No LLM config for agent: {agent_name}")

        provider = self.providers.get(config.provider)
        if not provider:
            raise ValueError(f"Provider {config.provider} not found")

        response = await provider.complete(
            messages=messages,
            response_format=response_format,
            temperature=config.temperature,
            max_tokens=config.max_tokens,
        )

        # Track usage
        self.total_tokens += response.tokens_used
        self.total_cost += response.cost_usd

        # Log execution
        self.execution_log.append({
            "agent": agent_name,
            "provider": config.provider,
            "model": config.model,
            "tokens_used": response.tokens_used,
            "cost_usd": response.cost_usd,
            "latency_ms": response.latency_ms,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        logger.info(
            "llm_completion",
            agent=agent_name,
            provider=config.provider,
            tokens=response.tokens_used,
            latency_ms=round(response.latency_ms, 2),
        )

        return response

    def get_usage_stats(self) -> Dict[str, Any]:
        """Get overall LLM usage statistics."""
        return {
            "total_tokens": self.total_tokens,
            "total_cost_usd": round(self.total_cost, 4),
            "execution_count": len(self.execution_log),
            "providers": list(self.providers.keys()),
        }


# Global LLM manager instance
llm_manager = LLMManager()


def initialize_llm_providers():
    """Initialize LLM providers from configuration."""
    # NVIDIA Nemotron provider
    if settings.nvidia_api_key:
        nvidia_config = LLMProviderConfig(
            provider="nvidia",
            model=settings.nvidia_model,
            api_key=settings.nvidia_api_key,
            base_url=settings.nvidia_base_url,
            temperature=settings.llm_temperature,
            max_tokens=settings.llm_max_tokens,
            timeout_seconds=settings.llm_timeout_seconds,
        )
        nvidia_provider = NVIDIAProvider(nvidia_config)
        llm_manager.register_provider("nvidia", nvidia_provider)
        logger.info("nvidia_provider_initialized", model=settings.nvidia_model)
    else:
        logger.warning("nvidia_api_key_missing", message="NVIDIA API key not configured; using mock provider")

    # Always register mock provider for fallback/testing
    mock_config = LLMProviderConfig(
        provider="mock",
        model="mock-model",
    )
    llm_manager.register_provider("mock", MockProvider(mock_config))

    # Configure agents
    agent_configs = [
        ("planner", "nvidia" if settings.nvidia_api_key else "mock", settings.nvidia_model, settings.planner_token_budget, settings.agent_max_steps),
        ("reachability_analyst", "nvidia" if settings.nvidia_api_key else "mock", settings.nvidia_model, settings.reachability_token_budget, settings.agent_max_steps),
        ("poc_engineer", "nvidia" if settings.nvidia_api_key else "mock", settings.nvidia_model, settings.poc_token_budget, settings.agent_max_steps),
        ("refuter_validator", "nvidia" if settings.nvidia_api_key else "mock", settings.nvidia_model, settings.refuter_token_budget, settings.agent_max_steps),
        ("reporter", "nvidia" if settings.nvidia_api_key else "mock", settings.nvidia_model, settings.reporter_token_budget, settings.agent_max_steps),
    ]

    for agent_name, provider, model, budget, steps in agent_configs:
        llm_manager.configure_agent(agent_name, provider, model, budget, steps)

    logger.info("llm_providers_initialized", agents=len(agent_configs))