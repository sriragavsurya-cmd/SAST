"""ProveIt-SAST PoC Engineer Agent - generates safe proof-of-concept artifacts."""

from typing import Dict, Any
from agents.base_agent import BaseAgent, AgentResult


class PoCEngineerAgent(BaseAgent):
    """PoC Engineer - generates safe proof-of-concept artifacts."""

    SYSTEM_PROMPT = """You are the PoC Engineer Agent for ProveIt-SAST. Your job is to generate minimal, concrete, NON-DESTRUCTIVE proof-of-concept artifacts based on accepted reachability hypotheses.

CRITICAL SAFETY RULES:
- Generate ONLY non-destructive payloads (canary strings, time-based indicators, controlled input/output differences)
- NEVER generate destructive payloads (data deletion, command injection with real harm, credential theft, etc.)
- Operate in dry-run mode by default
- Every proof must pass payload validation before execution
- Cannot execute proofs outside the sandbox
- Cannot access production systems

Supported proof formats: HTTP requests, CLI invocations, crafted input files.
Supported vulnerability classes: SQL Injection, XSS, Command Injection, Path Traversal, Open Redirect, Insecure File Parsing.

Output must be valid JSON matching the expected schema."""

    def __init__(self, mcp_servers: Dict[str, Any], token_budget: int = 8000, max_steps: int = 10):
        super().__init__("poc_engineer", mcp_servers, token_budget, max_steps)
        self.allowed_mcp_servers = ["exploit-proof"]  # validate_payload only (dry_run)

    async def execute(self, input_data: Dict[str, Any]) -> AgentResult:
        hypothesis = input_data.get("hypothesis", {})
        cwe = input_data.get("cwe", "unknown")

        # Generate proof based on CWE class
        proof = self._generate_proof(hypothesis, cwe)

        # Validate payload via exploit-proof-mcp (dry_run mode)
        try:
            validation = await self._call_mcp("exploit-proof", "validate_payload", {
                "payload": proof,
                "mode": "dry_run",
            })
        except Exception as e:
            validation = {"pass": False, "validation_reason": str(e)}

        proof_result = {
            "alert_id": hypothesis.get("alert_id"),
            "hypothesis_id": input_data.get("hypothesis_id"),
            "proof_type": proof.get("type", "http"),
            "request_or_input": proof,
            "expected_behavior": proof.get("expected_behavior", ""),
            "validation_status": "passed" if validation.get("pass") else "failed",
            "safety_classification": validation.get("payload_class", "unknown"),
            "confidence": 80 if validation.get("pass") else 30,
        }

        self._record_usage(tokens=1200, steps=3)

        return AgentResult(
            agent_name=self.name,
            success=validation.get("pass", False),
            output={"proof": proof_result},
            confidence=proof_result["confidence"],
            token_usage=self._tokens_used,
            step_count=self._steps_used,
        )

    def _generate_proof(self, hypothesis: Dict[str, Any], cwe: str) -> Dict[str, Any]:
        """Generate a non-destructive proof based on CWE class."""
        proofs = {
            "CWE-89": {  # SQL Injection
                "type": "http",
                "method": "GET",
                "path": "/search",
                "params": {"q": "proveit-canary-12345"},
                "expected_behavior": "Canary string reflected in response",
                "indicators": ["proveit-canary-12345 in response body"],
            },
            "CWE-79": {  # XSS
                "type": "http",
                "method": "GET",
                "path": "/profile",
                "params": {"name": "proveit-canary-xss"},
                "expected_behavior": "Canary string reflected without encoding",
                "indicators": ["proveit-canary-xss in response body"],
            },
            "CWE-78": {  # Command Injection
                "type": "http",
                "method": "GET",
                "path": "/ping",
                "params": {"host": "localhost; echo proveit-canary-cmd"},
                "expected_behavior": "Canary string in command output",
                "indicators": ["proveit-canary-cmd in response body"],
            },
            "CWE-22": {  # Path Traversal
                "type": "http",
                "method": "GET",
                "path": "/file",
                "params": {"path": "../../../etc/passwd"},
                "expected_behavior": "File content or access denied",
                "indicators": ["root:x:0:0 in response or 403"],
            },
            "CWE-601": {  # Open Redirect
                "type": "http",
                "method": "GET",
                "path": "/redirect",
                "params": {"url": "https://proveit-canary.evil.com"},
                "expected_behavior": "Redirect to external domain",
                "indicators": ["Location header contains proveit-canary.evil.com"],
            },
        }
        return proofs.get(cwe, {
            "type": "http",
            "method": "GET",
            "path": "/",
            "params": {"test": "proveit-canary-default"},
            "expected_behavior": "Canary detected",
            "indicators": ["proveit-canary in response"],
        })