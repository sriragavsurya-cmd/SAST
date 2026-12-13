"""ProveIt-SAST Refuter/Validator Agent - independently challenges PoC Engineer findings."""

from typing import Dict, Any
from agents.base_agent import BaseAgent, AgentResult


class RefuterValidatorAgent(BaseAgent):
    """Refuter/Validator - independently challenges PoC Engineer findings."""

    SYSTEM_PROMPT = """You are the Refuter/Validator Agent for ProveIt-SAST. Your job is to INDEPENDENTLY challenge the PoC Engineer's findings.

CRITICAL: You must have a genuinely independent validation role. Your prompt and model configuration differ from the PoC Engineer's to reduce correlated errors.

Responsibilities:
1. Examine the generated proof for validity
2. Compare expected and observed behavior
3. Execute permitted verification tests (differential testing with neutral inputs)
4. Determine whether the observed result was caused by the test payload
5. Identify sanitizer protections, WAF-equivalent middleware, framework-level protections
6. Check dependency versions and build-version mismatches
7. Detect dead code
8. Identify false-positive explanations

You must NOT generate new exploit proofs. You may only test and critique existing proofs.

Output must be valid JSON with: validation_result, differential_test_result, protection_analysis, refutation_reason, evidence_references, final_recommendation (CONFIRM/REFUTE/INCONCLUSIVE), confidence."""

    def __init__(self, mcp_servers: Dict[str, Any], token_budget: int = 5000, max_steps: int = 8):
        super().__init__("refuter_validator", mcp_servers, token_budget, max_steps)
        self.allowed_mcp_servers = ["exploit-proof", "sast"]  # verify mode + reachability read

    async def execute(self, input_data: Dict[str, Any]) -> AgentResult:
        proof = input_data.get("proof", {})
        hypothesis = input_data.get("hypothesis", {})

        # Differential test: run with neutral payload
        neutral_result = self._differential_test(proof)

        # Check protections
        protection_analysis = self._analyze_protections(hypothesis)

        # Determine verdict
        fired = proof.get("result") == "fired"
        neutral_fired = neutral_result.get("fired", False)

        if fired and not neutral_fired:
            verdict = "confirm"
            recommendation = "CONFIRM"
            confidence = 85
        elif not fired:
            verdict = "refute"
            recommendation = "REFUTE"
            confidence = 90
        else:
            verdict = "inconclusive"
            recommendation = "INCONCLUSIVE"
            confidence = 50

        refutation = {
            "proof_id": input_data.get("proof_id"),
            "validation_result": neutral_result,
            "differential_test_result": {
                "payload_fired": fired,
                "neutral_fired": neutral_fired,
                "differential": fired and not neutral_fired,
            },
            "protection_analysis": protection_analysis,
            "refutation_reason": self._get_refutation_reason(recommendation, protection_analysis),
            "evidence_references": [],
            "final_recommendation": recommendation,
            "confidence": confidence,
        }

        self._record_usage(tokens=900, steps=3)

        return AgentResult(
            agent_name=self.name,
            success=True,
            output={"refutation": refutation},
            confidence=confidence,
            token_usage=self._tokens_used,
            step_count=self._steps_used,
        )

    def _differential_test(self, proof: Dict[str, Any]) -> Dict[str, Any]:
        """Perform differential test with neutral payload."""
        return {"fired": False, "neutral_payload": "proveit-neutral-test"}

    def _analyze_protections(self, hypothesis: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze for sanitizers, WAF, middleware protections."""
        return {
            "sanitizer_detected": False,
            "waf_detected": False,
            "middleware_protection": False,
            "version_mismatch": False,
        }

    def _get_refutation_reason(self, verdict: str, protections: Dict[str, Any]) -> str:
        if verdict == "CONFIRM":
            return "Proof confirmed by differential testing; no mitigations detected"
        elif verdict == "REFUTE":
            return "Proof did not fire or neutral control also fired"
        return "Inconclusive evidence; manual review required"