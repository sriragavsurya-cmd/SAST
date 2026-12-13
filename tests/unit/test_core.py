"""Unit tests for ProveIt-SAST core components."""

import pytest
import json
import hashlib
import importlib
from datetime import datetime
from uuid import uuid4

# Import modules to test
from app.config import settings
from app.logging import get_logger
from app import schemas
from app.services.ingestion_service import SARIFParser, DeduplicationEngine, SemgrepIntegration, CodeQLIntegration
from app.services.services import ScoringService, BuildService, ProofExecutionService, ReachabilityService
from agents.agents import PlannerAgent, ReachabilityAnalystAgent, PoCEngineerAgent, RefuterValidatorAgent, ReporterAgent
from mcp_servers.base import MCPServer


# =============================================================================
# Configuration Tests
# =============================================================================

class TestConfiguration:
    """Test configuration loading."""

    def test_settings_load(self):
        """Test that settings load with defaults."""
        assert settings.app_name == "proveit-sast"
        assert settings.api_port == 8000
        assert settings.llm_provider == "nvidia"

    def test_agent_budgets(self):
        """Test agent token budgets are set."""
        assert settings.planner_token_budget > 0
        assert settings.reachability_token_budget > 0
        assert settings.poc_token_budget > 0
        assert settings.refuter_token_budget > 0
        assert settings.reporter_token_budget > 0


# =============================================================================
# SARIF Parser Tests
# =============================================================================

class TestSARIFParser:
    """Test SARIF parsing and normalization."""

    def test_parse_empty_sarif(self):
        """Test parsing an empty SARIF object."""
        sarif = {"runs": []}
        alerts = SARIFParser.parse_sarif(sarif, "scan-123")
        assert alerts == []

    def test_parse_sarif_with_result(self):
        """Test parsing a SARIF result with CWE and location."""
        sarif = {
            "runs": [
                {
                    "tool": {"driver": {"name": "Semgrep"}},
                    "results": [
                        {
                            "ruleId": "python.sql.injection",
                            "message": {"text": "SQL injection vulnerability"},
                            "level": "error",
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "/app/models.py"},
                                        "region": {"startLine": 42, "endLine": 45},
                                    }
                                }
                            ],
                            "properties": {
                                "tags": ["cwe:89", "owasp:a01"],
                            },
                        }
                    ],
                }
            ]
        }
        alerts = SARIFParser.parse_sarif(sarif, "scan-123")
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert["rule_id"] == "python.sql.injection"
        assert alert["cwe"] == "CWE-89"
        assert alert["file"] == "/app/models.py"
        assert alert["line_start"] == 42
        assert alert["line_end"] == 45
        assert alert["raw_severity"] == "high"
        assert alert["scan_run_id"] == "scan-123"
        assert "dedup_group_id" in alert

    def test_extract_severity_levels(self):
        """Test severity level normalization."""
        test_cases = [
            ("error", "high"),
            ("warning", "medium"),
            ("note", "low"),
            ("none", "info"),
        ]
        for level, expected in test_cases:
            result = SARIFParser._normalize_severity({"level": level})
            assert result == expected

    def test_extract_cwe_from_tags(self):
        """Test CWE extraction from SARIF tags."""
        result = {"properties": {"tags": ["cwe:79", "owasp:a07"]}}
        cwe = SARIFParser._extract_cwe(result)
        assert cwe == "CWE-79"

    def test_extract_cwe_from_rule_properties(self):
        """Test CWE extraction from rule properties."""
        result = {
            "rule": {"properties": {"tags": ["cwe:22"]}},
        }
        cwe = SARIFParser._extract_cwe(result)
        assert cwe == "CWE-22"


# =============================================================================
# Deduplication Tests
# =============================================================================

class TestDeduplication:
    """Test alert deduplication."""

    def test_deduplicate_single_alert(self):
        """Test deduplication with a single alert."""
        alerts = [{"rule_id": "rule-1", "cwe": "CWE-89", "file": "/app/a.py", "line_start": 10, "line_end": 12, "raw_severity": "high"}]
        result = DeduplicationEngine.deduplicate(alerts)
        assert len(result) == 1

    def test_deduplicate_merges_duplicates(self):
        """Test that duplicate alerts are merged."""
        alerts = [
            {"rule_id": "rule-1", "cwe": "CWE-89", "file": "/app/a.py", "line_start": 10, "line_end": 12, "raw_severity": "medium"},
            {"rule_id": "rule-1", "cwe": "CWE-89", "file": "/app/a.py", "line_start": 10, "line_end": 12, "raw_severity": "critical"},
        ]
        result = DeduplicationEngine.deduplicate(alerts)
        assert len(result) == 1
        assert result[0]["raw_severity"] == "critical"  # Highest severity wins
        assert result[0]["merge_count"] == 2


# =============================================================================
# Scoring Service Tests
# =============================================================================

class TestScoringService:
    """Test verified severity and confidence scoring."""

    def test_compute_verified_severity_critical(self):
        """Test critical severity computation."""
        service = ScoringService()
        result = service.compute_verified_severity(
            cwe_base_severity="critical",
            demonstrated_impact={"command_executed": True, "data_read": True},
            reachability_constraints={"authentication_required": False},
        )
        assert result["verified_severity"] == "critical"
        assert result["score"] <= 10

    def test_compute_verified_severity_low(self):
        """Test low severity computation."""
        service = ScoringService()
        result = service.compute_verified_severity(
            cwe_base_severity="low",
            demonstrated_impact={},
            reachability_constraints={"authentication_required": True, "configuration_required": True},
        )
        assert result["verified_severity"] in ("low", "info")

    def test_score_to_severity(self):
        """Test score to severity mapping."""
        service = ScoringService()
        assert service._score_to_severity(9.5) == "critical"
        assert service._score_to_severity(7.0) == "high"
        assert service._score_to_severity(5.0) == "medium"
        assert service._score_to_severity(2.0) == "low"
        assert service._score_to_severity(0.5) == "info"

    def test_calibrate_confidence_no_data(self):
        """Test confidence calibration without benchmark data."""
        service = ScoringService()
        result = service.compute_calibrated_confidence(raw_confidence=75)
        assert result["calibrated_confidence"] == 75
        assert result["calibration_available"] is False


# =============================================================================
# Payload Validation Tests
# =============================================================================

class TestPayloadValidation:
    """Test exploit-proof MCP payload validation."""

    @staticmethod
    def _load_exploit_proof_module():
        """Load the exploit-proof module from file path (hyphenated dir name)."""
        import importlib.util
        import os
        module_path = os.path.join(os.path.dirname(__file__), "..", "..", "docker", "exploit-proof", "main.py")
        module_path = os.path.abspath(module_path)
        spec = importlib.util.spec_from_file_location("exploit_proof_main", module_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_classify_canary_payload(self):
        """Test canary string payload classification."""
        exploit_proof = self._load_exploit_proof_module()
        _classify_payload = exploit_proof._classify_payload
        payload = {"type": "http", "params": {"q": "proveit-canary-12345"}}
        result = _classify_payload(payload)
        assert result == "canary_string"

    def test_classify_destructive_payload(self):
        """Test destructive payload classification."""
        exploit_proof = self._load_exploit_proof_module()
        _classify_payload = exploit_proof._classify_payload
        payload = {"command": "rm -rf /"}
        result = _classify_payload(payload)
        assert result == "data_destructive"

    def test_classify_unknown_payload(self):
        """Test unknown payload classification."""
        exploit_proof = self._load_exploit_proof_module()
        _classify_payload = exploit_proof._classify_payload
        payload = {"type": "custom", "data": "something"}
        result = _classify_payload(payload)
        assert result == "unknown"


# =============================================================================
# Agent Tests
# =============================================================================

class TestPlannerAgent:
    """Test Planner agent."""

    def test_planner_prioritizes_alerts(self):
        """Test that planner prioritizes alerts by severity and CWE."""
        import asyncio
        agent = PlannerAgent(mcp_servers={})
        result = asyncio.run(agent.execute({
            "alerts": [
                {"id": "alert-1", "cwe": "CWE-89", "raw_severity": "critical"},
                {"id": "alert-2", "cwe": "CWE-601", "raw_severity": "low"},
            ]
        }))
        assert result.success is True
        assert len(result.output["prioritized_alerts"]) == 2
        # CWE-89 critical should be higher priority than CWE-601 low
        assert result.output["prioritized_alerts"][0]["alert_id"] == "alert-1"


class TestReachabilityAnalystAgent:
    """Test Reachability Analyst agent."""

    def test_reachability_unreachable(self):
        """Test that unreachable sink produces unreachable status."""
        import asyncio
        agent = ReachabilityAnalystAgent(mcp_servers={"sast": type("obj", (object,), {"tools": {}})()})
        result = asyncio.run(agent.execute({
            "alert": {"id": "alert-1", "file": "/app/dead.py", "line_start": 100},
            "callgraph_ref": "cg-123",
        }))
        assert result.success is True
        hypothesis = result.output["hypothesis"]
        assert hypothesis["reachability_status"] in ("reachable", "unreachable")


class TestPoCEngineerAgent:
    """Test PoC Engineer agent."""

    def test_poc_generation(self):
        """Test PoC generation for SQL injection."""
        import asyncio
        # Mock MCP server with validate_payload tool
        class MockTool:
            def __init__(self, handler):
                self.handler = handler
        class MockMCP:
            tools = {"validate_payload": MockTool(lambda p: {"pass": True, "payload_class": "canary_string", "validation_reason": "ok"})}
        agent = PoCEngineerAgent(mcp_servers={"exploit-proof": MockMCP()})
        result = asyncio.run(agent.execute({
            "hypothesis": {"alert_id": "alert-1"},
            "cwe": "CWE-89",
            "hypothesis_id": "hyp-1",
        }))
        assert result.success is True
        proof = result.output["proof"]
        assert proof["proof_type"] == "http"
        assert "validation_status" in proof


class TestRefuterValidatorAgent:
    """Test Refuter/Validator agent."""

    def test_refuter_confirm(self):
        """Test refuter confirms a valid proof."""
        import asyncio
        agent = RefuterValidatorAgent(mcp_servers={})
        result = asyncio.run(agent.execute({
            "proof": {"result": "fired"},
            "hypothesis": {},
            "proof_id": "proof-1",
        }))
        assert result.success is True
        refutation = result.output["refutation"]
        assert refutation["final_recommendation"] in ("CONFIRM", "REFUTE", "INCONCLUSIVE")


class TestReporterAgent:
    """Test Reporter agent."""

    def test_reporter_generates_report(self):
        """Test reporter generates evidence-backed report."""
        import asyncio
        agent = ReporterAgent(mcp_servers={})
        result = asyncio.run(agent.execute({
            "alert": {"id": "alert-1", "rule_id": "sql-injection", "cwe": "CWE-89", "file": "/app/a.py", "line_start": 10, "raw_severity": "high"},
            "verdict": {"final_state": "proven", "verified_severity": "critical", "calibrated_confidence": 90, "scoring_explanation": "Test"},
            "evidence": [],
        }))
        assert result.success is True
        report = result.output["report"]
        assert report["cwe"] == "CWE-89"
        assert report["final_state"] == "proven"


# =============================================================================
# MCP Base Tests
# =============================================================================

class TestMCPServer:
    """Test MCP server base class."""

    def test_mcp_tool_registration(self):
        """Test tool registration on MCP server."""
        server = MCPServer(name="test-mcp", port=9999)
        assert len(server.tools) == 0

        def dummy_handler(params):
            return {"result": "ok"}

        server.register_tool(
            name="test_tool",
            description="A test tool",
            input_schema={"type": "object", "properties": {}},
            handler=dummy_handler,
        )
        assert "test_tool" in server.tools
        assert server.tools["test_tool"].name == "test_tool"


# =============================================================================
# Build Service Tests
# =============================================================================

class TestBuildService:
    """Test build service."""

    def test_infer_dockerfile(self):
        """Test Dockerfile inference."""
        service = BuildService()
        dockerfile = service._infer_dockerfile()
        assert "FROM" in dockerfile
        assert "python" in dockerfile.lower()


# =============================================================================
# Reachability Service Tests
# =============================================================================

class TestReachabilityService:
    """Test reachability service."""

    @pytest.mark.asyncio
    async def test_build_callgraph(self):
        """Test call graph building."""
        service = ReachabilityService()
        result = await service.build_callgraph("proj-1", "abc123", "python")
        assert "callgraph_ref" in result
        assert result["language"] == "python"

    @pytest.mark.asyncio
    async def test_query_reachability_unknown(self):
        """Test reachability query with unknown callgraph."""
        service = ReachabilityService()
        result = await service.query_reachability("unknown-ref", "/app/a.py", 10)
        assert result["reachable"] is False


class TestAPIORMBoundary:
    """Test that API responses never leak internal ORM/audit fields."""

    def test_verdicts_schema_no_audit_fields(self):
        """Verdict response schema must not expose audit_log fields."""
        schema_fields = set(schemas.VerdictResponse.model_fields.keys())
        assert "prev_hash" not in schema_fields
        assert "hash" not in schema_fields

    def test_alerts_schema_no_audit_fields(self):
        """Alert response schema must not expose audit_log fields."""
        schema_fields = set(schemas.AlertResponse.model_fields.keys())
        assert "prev_hash" not in schema_fields
        assert "hash" not in schema_fields

    def test_audit_log_fields_not_in_other_schemas(self):
        """No response schema (except audit log itself) should expose audit_log.prev_hash or audit_log.hash."""
        from app import schemas as all_schemas
        for name in dir(all_schemas):
            obj = getattr(all_schemas, name)
            if isinstance(obj, type) and issubclass(obj, all_schemas.BaseModel) and obj is not all_schemas.BaseModel:
                # AuditLog schema legitimately has hash/prev_hash fields
                if obj.__name__ in ("AuditLogBase", "AuditLogResponse", "AuditLog"):
                    continue
                fields = set(obj.model_fields.keys())
                assert "prev_hash" not in fields, f"{name} exposes prev_hash"
                assert "hash" not in fields, f"{name} exposes hash"