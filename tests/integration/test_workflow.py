"""Integration tests for ProveIt-SAST full workflow."""

import pytest
import asyncio
import json
from uuid import uuid4

from app.services.workflow import ProveItSASTWorkflow
from app.services.services import ScoringService
from app.services.calibration_engine import calibration_engine
from app.services.ingestion_service import SARIFParser, DeduplicationEngine, IngestionPipeline
from agents.agents import PlannerAgent, ReachabilityAnalystAgent, PoCEngineerAgent, RefuterValidatorAgent, ReporterAgent
from app.llm_provider import llm_manager, initialize_llm_providers


class TestFullWorkflow:
    """Test the complete end-to-end workflow."""

    @pytest.fixture
    def workflow(self):
        wf = ProveItSASTWorkflow()
        wf.initialize()
        # Register mock MCP servers for testing
        from mcp_servers.base import MCPServer, MCPTool

        def make_mock_mcp(name):
            server = MCPServer(name=name, port=9999)

            def dummy_handler(params):
                return {"result": "ok"}

            server.register_tool(
                name="query_reachability",
                description="Mock reachability query",
                input_schema={"type": "object", "properties": {}},
                handler=dummy_handler,
            )
            server.register_tool(
                name="build_callgraph",
                description="Mock build callgraph",
                input_schema={"type": "object", "properties": {}},
                handler=dummy_handler,
            )
            server.register_tool(
                name="resolve_build",
                description="Mock resolve build",
                input_schema={"type": "object", "properties": {}},
                handler=dummy_handler,
            )
            server.register_tool(
                name="build_image",
                description="Mock build image",
                input_schema={"type": "object", "properties": {}},
                handler=lambda p: {"image_digest": "sha256:mock"},
            )
            server.register_tool(
                name="start_sandbox",
                description="Mock start sandbox",
                input_schema={"type": "object", "properties": {}},
                handler=lambda p: {"sandbox_id": "mock-sandbox"},
            )
            server.register_tool(
                name="execute_proof",
                description="Mock execute proof",
                input_schema={"type": "object", "properties": {}},
                handler=lambda p: {"result": "not_fired", "transcript_ref": "mock"},
            )
            server.register_tool(
                name="stop_sandbox",
                description="Mock stop sandbox",
                input_schema={"type": "object", "properties": {}},
                handler=lambda p: {"ack": True},
            )
            server.register_tool(
                name="validate_payload",
                description="Mock validate payload",
                input_schema={"type": "object", "properties": {}},
                handler=lambda p: {"pass": True, "payload_class": "canary_string", "validation_reason": "ok"},
            )
            return server

        wf.mcp_servers["sast"] = make_mock_mcp("sast")
        wf.mcp_servers["sandbox-build"] = make_mock_mcp("sandbox-build")
        wf.mcp_servers["sandbox-run"] = make_mock_mcp("sandbox-run")
        wf.mcp_servers["exploit-proof"] = make_mock_mcp("exploit-proof")
        wf.mcp_servers["report"] = make_mock_mcp("report")
        return wf

    @pytest.mark.asyncio
    async def test_workflow_unreachable_alert(self, workflow):
        """Test that unreachable alerts are refuted immediately."""
        # Mock the query_reachability handler to return unreachable
        orig_handler = workflow.mcp_servers["sast"].tools["query_reachability"].handler
        workflow.mcp_servers["sast"].tools["query_reachability"].handler = lambda p: {"reachable": False, "entry_points": [], "paths": []}

        try:
            result = await workflow.process_alert_end_to_end(
                alert_id=str(uuid4()),
                project_id=str(uuid4()),
                commit_sha="abc123",
                cwe="CWE-89",
                file_path="/app/dead_code.py",
                line_number=999,
                raw_severity="critical",
                rule_id="sql-injection",
            )
            # Should be refuted since reachability returns unreachable
            assert result["final_state"] in ("refuted", "unknown")
            assert len(result["steps"]) >= 1
        finally:
            workflow.mcp_servers["sast"].tools["query_reachability"].handler = orig_handler

    @pytest.mark.asyncio
    async def test_workflow_proven_alert(self, workflow):
        """Test a fully proven alert through the pipeline."""
        # Mock all MCP handlers
        orig_cg = workflow.mcp_servers["sast"].tools["build_callgraph"].handler
        orig_reach = workflow.mcp_servers["sast"].tools["query_reachability"].handler
        orig_resolve = workflow.mcp_servers["sandbox-build"].tools["resolve_build"].handler
        orig_img = workflow.mcp_servers["sandbox-build"].tools["build_image"].handler
        orig_start = workflow.mcp_servers["sandbox-run"].tools["start_sandbox"].handler
        orig_exec = workflow.mcp_servers["exploit-proof"].tools["execute_proof"].handler
        orig_stop = workflow.mcp_servers["sandbox-run"].tools["stop_sandbox"].handler

        workflow.mcp_servers["sast"].tools["build_callgraph"].handler = lambda p: {"callgraph_ref": "cg-1"}
        workflow.mcp_servers["sast"].tools["query_reachability"].handler = lambda p: {"reachable": True, "entry_points": ["/api/login"], "paths": []}
        workflow.mcp_servers["sandbox-build"].tools["resolve_build"].handler = lambda p: {}
        workflow.mcp_servers["sandbox-build"].tools["build_image"].handler = lambda p: {"image_digest": "sha256:abc123"}
        workflow.mcp_servers["sandbox-run"].tools["start_sandbox"].handler = lambda p: {"sandbox_id": "sb-1"}
        workflow.mcp_servers["exploit-proof"].tools["execute_proof"].handler = lambda p: {"result": "fired", "transcript_ref": "tx-1"}
        workflow.mcp_servers["sandbox-run"].tools["stop_sandbox"].handler = lambda p: {"ack": True}

        try:
            result = await workflow.process_alert_end_to_end(
                alert_id=str(uuid4()),
                project_id=str(uuid4()),
                commit_sha="abc123",
                cwe="CWE-89",
                file_path="/app/models.py",
                line_number=42,
                raw_severity="critical",
                rule_id="sql-injection",
            )
            assert result["final_state"] == "proven"
            assert any(s["step"] == "PROVE" and s.get("proof_fired") == True for s in result["steps"])
            assert any(s["step"] == "SCORE" for s in result["steps"])
            assert any(s["step"] == "REPORT" for s in result["steps"])
        finally:
            workflow.mcp_servers["sast"].tools["build_callgraph"].handler = orig_cg
            workflow.mcp_servers["sast"].tools["query_reachability"].handler = orig_reach
            workflow.mcp_servers["sandbox-build"].tools["resolve_build"].handler = orig_resolve
            workflow.mcp_servers["sandbox-build"].tools["build_image"].handler = orig_img
            workflow.mcp_servers["sandbox-run"].tools["start_sandbox"].handler = orig_start
            workflow.mcp_servers["exploit-proof"].tools["execute_proof"].handler = orig_exec
            workflow.mcp_servers["sandbox-run"].tools["stop_sandbox"].handler = orig_stop


class TestScoringAndCalibration:
    """Test scoring service and confidence calibration."""

    def test_scoring_service_proven(self):
        """Test verified severity for a proven critical vulnerability."""
        service = ScoringService()
        result = service.compute_verified_severity(
            cwe_base_severity="critical",
            demonstrated_impact={"command_executed": True, "data_read": True},
            reachability_constraints={"authentication_required": False},
        )
        assert result["verified_severity"] == "critical"
        assert result["score"] >= 7.0

    def test_scoring_service_refuted(self):
        """Test verified severity for a refuted low vulnerability."""
        service = ScoringService()
        result = service.compute_verified_severity(
            cwe_base_severity="low",
            demonstrated_impact={},
            reachability_constraints={"authentication_required": True, "configuration_required": True},
        )
        assert result["verified_severity"] in ("info", "low")

    def test_calibration_engine_no_data(self):
        """Test calibration with no data returns raw confidence."""
        result = calibration_engine.calibrate_confidence(75)
        assert result["calibrated_confidence"] == 75
        assert result["calibration_available"] is False

    def test_calibration_engine_with_samples(self):
        """Test calibration with labeled samples."""
        engine = calibration_engine

        # Add calibration samples: high confidence = correct, low confidence = incorrect
        for i in range(20):
            engine.add_calibration_sample(
                predicted_confidence=90,
                actual_correct=True,
                agent_name="poc_engineer",
                alert_id=f"alert-{i}",
                verdict="proven",
            )
            engine.add_calibration_sample(
                predicted_confidence=30,
                actual_correct=False,
                agent_name="poc_engineer",
                alert_id=f"alert-{i+20}",
                verdict="refuted",
            )

        # Fit isotonic regression
        fitted = engine.fit_isotonic_regression()
        # May or may not fit depending on data distribution

        # Calibrate a confidence
        result = engine.calibrate_confidence(90)
        assert "calibrated_confidence" in result
        assert "raw_confidence" in result
        assert result["raw_confidence"] == 90

    def test_ece_computation(self):
        """Test Expected Calibration Error computation."""
        engine = calibration_engine
        # Add some samples
        for i in range(50):
            engine.add_calibration_sample(
                predicted_confidence=80,
                actual_correct=i % 2 == 0,  # 50% accuracy at 80% confidence
                agent_name="test",
                alert_id=f"alert-{i}",
                verdict="proven",
            )

        ece = engine.compute_ece()
        assert ece >= 0.0
        assert ece <= 1.0

    def test_brier_score(self):
        """Test Brier score computation."""
        engine = calibration_engine
        for i in range(50):
            engine.add_calibration_sample(
                predicted_confidence=80,
                actual_correct=True,
                agent_name="test",
                alert_id=f"alert-{i}",
                verdict="proven",
            )
        brier = engine.compute_brier_score()
        assert brier >= 0.0
        assert brier <= 1.0


class TestAgentIntegration:
    """Test agent integration with MCP servers."""

    @pytest.mark.asyncio
    async def test_planner_agent(self):
        """Test planner agent end-to-end."""
        agent = PlannerAgent(mcp_servers={})
        result = await agent.execute({
            "alerts": [
                {"id": "a1", "cwe": "CWE-89", "raw_severity": "critical"},
                {"id": "a2", "cwe": "CWE-601", "raw_severity": "low"},
            ]
        })
        assert result.success is True
        assert result.output["total"] == 2

    @pytest.mark.asyncio
    async def test_reachability_agent_with_mock_mcp(self):
        """Test reachability agent with mock MCP server."""
        class MockSastMCP:
            class Tools:
                class query_reachability:
                    @staticmethod
                    def handler(params):
                        return {"reachable": True, "entry_points": ["/api/login"], "paths": []}

            tools = {"query_reachability": Tools.query_reachability}

        agent = ReachabilityAnalystAgent(mcp_servers={"sast": MockSastMCP()})
        result = await agent.execute({
            "alert": {"id": "a1", "file": "/app/auth.py", "line_start": 10},
            "callgraph_ref": "cg-1",
        })
        assert result.success is True
        assert result.output["reachable"] is True

    @pytest.mark.asyncio
    async def test_poc_agent_validation_pass(self):
        """Test PoC agent with validation passing."""
        class MockExploitProofMCP:
            class Tools:
                class validate_payload:
                    @staticmethod
                    def handler(params):
                        return {"pass": True, "payload_class": "canary_string", "validation_reason": "ok"}

            tools = {"validate_payload": Tools.validate_payload}

        agent = PoCEngineerAgent(mcp_servers={"exploit-proof": MockExploitProofMCP()})
        result = await agent.execute({
            "hypothesis": {"alert_id": "a1"},
            "cwe": "CWE-89",
            "hypothesis_id": "h1",
        })
        assert result.success is True
        assert result.output["proof"]["validation_status"] == "passed"

    @pytest.mark.asyncio
    async def test_refuter_agent(self):
        """Test refuter agent."""
        agent = RefuterValidatorAgent(mcp_servers={})
        result = await agent.execute({
            "proof": {"result": "fired"},
            "hypothesis": {},
            "proof_id": "p1",
        })
        assert result.success is True
        assert result.output["refutation"]["final_recommendation"] in ("CONFIRM", "REFUTE", "INCONCLUSIVE")

    @pytest.mark.asyncio
    async def test_reporter_agent(self):
        """Test reporter agent."""
        agent = ReporterAgent(mcp_servers={})
        result = await agent.execute({
            "alert": {"id": "a1", "rule_id": "sql-injection", "cwe": "CWE-89", "file": "/app/a.py", "line_start": 10, "raw_severity": "high"},
            "verdict": {"final_state": "proven", "verified_severity": "critical", "calibrated_confidence": 90, "scoring_explanation": "Test"},
            "evidence": [],
        })
        assert result.success is True
        assert result.output["report"]["cwe"] == "CWE-89"
        assert result.output["report"]["final_state"] == "proven"


class TestIngestionPipeline:
    """Test the ingestion pipeline."""

    def test_sarif_parser(self):
        """Test SARIF parsing."""
        sarif = {
            "runs": [{
                "tool": {"driver": {"name": "Semgrep"}},
                "results": [{
                    "ruleId": "python.sql.injection",
                    "message": {"text": "SQL injection"},
                    "level": "error",
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "/app/models.py"},
                            "region": {"startLine": 42, "endLine": 45},
                        }
                    }],
                    "properties": {"tags": ["cwe:89"]},
                }]
            }]
        }
        alerts = SARIFParser.parse_sarif(sarif, "scan-1")
        assert len(alerts) == 1
        assert alerts[0]["cwe"] == "CWE-89"
        assert alerts[0]["raw_severity"] == "high"

    def test_deduplication(self):
        """Test alert deduplication."""
        alerts = [
            {"rule_id": "r1", "cwe": "CWE-89", "file": "/app/a.py", "line_start": 10, "line_end": 12, "raw_severity": "medium"},
            {"rule_id": "r1", "cwe": "CWE-89", "file": "/app/a.py", "line_start": 10, "line_end": 12, "raw_severity": "critical"},
        ]
        result = DeduplicationEngine.deduplicate(alerts)
        assert len(result) == 1
        assert result[0]["raw_severity"] == "critical"

    @pytest.mark.asyncio
    async def test_ingestion_pipeline_init(self):
        """Test ingestion pipeline initialization."""
        pipeline = IngestionPipeline(db_connection=None)
        assert pipeline.semgrep is not None
        assert pipeline.codeql is not None


class TestLLMProvider:
    """Test LLM provider layer."""

    def test_llm_manager_initialization(self):
        """Test LLM manager initialization."""
        initialize_llm_providers()
        stats = llm_manager.get_usage_stats()
        assert "providers" in stats
        assert "mock" in stats["providers"]

    @pytest.mark.asyncio
    async def test_mock_provider(self):
        """Test mock LLM provider."""
        from app.llm_provider import MockProvider, LLMProviderConfig
        provider = MockProvider(LLMProviderConfig(provider="mock", model="mock"))
        response = await provider.complete([
            {"role": "user", "content": "Hello"}
        ])
        assert response.provider == "mock"
        assert response.content is not None