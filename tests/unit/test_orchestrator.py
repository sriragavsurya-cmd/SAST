"""Unit tests for ProveIt-SAST orchestrator and MCP safety."""

import pytest
import importlib
from app.main import app
from app.services.workflow import STATE_TRANSITIONS, VALID_STATES
from fastapi.testclient import TestClient


class TestOrchestratorStateTransitions:
    """Test orchestrator finite state machine."""

    def test_valid_states(self):
        """Test that all valid states are defined."""
        expected_states = {"new", "hypothesizing", "building", "proving", "proven", "refuted", "unknown"}
        assert VALID_STATES == expected_states

    def test_state_transitions_defined(self):
        """Test that key state transitions are defined."""
        assert ("new", "hypothesize") in STATE_TRANSITIONS
        assert STATE_TRANSITIONS[("new", "hypothesize")] == "hypothesizing"
        assert ("hypothesizing", "build") in STATE_TRANSITIONS
        assert STATE_TRANSITIONS[("hypothesizing", "build")] == "building"
        assert ("building", "prove") in STATE_TRANSITIONS
        assert STATE_TRANSITIONS[("building", "prove")] == "proving"
        assert ("proving", "score") in STATE_TRANSITIONS
        assert STATE_TRANSITIONS[("proving", "score")] == "proven"

    def test_invalid_transition_rejected(self):
        """Test that invalid transitions are not in the transition map."""
        assert ("new", "prove") not in STATE_TRANSITIONS
        assert ("proven", "hypothesize") not in STATE_TRANSITIONS


class TestMCPExploitProofSafety:
    """Test exploit-proof MCP safety enforcement."""

    @staticmethod
    def _load_exploit_proof_module():
        """Load the exploit-proof module from file path."""
        import importlib.util
        import os
        module_path = os.path.join(os.path.dirname(__file__), "..", "..", "docker", "exploit-proof", "main.py")
        module_path = os.path.abspath(module_path)
        spec = importlib.util.spec_from_file_location("exploit_proof_main", module_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_forbidden_payload_classes(self):
        """Test that forbidden payload classes are defined."""
        exploit_proof = self._load_exploit_proof_module()
        FORBIDDEN_PAYLOAD_CLASSES = exploit_proof.FORBIDDEN_PAYLOAD_CLASSES
        ALLOWED_PAYLOAD_CLASSES = exploit_proof.ALLOWED_PAYLOAD_CLASSES
        assert "data_destructive" in FORBIDDEN_PAYLOAD_CLASSES
        assert "command_injection" in FORBIDDEN_PAYLOAD_CLASSES
        assert "reverse_shell" in FORBIDDEN_PAYLOAD_CLASSES
        assert "credential_theft" in FORBIDDEN_PAYLOAD_CLASSES
        assert "canary_string" in ALLOWED_PAYLOAD_CLASSES
        assert "time_based" in ALLOWED_PAYLOAD_CLASSES


# Test client for orchestrator
client = TestClient(app)


class TestOrchestratorAPI:
    """Test orchestrator API endpoints."""

    def test_health_endpoint(self):
        """Test health endpoint."""
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "healthy"

    def test_list_valid_transitions(self):
        """Test listing valid transitions."""
        response = client.get("/api/v1/orchestrator/transitions")
        assert response.status_code == 200
        data = response.json()
        assert "valid_states" in data
        assert "transitions" in data