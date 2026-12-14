#!/usr/bin/env python3
"""ProveIt-SAST Demo Script.

Demonstrates the complete end-to-end workflow:
1. Ingest a SARIF file
2. Process an alert through the full pipeline
3. View the final verdict
"""

import asyncio
import json
import sys
import os

# Add paths
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
backend_dir = os.path.join(project_root, "backend")
sys.path.insert(0, backend_dir)
sys.path.insert(0, project_root)

from app.services.workflow import ProveItSASTWorkflow
from mcp_servers.sast_mcp.server import sast_mcp
from mcp_servers.sandbox_build_mcp.server import sandbox_build_mcp
from mcp_servers.sandbox_run_mcp.server import sandbox_run_mcp
from mcp_servers.exploit_proof_mcp.server import exploit_proof_mcp
from mcp_servers.report_mcp.server import report_mcp


async def main():
    print("=" * 60)
    print("ProveIt-SAST Demo: End-to-End Vulnerability Verification")
    print("=" * 60)

    # Initialize workflow and register MCP servers
    workflow = ProveItSASTWorkflow()
    workflow.register_mcp_server("sast", sast_mcp)
    workflow.register_mcp_server("sandbox-build", sandbox_build_mcp)
    workflow.register_mcp_server("sandbox-run", sandbox_run_mcp)
    workflow.register_mcp_server("exploit-proof", exploit_proof_mcp)
    workflow.register_mcp_server("report", report_mcp)
    workflow.initialize()

    print("\n[1] Initializing workflow components...")
    print("    - 5 MCP servers loaded")
    print("    - 5 AI agents configured")
    print("    - Scoring service ready")
    print("    - Calibration engine ready")

    # Simulate an alert from a SAST scan
    alert = {
        "alert_id": "alert-001",
        "project_id": "proj-webapp",
        "commit_sha": "a1b2c3d4e5f6",
        "cwe": "CWE-89",
        "file_path": "/app/models/user.py",
        "line_number": 42,
        "raw_severity": "critical",
        "rule_id": "sql-injection",
    }

    print(f"\n[2] Processing alert: {alert['alert_id']}")
    print(f"    CWE: {alert['cwe']} | Severity: {alert['raw_severity']}")
    print(f"    Location: {alert['file_path']}:{alert['line_number']}")

    # Process through full pipeline
    result = await workflow.process_alert_end_to_end(
        alert_id=alert["alert_id"],
        project_id=alert["project_id"],
        commit_sha=alert["commit_sha"],
        cwe=alert["cwe"],
        file_path=alert["file_path"],
        line_number=alert["line_number"],
        raw_severity=alert["raw_severity"],
        rule_id=alert["rule_id"],
    )

    # Display results
    print(f"\n[3] Workflow Results:")
    print(f"    Workflow ID: {result['workflow_id']}")
    print(f"    Final State: {result['final_state'].upper()}")
    print(f"\n[4] Pipeline Steps:")
    for step in result["steps"]:
        status = step.get("status", "unknown")
        extra = ""
        if step.get("proof_fired"):
            extra = " (PROOF FIRED)"
        if step.get("recommendation"):
            extra = f" -> {step['recommendation']}"
        if step.get("final_state"):
            extra = f" -> {step['final_state']}"
        if step.get("verified_severity"):
            extra += f" | Severity: {step['verified_severity']}"
        print(f"    - {step['step']}: {status}{extra}")

    print(f"\n[5] Hypothesis:")
    hyp = result.get("hypothesis", {})
    print(f"    Reachability: {hyp.get('reachability_status', 'unknown')}")
    print(f"    Entry point: {hyp.get('entry_point', 'N/A')}")
    print(f"    Confidence: {hyp.get('confidence', 'N/A')}%")

    if result.get("verdict"):
        v = result["verdict"]
        print(f"\n[6] Verdict Details:")
        print(f"    Final State: {v.get('final_state')}")
        print(f"    Verified Severity: {v.get('verified_severity')}")
        print(f"    Calibrated Confidence: {v.get('calibrated_confidence')}%")
        print(f"    Reasoning: {v.get('scoring_explanation')}")

    print("\n" + "=" * 60)
    print("Demo complete. The vulnerability has been processed through")
    print("the full ProveIt-SAST pipeline with evidence-gated verification.")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(main())