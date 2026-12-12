#!/usr/bin/env python3
"""ProveIt-SAST Startup Script.

Launches all backend services, MCP servers, and the API gateway.
"""

import asyncio
import subprocess
import sys
import time
import os
import signal
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent.absolute()
BACKEND_DIR = PROJECT_ROOT / "backend"


def run_api_gateway():
    """Run the API Gateway."""
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "api_gateway.main:app",
         "--host", "0.0.0.0", "--port", "8000"],
        cwd=BACKEND_DIR,
        env={**os.environ, "PYTHONPATH": str(BACKEND_DIR)},
    )


def run_orchestrator():
    """Run the Orchestrator service."""
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "orchestrator.main:app",
         "--host", "0.0.0.0", "--port", "8001"],
        cwd=BACKEND_DIR,
        env={**os.environ, "PYTHONPATH": str(BACKEND_DIR)},
    )


def run_mcp_server(server_name, port):
    """Run an MCP server."""
    server_path = PROJECT_ROOT / "docker" / server_name / "main.py"
    return subprocess.Popen(
        [sys.executable, str(server_path)],
        cwd=PROJECT_ROOT,
        env={**os.environ, "PYTHONPATH": str(PROJECT_ROOT)},
    )


def main():
    print("=" * 60)
    print("ProveIt-SAST Startup")
    print("=" * 60)

    processes = []

    try:
        # Start MCP servers
        mcp_servers = [
            ("sast", 8101),
            ("sandbox-build", 8102),
            ("sandbox-run", 8103),
            ("exploit-proof", 8104),
            ("report", 8105),
        ]

        print("\n[1/3] Starting MCP servers...")
        for name, port in mcp_servers:
            proc = run_mcp_server(name, port)
            processes.append((name, proc))
            print(f"  Started {name}-mcp on port {port} (PID {proc.pid})")

        time.sleep(2)

        # Start backend services
        print("\n[2/3] Starting backend services...")
        api_proc = run_api_gateway()
        processes.append(("api-gateway", api_proc))
        print(f"  Started API Gateway on port 8000 (PID {api_proc.pid})")

        orch_proc = run_orchestrator()
        processes.append(("orchestrator", orch_proc))
        print(f"  Started Orchestrator on port 8001 (PID {orch_proc.pid})")

        time.sleep(2)

        print("\n[3/3] All services started!")
        print("\nService URLs:")
        print("  API Gateway:      http://localhost:8000")
        print("  API Docs:         http://localhost:8000/docs")
        print("  Orchestrator:     http://localhost:8001")
        print("  sast-mcp:         http://localhost:8101")
        print("  sandbox-build-mcp: http://localhost:8102")
        print("  sandbox-run-mcp:  http://localhost:8103")
        print("  exploit-proof-mcp: http://localhost:8104")
        print("  report-mcp:       http://localhost:8105")
        print("\nFrontend: cd frontend && npm install && npm run dev")
        print("  Frontend URL:     http://localhost:3000")
        print("\nPress Ctrl+C to stop all services.\n")

        # Wait for all processes
        for name, proc in processes:
            proc.wait()

    except KeyboardInterrupt:
        print("\n\nShutting down all services...")
        for name, proc in processes:
            proc.terminate()
        for name, proc in processes:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        print("All services stopped.")


if __name__ == "__main__":
    main()