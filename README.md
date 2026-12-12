# ProveIt-SAST

**Exploitability-Proven Static Analysis for Intelligent Vulnerability Detection and Triage**

A research-grade AI-powered SAST platform that converts static analysis alerts into proven, refuted, or unknown verdicts through agentic reachability analysis, sandboxed proof execution, and independent validation.

## Architecture

Seven cooperating layers:

1. **Frontend** — React/TypeScript/Tailwind (project onboarding, triage board, alert detail, analytics, admin)
2. **API Gateway** — FastAPI (authN/authZ, routing, WebSocket streaming, rate limiting)
3. **Orchestrator** — FastAPI + finite-state machine (INGEST → HYPOTHESIZE → BUILD → PROVE/REFUTE → SCORE → REPORT)
4. **Agent Layer** — 5 independent LLM agents (Planner, Reachability Analyst, PoC Engineer, Refuter/Validator, Reporter)
5. **MCP Server Layer** — 5 deterministic MCP servers (sast, sandbox-build, sandbox-run, exploit-proof, report)
6. **Data Layer** — Supabase/PostgreSQL with RLS, audit logging, evidence storage
7. **Sandbox/Execution** — Docker (ephemeral, network-isolated containers)

## Quick Start

### Prerequisites

- Docker and Docker Compose
- Python 3.11+
- Node.js 18+

### Backend

```bash
cd proveit-sast/backend
cp ../.env.example .env
# Edit .env with your configuration
pip install -r requirements.txt
cd ..
docker-compose up -d
```

### Frontend

```bash
cd proveit-sast/frontend
npm install
npm run dev
```

### Access

- API Gateway: http://localhost:8000
- Frontend: http://localhost:3000
- API Docs: http://localhost:8000/docs

## MCP Servers

| Server | Port | Tools |
|--------|------|-------|
| sast-mcp | 8101 | run_scan, get_alerts, build_callgraph, query_reachability |
| sandbox-build-mcp | 8102 | resolve_build, build_image |
| sandbox-run-mcp | 8103 | start_sandbox, stop_sandbox, inspect_sandbox |
| exploit-proof-mcp | 8104 | validate_payload, execute_proof, diff_state |
| report-mcp | 8105 | map_cwe, score_cvss, assemble_evidence_bundle |

## Database Schema

12 tables with Row-Level Security: projects, scan_runs, alerts, hypotheses, builds, proofs, refutations, verdicts, evidence, reports, audit_log, scope_policies.

## Research Focus

Central research question: How much can agentic, evidence-gated verification reduce false-positive load and triage time compared with static analysis alone?

## License

Academic semester project.