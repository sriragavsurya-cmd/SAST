# ProveIt-SAST Architecture

ProveIt-SAST closes the trust gap in static analysis: every SAST alert is run through an agentic pipeline that builds a reachability hypothesis, generates a working proof-of-concept against a sandboxed build of the target application, and verifies the exploit actually fires before the finding is allowed to reach a human triager. Alerts leave the system in one of three states — **Proven**, **Refuted**, or **Unknown (needs review)** — each backed by a stored, replayable evidence bundle, not an LLM's opinion.

## Repository Structure

```
proveit-sast/
├── AGENTS.md                              # Implementation checklist & module ownership
├── README.md
├── docker-compose.yml                     # Full local stack: backend, 5 MCP servers, local Supabase
├── docker-compose.sandbox.yml             # Isolated, egress-restricted network for proof-execution sandbox pool
├── .env.example
├── Makefile                               # make dev | make test | make eval | make seed
├── pyproject.toml                         # Python workspace root (backend + agents + mcp_servers)
├── .antigravity/
│   ├── config.yaml                        # Agent roster, MCP server registrations, model routing
│   └── tasks/
│       ├── add-cwe-rule.yaml              # Saved task: wire up a new CWE class end to end
│       └── run-benchmark.yaml             # Saved task: trigger a full evaluation pass
│
├── frontend/                              # React + TypeScript + Tailwind (deployed on Vercel)
│   ├── package.json
│   ├── tsconfig.json
│   ├── tailwind.config.ts
│   ├── vite.config.ts
│   ├── index.html
│   ├── src/
│   │   ├── main.tsx
│   │   ├── App.tsx
│   │   ├── routes/
│   │   │   ├── ProjectsPage.tsx
│   │   │   ├── TriageBoardPage.tsx        # Kanban: New → Hypothesizing → Building → Proving → verdict
│   │   │   ├── AlertDetailPage.tsx
│   │   │   ├── AnalyticsDashboardPage.tsx
│   │   │   └── AdminGovernancePage.tsx
│   │   ├── components/
│   │   │   ├── triage/
│   │   │   │   ├── KanbanBoard.tsx
│   │   │   │   ├── AlertCard.tsx
│   │   │   │   └── ConfidenceBadge.tsx
│   │   │   ├── evidence/
│   │   │   │   ├── EvidenceReplay.tsx     # "Replay this proof against the current build"
│   │   │   │   ├── RequestResponseViewer.tsx
│   │   │   │   └── ProcessDiffViewer.tsx
│   │   │   ├── analytics/
│   │   │   │   ├── CalibrationChart.tsx   # Reliability diagram, ECE
│   │   │   │   ├── FalsePositiveTrendChart.tsx
│   │   │   │   └── CostPerVerdictChart.tsx
│   │   │   └── common/
│   │   │       ├── Layout.tsx
│   │   │       └── ScopePolicyEditor.tsx  # Admin-only edit of scope_policies
│   │   ├── hooks/
│   │   │   ├── useAlerts.ts
│   │   │   ├── useRealtimeAlertUpdates.ts # Supabase Realtime subscription
│   │   │   └── useAuth.ts
│   │   ├── lib/
│   │   │   ├── supabaseClient.ts
│   │   │   └── apiClient.ts               # Typed FastAPI client
│   │   └── types/
│   │       └── domain.ts                  # Alert/Hypothesis/Proof/Verdict TS types mirroring the DB schema
│   └── tests/
│       └── TriageBoard.test.tsx
│
├── backend/                               # Python, FastAPI
│   ├── pyproject.toml
│   ├── app/                               # Main Python package
│   │   ├── __init__.py
│   │   ├── main.py                        # FastAPI app factory, router registration
│   │   ├── config.py                      # Pydantic Settings
│   │   ├── logging.py                     # Structured logging
│   │   ├── database.py                    # DB connection (schema owned by supabase/migrations/)
│   │   ├── middleware.py                  # Rate limiting, security headers, request logging
│   │   ├── supabase_client.py             # Supabase integration
│   │   ├── llm_provider.py                # Provider-agnostic LLM interface (Nemotron + mock)
│   │   ├── schemas.py                     # Pydantic request/response models
│   │   ├── auth.py                        # JWT auth with RBAC
│   │   ├── api/                           # Route modules (8 files)
│   │   │   ├── __init__.py
│   │   │   ├── routes_projects.py
│   │   │   ├── routes_scans.py
│   │   │   ├── routes_alerts.py
│   │   │   ├── routes_orchestrator.py     # FSM: INGEST→HYPOTHESIZE→BUILD→PROVE→SCORE→REPORT
│   │   │   ├── routes_evidence.py
│   │   │   ├── routes_reports.py
│   │   │   ├── routes_analytics.py
│   │   │   └── routes_mcp.py
│   │   ├── services/                      # Business logic services
│   │   │   ├── __init__.py
│   │   │   ├── services.py                # Build, Scoring, Proof Execution, Reachability
│   │   │   ├── workflow.py                # End-to-end alert processing pipeline
│   │   │   ├── ingestion_service.py       # SARIF parsing, normalization, dedup
│   │   │   └── calibration_engine.py      # ECE, Brier score, isotonic regression, temperature scaling
│   │   ├── models/                        # SQLAlchemy ORM (read/write layer on top of Supabase schema)
│   │   │   ├── __init__.py
│   │   │   └── database.py                # 12 table models (projects, scan_runs, alerts, etc.)
│   │   └── db/repositories/               # Data access layer
│   │       ├── __init__.py
│   │       ├── alerts_repo.py
│   │       ├── hypotheses_repo.py
│   │   │   ├── proofs_repo.py
│   │       └── verdicts_repo.py
│   └── requirements.txt
│
├── agents/                                # Five specialized AI agents (one package per role)
│   ├── __init__.py
│   ├── agents.py                          # Re-exports all agent classes
│   ├── base_agent.py                      # Base class with LLM provider integration
│   ├── planner/
│   │   ├── __init__.py
│   │   └── planner_agent.py
│   ├── reachability_analyst/
│   │   ├── __init__.py
│   │   └── reachability_agent.py
│   ├── poc_engineer/
│   │   ├── __init__.py
│   │   └── poc_agent.py
│   ├── refuter/
│   │   ├── __init__.py
│   │   └── refuter_agent.py
│   └── reporter/
│       ├── __init__.py
│       └── reporter_agent.py
│
├── mcp_servers/                           # Five deterministic MCP servers
│   ├── __init__.py
│   ├── base.py                            # MCPServer base class with audit hashing
│   ├── sast_mcp/
│   │   ├── __init__.py
│   │   ├── server.py                      # run_scan, get_alerts, build_callgraph, query_reachability
│   │   ├── tools/
│   │   │   ├── run_scan.py
│   │   │   ├── get_alerts.py
│   │   │   ├── build_callgraph.py
│   │   │   └── query_reachability.py
│   │   └── engines/
│   │       ├── semgrep_adapter.py
│   │       └── codeql_adapter.py
│   ├── sandbox_build_mcp/
│   │   ├── __init__.py
│   │   ├── server.py                      # resolve_build, build_image
│   │   └── tools/
│   │       ├── resolve_build.py
│   │       └── build_image.py
│   ├── sandbox_run_mcp/
│   │   ├── __init__.py
│   │   ├── server.py                      # start_sandbox, stop_sandbox, inspect_sandbox
│   │   └── tools/
│   │       ├── start_sandbox.py
│   │       ├── stop_sandbox.py
│   │       └── inspect_sandbox.py
│   ├── exploit_proof_mcp/
│   │   ├── __init__.py
│   │   ├── server.py                      # validate_payload, execute_proof, diff_state
│   │   └── tools/
│   │       ├── validate_payload.py
│   │       ├── execute_proof.py
│   │       └── diff_state.py
│   │   └── payload_allowlist.yaml         # Non-destructive payload classes
│   └── report_mcp/
│       ├── __init__.py
│       ├── server.py                      # map_cwe, score_cvss, assemble_evidence_bundle
│       └── tools/
│           ├── map_cwe.py
│           ├── score_cvss.py
│   │       └── assemble_evidence_bundle.py
│
├── supabase/                              # Database schema & RLS policies
│   ├── config.toml
│   ├── migrations/
│   │   └── 0001_init_schema.sql           # 12 tables + enum types + RLS policies
│   └── seed/
│       └── seed_dev_project.sql
│
├── sandbox/                               # Dockerfiles for target applications under test
│   ├── base.Dockerfile
│   ├── python-app.Dockerfile
│   ├── node-app.Dockerfile
│   └── network/isolated-bridge.yaml
│
├── testbeds/                              # Benchmark test applications
│   ├── dvwa/
│   ├── juice-shop/
│   ├── webgoat/
│   ├── owasp-benchmark/
│   └── juliet-suite/
│
├── evaluation/                            # Research benchmark harness
│   ├── run_benchmark.py
│   ├── metrics/
│   │   ├── calibration.py                 # ECE, Brier score, reliability diagrams
│   │   ├── precision_recall.py
│   │   └── cost_tracking.py
│   ├── baselines/
│   │   ├── raw_scanner_baseline.py
│   │   └── no_refuter_ablation.py
│   └── reports/                           # Generated benchmark-run outputs
│
├── scripts/
│   ├── seed_local_db.sh
│   ├── reset_sandbox_pool.sh
│   ├── export_audit_log.py
│   ├── start_proveit.py                   # Start all backend + MCP services
│   └── demo.py                            # End-to-end demonstration workflow
│
├── docs/
│   ├── architecture.md                    # This file
│   └── diagrams/
│
└── tests/
    ├── __init__.py
    ├── conftest.py
    ├── unit/
    │   ├── test_core.py                   # SARIF, dedup, scoring, agents, MCP, calibration
    │   └── test_orchestrator.py           # FSM state transitions, MCP safety
    ├── integration/
    │   └── test_workflow.py               # End-to-end workflow, agent integration
    └── security/
        └── test_security.py               # Payload safety, RLS, audit logging
```

## Architecture Overview

### Seven Cooperating Layers

1. **Frontend** — React/TypeScript/Tailwind: project onboarding, triage board (Kanban), alert detail with evidence replay, analytics dashboards, admin/governance
2. **API Gateway** — FastAPI: AuthN/AuthZ (JWT + RBAC), request routing, WebSocket event streaming, rate limiting
3. **Orchestrator** — FastAPI + finite-state machine: drives each alert through INGEST → HYPOTHESIZE → BUILD → PROVE/REFUTE → SCORE → REPORT
4. **Agent Layer** — Five independent LLM agents: Planner, Reachability Analyst, PoC Engineer, Refuter/Validator, Reporter — each with separate prompts, restricted MCP tools, and structured JSON output
5. **MCP Server Layer** — Five deterministic servers: sast-mcp, sandbox-build-mcp, sandbox-run-mcp, exploit-proof-mcp, report-mcp — the only interface agents have to anything real
6. **Data Layer** — Supabase/PostgreSQL: 12 tables with Row-Level Security, hash-chained append-only audit log
7. **Sandbox/Execution** — Docker: ephemeral, network-isolated containers for build and proof execution

## Guiding Architectural Rule

**Separation of judgment from execution:** LLM-driven agents propose and reason, but every action touching real code, builds, sandbox processes, or the data store is mediated by a deterministic MCP server that enforces scope, resource limits, and audit logging independent of what the LLM decides.

## Database Schema Source of Truth

The canonical database schema is defined in `supabase/migrations/0001_init_schema.sql`, which includes:
- 12 tables: projects, scan_runs, alerts, hypotheses, builds, proofs, refutations, verdicts, evidence, reports, audit_log, scope_policies
- 11 custom enum types
- Row-Level Security policies for 4 roles: admin, security-engineer, developer, auditor
- Hash-chained append-only audit logging

SQLAlchemy ORM models in `backend/app/models/database.py` are a typed read/write layer on top of this schema. They must be kept in sync manually — schema changes originate in Supabase migrations, not Alembic.

## Security Model

- **Authentication:** JWT-based auth with role-based authorization (admin, security-engineer, developer, auditor)
- **RLS:** Every database row is restricted to users with a role on that project_id
- **MCP Enforcement:** All agent access to code, builds, sandboxes, and evidence is mediated through deterministic MCP servers
- **Payload Safety:** The exploit-proof-mcp enforces a forbidden-payload allow-list independent of LLM decisions
- **Sandbox Isolation:** Docker containers with CPU/memory limits, network isolation, non-root execution, read-only filesystems, automatic cleanup

## Research Focus

Central research question: *"How much can agentic, evidence-gated verification reduce false-positive load and triage time compared with static analysis alone, and how reliable is the agent's own confidence in its verdicts?"*

The evaluation harness in `evaluation/` measures false-positive reduction rate, precision, recall, F1-score, mean time-to-verdict, cost per verdict, and confidence calibration (ECE, Brier score, reliability diagrams).

## Known Limitations

- **Backend deployment target is not yet finalized.** The frontend is deployed on Vercel; the backend, MCP servers, and Docker sandbox pool currently run via `docker-compose.yml`. No cloud deployment target has been selected for the backend services.
- Calibration requires labeled benchmark data; without it, confidence calibration is provisional.
- Frontend requires `npm install && npm run dev` to run locally.