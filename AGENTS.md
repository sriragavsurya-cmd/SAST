# ProveIt-SAST Implementation Checklist

Track completion of every architectural component from the PDF specification.

## Phase 1 — Architecture & Project Foundation
- [x] Directory structure created (matches architecture doc)
- [x] .env.example configuration
- [x] Python dependencies (requirements.txt)
- [x] Frontend package.json
- [x] Docker Compose orchestration
- [x] Core config module (backend/app/config.py)
- [x] Structured logging (backend/app/logging.py)
- [x] Database models (backend/app/models/database.py)
- [x] Database connection (backend/app/database.py)
- [x] RLS policies (supabase/migrations/0001_init_schema.sql)
- [x] API schemas (backend/app/schemas.py)
- [x] API gateway main app (backend/app/main.py)
- [x] Auth module (backend/app/auth.py)
- [x] Route modules (backend/app/api/ - 8 route files)
- [x] MCP base class (mcp_servers/base.py)
- [x] Agent base class + 5 agents (agents/ - top-level)
- [x] Ingestion service (backend/app/services/ingestion_service.py)
- [x] Core services (backend/app/services/services.py)
- [x] Frontend types, services, App, pages, layout
- [x] Frontend config (vite.config.ts, tsconfig.json, tailwind.config.js)

## Phase 2 — Database & Backend
- [x] Supabase client integration (backend/app/supabase_client.py)
- [x] Supabase migration (supabase/migrations/0001_init_schema.sql with RLS)
- [x] RLS policies (4 roles: admin, security-engineer, developer, auditor)
- [x] Authentication with JWT (backend/app/auth.py)
- [x] Project management CRUD (backend/app/api/routes_projects.py)
- [x] Alert management CRUD (backend/app/api/routes_alerts.py)
- [x] API gateway middleware (backend/app/middleware.py)

## Phase 3 — Static Analysis
- [x] Semgrep integration (backend/app/services/ingestion_service.py)
- [x] CodeQL integration (backend/app/services/ingestion_service.py)
- [x] SARIF ingestion (SARIFParser)
- [x] Findings normalization
- [x] Alert deduplication (DeduplicationEngine)
- [x] CWE mapping
- [x] Ingestion pipeline (IngestionPipeline with DB persistence)
- [x] API endpoints: POST /ingest, POST /semgrep, POST /codeql

## Phase 4 — Agent Architecture
- [x] Planner agent (agents/planner/planner_agent.py)
- [x] Reachability Analyst agent (agents/reachability_analyst/reachability_agent.py)
- [x] PoC Engineer agent (agents/poc_engineer/poc_agent.py)
- [x] Refuter/Validator agent (agents/refuter/refuter_agent.py)
- [x] Reporter agent (agents/reporter/reporter_agent.py)
- [x] LLM provider layer (backend/app/llm_provider.py)
- [x] LLM manager with agent-specific config, cost tracking, execution logging
- [x] Per-agent token budgets and step limits

## Phase 5 — MCP Servers
- [x] sast-mcp (mcp_servers/sast_mcp/server.py)
- [x] sandbox-build-mcp (mcp_servers/sandbox_build_mcp/server.py)
- [x] sandbox-run-mcp (mcp_servers/sandbox_run_mcp/server.py)
- [x] exploit-proof-mcp (mcp_servers/exploit_proof_mcp/server.py)
- [x] report-mcp (mcp_servers/report_mcp/server.py)
- [x] Audit hashing on all MCP calls
- [x] Forbidden payload class enforcement

## Phase 6 — Reachability & Proof Engine
- [x] Call graph builder (backend/app/services/services.py)
- [x] Reachability tracing (backend/app/services/services.py)
- [x] Hypothesis generation (ReachabilityAnalystAgent)
- [x] PoC artifact construction (PoCEngineerAgent)
- [x] Payload validation (exploit-proof-mcp)
- [x] Evidence capture (ProofExecutionService)

## Phase 7 — Docker Sandbox
- [x] Isolated builds (BuildService)
- [x] Container lifecycle (DockerSandboxService)
- [x] Execution restrictions (CPU, memory, network, read-only, non-root)
- [x] Process monitoring (DockerSandboxService)
- [x] Filesystem snapshots (DockerSandboxService)
- [x] Automatic cleanup (DockerSandboxService)

## Phase 8 — Validation & Scoring
- [x] Independent refutation (RefuterValidatorAgent)
- [x] Differential testing (RefuterValidatorAgent)
- [x] Final verdict logic (Proven/Refuted/Unknown)
- [x] Verified severity calculation (ScoringService)
- [x] Confidence calibration (ECE, Brier, isotonic regression, temperature scaling)

## Phase 9 — Frontend
- [x] Project onboarding (Projects page)
- [x] Triage Board (Dashboard with Kanban states)
- [x] Alert Detail view (AlertDetail page)
- [x] Analytics Dashboard (Analytics page)
- [x] Admin/Governance (Admin page)
- [x] API service layer (api.ts)
- [x] TypeScript types (types/index.ts)

## Phase 10 — Reporting & Integration
- [x] Evidence bundles (report-mcp assemble_evidence_bundle)
- [x] Individual vulnerability reports (ReporterAgent)
- [x] Project-level reports
- [x] Report verification pass (ReporterAgent._verify_claims)
- [x] Complete workflow integration (backend/app/services/workflow.py)
- [x] Evidence replay (workflow.replay_proof)

## Phase 11 — Testing & Hardening
- [x] Unit tests (tests/unit/test_core.py, test_orchestrator.py)
- [x] Integration tests (tests/integration/test_workflow.py)
- [x] Security tests (tests/security/test_security.py)
- [x] 62 tests passing (59 original + 3 regression tests)
- [x] Agent failure scenarios
- [x] Access control tests (RLS roles)
- [x] Payload safety enforcement tests
- [x] API/ORM boundary regression test (no audit field leakage)

## Phase 12 — Final Delivery
- [x] Documentation (README.md, AGENTS.md, docs/architecture.md)
- [x] Deployment configuration (docker-compose.yml, Dockerfiles)
- [x] Demonstration workflow (scripts/demo.py)
- [x] Startup script (scripts/start_proveit.py)
- [x] Research evaluation framework (evaluation/)
- [x] Academic project structure

## Removed Components (Cleanup)

The following legacy directories were removed during cleanup:
- `backend/core/` → Replaced by `backend/app/` (config, logging, database, middleware, supabase_client, llm_provider)
- `backend/ingestion/` → Replaced by `backend/app/services/ingestion_service.py`
- `backend/services/` → Replaced by `backend/app/services/` (services, calibration_engine, workflow)
- `backend/agents/` → Replaced by top-level `agents/` (one package per role)
- `backend/mcp_servers/` → Replaced by top-level `mcp_servers/` (one directory per server)
- `backend/orchestrator/` → Replaced by `backend/app/services/workflow.py`
- `backend/migrations/` (Alembic) → Replaced by `supabase/migrations/0001_init_schema.sql` (schema source of truth)
- `backend/alembic.ini` → Removed (Alembic no longer used)
- `alembic` dependency → Removed from requirements.txt and pyproject.toml

## Test Results
- **62 tests passing** (unit, integration, security)
- **0 test failures**

## Infrastructure Requirements
- Docker (for sandboxed builds and execution)
- PostgreSQL 15+ (via Supabase or self-hosted)
- Python 3.11+
- Node.js 18+ / npm
- Semgrep CLI
- CodeQL CLI
- NVIDIA Nemotron API key (or compatible LLM provider)

## Known Limitations
- Backend deployment target is not yet finalized (frontend is on Vercel; backend/MCP servers/sandbox pool run via docker-compose.yml)
- Calibration requires labeled benchmark data (provisional without data)
- Frontend requires npm install and build step