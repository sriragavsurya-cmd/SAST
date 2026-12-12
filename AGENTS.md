# ProveIt-SAST Implementation Checklist

Track completion of every architectural component from the PDF specification.

## Phase 1 — Architecture & Project Foundation
- [x] Directory structure created
- [x] .env.example configuration
- [x] Python dependencies (requirements.txt)
- [x] Frontend package.json
- [x] Docker Compose orchestration
- [x] Core config module (core/config.py)
- [x] Structured logging (core/logging.py)
- [x] Database models (models/database.py)
- [x] Database connection (core/database.py)
- [x] Alembic migration (0001_initial.py)
- [x] RLS policies (migrations/sql/rls_policies.sql)
- [x] API schemas (api_gateway/schemas.py)
- [x] API gateway main app (api_gateway/main.py)
- [x] Auth module (api_gateway/auth.py)
- [x] Route modules (projects, scans, alerts, orchestrator, evidence, reports, analytics, mcp)
- [x] MCP base class (mcp_servers/base.py)
- [x] Agent base class + 5 agents (agents/agents.py)
- [x] Ingestion service (ingestion/ingestion.py)
- [x] Core services (services/services.py)
- [x] Frontend types, services, App, pages, layout
- [x] Frontend config (vite.config.ts, tsconfig.json, tailwind.config.js)

## Phase 2 — Database & Backend
- [x] Supabase client integration (core/supabase_client.py)
- [x] Alembic env.py (migrations/env.py)
- [x] RLS policies (migrations/sql/rls_policies.sql)
- [x] Authentication with JWT (api_gateway/auth.py)
- [x] Project management CRUD (routes_projects.py)
- [x] Alert management CRUD (routes_alerts.py)
- [x] API gateway middleware (rate limiting, security headers, request logging)

## Phase 3 — Static Analysis
- [x] Semgrep integration (ingestion/ingestion.py)
- [x] CodeQL integration (ingestion/ingestion.py)
- [x] SARIF ingestion (SARIFParser)
- [x] Findings normalization
- [x] Alert deduplication (DeduplicationEngine)
- [x] CWE mapping
- [x] Ingestion pipeline (IngestionPipeline with DB persistence)
- [x] API endpoints: POST /ingest, POST /semgrep, POST /codeql

## Phase 4 — Agent Architecture
- [x] Planner agent
- [x] Reachability Analyst agent
- [x] PoC Engineer agent
- [x] Refuter/Validator agent
- [x] Reporter agent
- [x] LLM provider layer (NVIDIA Nemotron + Mock provider)
- [x] LLM manager with agent-specific config, cost tracking, execution logging
- [x] Per-agent token budgets and step limits

## Phase 5 — MCP Servers
- [x] sast-mcp (run_scan, get_alerts, build_callgraph, query_reachability)
- [x] sandbox-build-mcp (resolve_build, build_image)
- [x] sandbox-run-mcp (start_sandbox, stop_sandbox, inspect_sandbox)
- [x] exploit-proof-mcp (validate_payload, execute_proof, diff_state)
- [x] report-mcp (map_cwe, score_cvss, assemble_evidence_bundle)
- [x] Audit hashing on all MCP calls
- [x] Forbidden payload class enforcement (exploit-proof-mcp)

## Phase 6 — Reachability & Proof Engine
- [x] Call graph builder (services/services.py)
- [x] Reachability tracing (services/services.py)
- [x] Hypothesis generation (ReachabilityAnalystAgent)
- [x] PoC artifact construction (PoCEngineerAgent)
- [x] Payload validation (exploit-proof-mcp)
- [x] Evidence capture (services/services.py)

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
- [x] Complete workflow integration (services/workflow.py)
- [x] Evidence replay (workflow.replay_proof)

## Phase 11 — Testing & Hardening
- [x] Unit tests (tests/unit/test_core.py, test_orchestrator.py)
- [x] Integration tests (tests/integration/test_workflow.py)
- [x] Security tests (tests/security/test_security.py)
- [x] 59 tests passing
- [x] Agent failure scenarios
- [x] Access control tests (RLS roles)
- [x] Payload safety enforcement tests

## Phase 12 — Final Delivery
- [x] Documentation (README.md, AGENTS.md)
- [x] Deployment configuration (docker-compose.yml, Dockerfiles)
- [x] Demonstration workflow (scripts/demo.py)
- [x] Startup script (scripts/start_proveit.py)
- [x] Research evaluation framework (calibration_engine.py)
- [x] Academic project structure

## Test Results
- **59 tests passing** (unit, integration, security)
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
- MCP servers simulate Docker/sandbox execution (production requires Docker socket access via DockerSandboxService)
- Authentication uses JWT placeholder (production requires Supabase Auth integration)
- Calibration requires labeled benchmark data (marked as provisional without data)
- Frontend requires npm install and build step