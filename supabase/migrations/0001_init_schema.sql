-- =============================================================================
# ProveIt-SAST Supabase Migration - Initial Schema with RLS Policies
-- =============================================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create enum types
CREATE TYPE project_status AS ENUM ('active', 'inactive', 'archived');
CREATE TYPE scan_status AS ENUM ('pending', 'running', 'completed', 'failed', 'cancelled');
CREATE TYPE engine_type AS ENUM ('semgrep', 'codeql');
CREATE TYPE severity_level AS ENUM ('info', 'low', 'medium', 'high', 'critical');
CREATE TYPE alert_state AS ENUM ('new', 'hypothesizing', 'building', 'proving', 'proven', 'refuted', 'unknown');
CREATE TYPE proof_mode AS ENUM ('dry_run', 'verify');
CREATE TYPE proof_result AS ENUM ('fired', 'not_fired', 'errored');
CREATE TYPE refutation_verdict AS ENUM ('confirm', 'refute', 'inconclusive');
CREATE TYPE final_verdict AS ENUM ('proven', 'refuted', 'unknown');
CREATE TYPE evidence_kind AS ENUM ('request_response', 'transcript', 'diff', 'screenshot');
CREATE TYPE user_role AS ENUM ('admin', 'security-engineer', 'developer', 'auditor');

-- Projects table
CREATE TABLE projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    repo_url TEXT,
    build_cmd TEXT,
    scope_policy JSONB DEFAULT '{}'::jsonb,
    owner_id UUID NOT NULL,
    status project_status DEFAULT 'active',
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);

-- Scan runs table
CREATE TABLE scan_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    commit_sha VARCHAR(64) NOT NULL,
    engine engine_type NOT NULL,
    started_at TIMESTAMPTZ DEFAULT now(),
    completed_at TIMESTAMPTZ,
    status scan_status DEFAULT 'pending',
    sarif_path TEXT,
    alert_count INTEGER DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);

-- Alerts table
CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_run_id UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    rule_id VARCHAR(255) NOT NULL,
    cwe VARCHAR(20),
    file TEXT NOT NULL,
    line_start INTEGER NOT NULL,
    line_end INTEGER NOT NULL,
    raw_severity severity_level NOT NULL,
    message TEXT,
    data_flow_steps JSONB DEFAULT '[]'::jsonb,
    dedup_group_id UUID,
    current_state alert_state DEFAULT 'new',
    previous_state alert_state,
    assigned_agent VARCHAR(50),
    processing_budget INTEGER,
    error_info JSONB,
    final_verdict_id UUID REFERENCES verdicts(id) ON DELETE SET NULL,
    processing_timestamp TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now(),
    CONSTRAINT chk_alerts_line_range CHECK (line_end >= line_start)
);

-- Hypotheses table
CREATE TABLE hypotheses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    entry_point TEXT,
    path JSONB DEFAULT '[]'::jsonb,
    required_inputs JSONB DEFAULT '[]'::jsonb,
    candidate_bypasses JSONB DEFAULT '[]'::jsonb,
    sanitizer_analysis JSONB DEFAULT '{}'::jsonb,
    authentication_requirements JSONB DEFAULT '[]'::jsonb,
    reachability_status VARCHAR(50),
    confidence INTEGER,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);

-- Builds table
CREATE TABLE builds (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    commit_sha VARCHAR(64) NOT NULL,
    image_digest VARCHAR(255),
    build_log_ref TEXT,
    status scan_status DEFAULT 'pending',
    dockerfile_path TEXT,
    buildpack_plan JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now(),
    CONSTRAINT uq_builds_project_commit UNIQUE (project_id, commit_sha)
);

-- Proofs table
CREATE TABLE proofs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hypothesis_id UUID NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
    build_id UUID NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    payload JSONB DEFAULT '{}'::jsonb,
    mode proof_mode NOT NULL,
    result proof_result,
    transcript_ref TEXT,
    sandbox_id VARCHAR(255),
    execution_started_at TIMESTAMPTZ,
    execution_completed_at TIMESTAMPTZ,
    validation_status VARCHAR(50),
    safety_classification VARCHAR(50),
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);

-- Refutations table
CREATE TABLE refutations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    proof_id UUID NOT NULL REFERENCES proofs(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    verdict refutation_verdict NOT NULL,
    reasoning TEXT NOT NULL,
    differential_test_result JSONB DEFAULT '{}'::jsonb,
    protection_analysis JSONB DEFAULT '{}'::jsonb,
    evidence_ref TEXT,
    final_recommendation VARCHAR(20),
    confidence INTEGER,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);

-- Verdicts table
CREATE TABLE verdicts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    final_state final_verdict NOT NULL,
    verified_severity severity_level,
    calibrated_confidence INTEGER,
    raw_confidence INTEGER,
    scoring_explanation TEXT,
    cwe_base_severity severity_level,
    demonstrated_impact JSONB DEFAULT '{}'::jsonb,
    reachability_constraints JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);

-- Evidence table
CREATE TABLE evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_type VARCHAR(50) NOT NULL,
    owner_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind evidence_kind NOT NULL,
    storage_path TEXT NOT NULL,
    content_hash VARCHAR(64) NOT NULL,
    size_bytes INTEGER,
    created_at TIMESTAMPTZ DEFAULT now()
);

-- Reports table
CREATE TABLE reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    alert_id UUID REFERENCES alerts(id) ON DELETE SET NULL,
    markdown_body TEXT NOT NULL,
    executive_summary TEXT,
    generated_at TIMESTAMPTZ DEFAULT now(),
    verification_passed BOOLEAN DEFAULT false,
    evidence_references JSONB DEFAULT '[]'::jsonb
);

-- Audit log table
CREATE TABLE audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor VARCHAR(255) NOT NULL,
    action VARCHAR(100) NOT NULL,
    target_table VARCHAR(50) NOT NULL,
    target_id UUID,
    prev_hash VARCHAR(64),
    hash VARCHAR(64) NOT NULL,
    details JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ DEFAULT now()
);

-- Scope policies table
CREATE TABLE scope_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    allowed_paths JSONB DEFAULT '[]'::jsonb,
    forbidden_payload_classes JSONB DEFAULT '[]'::jsonb,
    max_proofs_per_run INTEGER DEFAULT 10,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now(),
    CONSTRAINT uq_scope_policies_project_id UNIQUE (project_id)
);

-- =============================================================================
-- Row-Level Security Policies
-- =============================================================================

-- Enable RLS on all tables
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE hypotheses ENABLE ROW LEVEL SECURITY;
ALTER TABLE builds ENABLE ROW LEVEL SECURITY;
ALTER TABLE proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE refutations ENABLE ROW LEVEL SECURITY;
ALTER TABLE verdicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE scope_policies ENABLE ROW LEVEL SECURITY;

-- Admin: full access only to their own projects
CREATE POLICY admin_all ON projects FOR ALL TO admin
    USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());
CREATE POLICY admin_all_scan_runs ON scan_runs FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_alerts ON alerts FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_hypotheses ON hypotheses FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_builds ON builds FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_proofs ON proofs FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_refutations ON refutations FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_verdicts ON verdicts FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_evidence ON evidence FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_reports ON reports FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()));
CREATE POLICY admin_all_audit_log ON audit_log FOR ALL TO admin
    USING (actor = auth.uid()::text) WITH CHECK (actor = auth.uid()::text);
CREATE POLICY admin_all_scope_policies ON scope_policies FOR ALL TO admin
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()));

-- Security engineer: full access to their own projects
CREATE POLICY seceng_projects ON projects FOR ALL TO security-engineer
    USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());
CREATE POLICY seceng_scan_runs ON scan_runs FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_alerts ON alerts FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_hypotheses ON hypotheses FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_builds ON builds FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_proofs ON proofs FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_refutations ON refutations FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_verdicts ON verdicts FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_evidence ON evidence FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_reports ON reports FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_scope_policies ON scope_policies FOR ALL TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()))
    WITH CHECK (EXISTS (SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()));
CREATE POLICY seceng_audit_log ON audit_log FOR SELECT TO security-engineer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id::text = audit_log.target_id::text AND p.owner_id = auth.uid()));

-- Developer: read access to their own projects
CREATE POLICY dev_projects ON projects FOR SELECT TO developer USING (owner_id = auth.uid());
CREATE POLICY dev_scan_runs ON scan_runs FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_alerts ON alerts FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_hypotheses ON hypotheses FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_builds ON builds FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_proofs ON proofs FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_refutations ON refutations FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_verdicts ON verdicts FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_evidence ON evidence FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_reports ON reports FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_scope_policies ON scope_policies FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()));
CREATE POLICY dev_audit_log ON audit_log FOR SELECT TO developer
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id::text = audit_log.target_id::text AND p.owner_id = auth.uid()));

-- Auditor: read-only access to their own projects
CREATE POLICY auditor_projects ON projects FOR SELECT TO auditor USING (owner_id = auth.uid());
CREATE POLICY auditor_scan_runs ON scan_runs FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_alerts ON alerts FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_hypotheses ON hypotheses FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_builds ON builds FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_proofs ON proofs FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_refutations ON refutations FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_verdicts ON verdicts FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_evidence ON evidence FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_reports ON reports FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()));
CREATE POLICY auditor_audit_log ON audit_log FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id::text = audit_log.target_id::text AND p.owner_id = auth.uid()));
CREATE POLICY auditor_scope_policies ON scope_policies FOR SELECT TO auditor
    USING (EXISTS (SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()));