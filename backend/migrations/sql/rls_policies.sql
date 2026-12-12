-- =============================================================================
# ProveIt-SAST Row-Level Security (RLS) Policies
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

-- =============================================================================
-- Role: admin
-- =============================================================================

-- Admin: full access to all tables
CREATE POLICY admin_all_projects ON projects
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_scan_runs ON scan_runs
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_alerts ON alerts
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_hypotheses ON hypotheses
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_builds ON builds
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_proofs ON proofs
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_refutations ON refutations
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_verdicts ON verdicts
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_evidence ON evidence
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_reports ON reports
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_audit_log ON audit_log
    FOR ALL TO admin USING (true) WITH CHECK (true);

CREATE POLICY admin_all_scope_policies ON scope_policies
    FOR ALL TO admin USING (true) WITH CHECK (true);

-- =============================================================================
-- Role: security-engineer
-- =============================================================================

-- Security engineer: full access to their own projects, read on all
CREATE POLICY seceng_projects ON projects
    FOR ALL TO security-engineer
    USING (owner_id = auth.uid() OR EXISTS (
        SELECT 1 FROM projects p WHERE p.id = projects.id AND p.owner_id = auth.uid()
    )) WITH CHECK (owner_id = auth.uid());

CREATE POLICY seceng_scan_runs ON scan_runs
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_alerts ON alerts
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_hypotheses ON hypotheses
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_builds ON builds
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_proofs ON proofs
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_refutations ON refutations
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_verdicts ON verdicts
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_evidence ON evidence
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_reports ON reports
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY seceng_audit_log ON audit_log
    FOR SELECT TO security-engineer
    USING (true);

CREATE POLICY seceng_scope_policies ON scope_policies
    FOR ALL TO security-engineer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()
    )) WITH CHECK (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()
    ));

-- =============================================================================
-- Role: developer
-- =============================================================================

-- Developer: read access to their own projects
CREATE POLICY dev_projects ON projects
    FOR SELECT TO developer
    USING (owner_id = auth.uid());

CREATE POLICY dev_scan_runs ON scan_runs
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = scan_runs.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_alerts ON alerts
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = alerts.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_hypotheses ON hypotheses
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = hypotheses.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_builds ON builds
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = builds.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_proofs ON proofs
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = proofs.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_refutations ON refutations
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = refutations.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_verdicts ON verdicts
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = verdicts.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_evidence ON evidence
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = evidence.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_reports ON reports
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = reports.project_id AND p.owner_id = auth.uid()
    ));

CREATE POLICY dev_audit_log ON audit_log
    FOR SELECT TO developer
    USING (true);

CREATE POLICY dev_scope_policies ON scope_policies
    FOR SELECT TO developer
    USING (EXISTS (
        SELECT 1 FROM projects p WHERE p.id = scope_policies.project_id AND p.owner_id = auth.uid()
    ));

-- =============================================================================
-- Role: auditor
-- =============================================================================

-- Auditor: read-only access across all tables
CREATE POLICY auditor_projects ON projects FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_scan_runs ON scan_runs FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_alerts ON alerts FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_hypotheses ON hypotheses FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_builds ON builds FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_proofs ON proofs FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_refutations ON refutations FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_verdicts ON verdicts FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_evidence ON evidence FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_reports ON reports FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_audit_log ON audit_log FOR SELECT TO auditor USING (true);
CREATE POLICY auditor_scope_policies ON scope_policies FOR SELECT TO auditor USING (true);