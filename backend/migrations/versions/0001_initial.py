"""ProveIt-SAST Database Migration - Initial Schema with RLS Policies."""

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


def upgrade() -> None:
    # Create enum types
    op.execute("CREATE TYPE project_status AS ENUM ('active', 'inactive', 'archived')")
    op.execute("CREATE TYPE scan_status AS ENUM ('pending', 'running', 'completed', 'failed', 'cancelled')")
    op.execute("CREATE TYPE engine_type AS ENUM ('semgrep', 'codeql')")
    op.execute("CREATE TYPE severity_level AS ENUM ('info', 'low', 'medium', 'high', 'critical')")
    op.execute("CREATE TYPE alert_state AS ENUM ('new', 'hypothesizing', 'building', 'proving', 'proven', 'refuted', 'unknown')")
    op.execute("CREATE TYPE proof_mode AS ENUM ('dry_run', 'verify')")
    op.execute("CREATE TYPE proof_result AS ENUM ('fired', 'not_fired', 'errored')")
    op.execute("CREATE TYPE refutation_verdict AS ENUM ('confirm', 'refute', 'inconclusive')")
    op.execute("CREATE TYPE final_verdict AS ENUM ('proven', 'refuted', 'unknown')")
    op.execute("CREATE TYPE evidence_kind AS ENUM ('request_response', 'transcript', 'diff', 'screenshot')")
    op.execute("CREATE TYPE user_role AS ENUM ('admin', 'security-engineer', 'developer', 'auditor')")

    # Projects table
    op.create_table(
        "projects",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("repo_url", sa.Text(), nullable=True),
        sa.Column("build_cmd", sa.Text(), nullable=True),
        sa.Column("scope_policy", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", postgresql.ENUM("project_status", name="project_status", create_type=False), server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_projects_owner_id", "projects", ["owner_id"])
    op.create_index("ix_projects_status", "projects", ["status"])

    # Scan runs table
    op.create_table(
        "scan_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("commit_sha", sa.String(64), nullable=False),
        sa.Column("engine", postgresql.ENUM("engine_type", name="engine_type", create_type=False), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", postgresql.ENUM("scan_status", name="scan_status", create_type=False), server_default="pending"),
        sa.Column("sarif_path", sa.Text(), nullable=True),
        sa.Column("alert_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_scan_runs_project_id", "scan_runs", ["project_id"])
    op.create_index("ix_scan_runs_commit_sha", "scan_runs", ["commit_sha"])
    op.create_index("ix_scan_runs_engine", "scan_runs", ["engine"])
    op.create_index("ix_scan_runs_status", "scan_runs", ["status"])

    # Alerts table
    op.create_table(
        "alerts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_id", sa.String(255), nullable=False),
        sa.Column("cwe", sa.String(20), nullable=True),
        sa.Column("file", sa.Text(), nullable=False),
        sa.Column("line_start", sa.Integer(), nullable=False),
        sa.Column("line_end", sa.Integer(), nullable=False),
        sa.Column("raw_severity", postgresql.ENUM("severity_level", name="severity_level", create_type=False), nullable=False),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("data_flow_steps", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'[]'::jsonb")),
        sa.Column("dedup_group_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("current_state", postgresql.ENUM("alert_state", name="alert_state", create_type=False), server_default="new"),
        sa.Column("previous_state", postgresql.ENUM("alert_state", name="alert_state", create_type=False), nullable=True),
        sa.Column("assigned_agent", sa.String(50), nullable=True),
        sa.Column("processing_budget", sa.Integer(), nullable=True),
        sa.Column("error_info", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("final_verdict_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("verdicts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("processing_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_alerts_scan_run_id", "alerts", ["scan_run_id"])
    op.create_index("ix_alerts_project_id", "alerts", ["project_id"])
    op.create_index("ix_alerts_cwe", "alerts", ["cwe"])
    op.create_index("ix_alerts_file", "alerts", ["file"])
    op.create_index("ix_alerts_current_state", "alerts", ["current_state"])
    op.create_index("ix_alerts_dedup_group_id", "alerts", ["dedup_group_id"])
    op.create_index("ix_alerts_rule_id", "alerts", ["rule_id"])
    op.create_check_constraint("chk_alerts_line_range", "alerts", "line_end >= line_start")

    # Hypotheses table
    op.create_table(
        "hypotheses",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("entry_point", sa.Text(), nullable=True),
        sa.Column("path", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'[]'::jsonb")),
        sa.Column("required_inputs", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'[]'::jsonb")),
        sa.Column("candidate_bypasses", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'[]'::jsonb")),
        sa.Column("sanitizer_analysis", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("authentication_requirements", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'[]'::jsonb")),
        sa.Column("reachability_status", sa.String(50), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_hypotheses_alert_id", "hypotheses", ["alert_id"])
    op.create_index("ix_hypotheses_project_id", "hypotheses", ["project_id"])
    op.create_index("ix_hypotheses_reachability_status", "hypotheses", ["reachability_status"])

    # Builds table
    op.create_table(
        "builds",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("commit_sha", sa.String(64), nullable=False),
        sa.Column("image_digest", sa.String(255), nullable=True),
        sa.Column("build_log_ref", sa.Text(), nullable=True),
        sa.Column("status", postgresql.ENUM("scan_status", name="scan_status", create_type=False), server_default="pending"),
        sa.Column("dockerfile_path", sa.Text(), nullable=True),
        sa.Column("buildpack_plan", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_builds_project_id", "builds", ["project_id"])
    op.create_index("ix_builds_commit_sha", "builds", ["commit_sha"])
    op.create_index("ix_builds_status", "builds", ["status"])
    op.create_unique_constraint("uq_builds_project_commit", "builds", ["project_id", "commit_sha"])

    # Proofs table
    op.create_table(
        "proofs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("hypothesis_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("hypotheses.id", ondelete="CASCADE"), nullable=False),
        sa.Column("build_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("builds.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("mode", postgresql.ENUM("proof_mode", name="proof_mode", create_type=False), nullable=False),
        sa.Column("result", postgresql.ENUM("proof_result", name="proof_result", create_type=False), nullable=True),
        sa.Column("transcript_ref", sa.Text(), nullable=True),
        sa.Column("sandbox_id", sa.String(255), nullable=True),
        sa.Column("execution_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("execution_completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("validation_status", sa.String(50), nullable=True),
        sa.Column("safety_classification", sa.String(50), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_proofs_hypothesis_id", "proofs", ["hypothesis_id"])
    op.create_index("ix_proofs_build_id", "proofs", ["build_id"])
    op.create_index("ix_proofs_project_id", "proofs", ["project_id"])
    op.create_index("ix_proofs_mode", "proofs", ["mode"])
    op.create_index("ix_proofs_result", "proofs", ["result"])

    # Refutations table
    op.create_table(
        "refutations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("proof_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("proofs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("verdict", postgresql.ENUM("refutation_verdict", name="refutation_verdict", create_type=False), nullable=False),
        sa.Column("reasoning", sa.Text(), nullable=False),
        sa.Column("differential_test_result", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("protection_analysis", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("evidence_ref", sa.Text(), nullable=True),
        sa.Column("final_recommendation", sa.String(20), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_refutations_proof_id", "refutations", ["proof_id"])
    op.create_index("ix_refutations_project_id", "refutations", ["project_id"])
    op.create_index("ix_refutations_verdict", "refutations", ["verdict"])

    # Verdicts table
    op.create_table(
        "verdicts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("final_state", postgresql.ENUM("final_verdict", name="final_verdict", create_type=False), nullable=False),
        sa.Column("verified_severity", postgresql.ENUM("severity_level", name="severity_level", create_type=False), nullable=True),
        sa.Column("calibrated_confidence", sa.Integer(), nullable=True),
        sa.Column("raw_confidence", sa.Integer(), nullable=True),
        sa.Column("scoring_explanation", sa.Text(), nullable=True),
        sa.Column("cwe_base_severity", postgresql.ENUM("severity_level", name="severity_level", create_type=False), nullable=True),
        sa.Column("demonstrated_impact", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("reachability_constraints", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_verdicts_alert_id", "verdicts", ["alert_id"])
    op.create_index("ix_verdicts_project_id", "verdicts", ["project_id"])
    op.create_index("ix_verdicts_final_state", "verdicts", ["final_state"])
    op.create_index("ix_verdicts_verified_severity", "verdicts", ["verified_severity"])

    # Evidence table
    op.create_table(
        "evidence",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("owner_type", sa.String(50), nullable=False),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", postgresql.ENUM("evidence_kind", name="evidence_kind", create_type=False), nullable=False),
        sa.Column("storage_path", sa.Text(), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_evidence_owner_type_owner_id", "evidence", ["owner_type", "owner_id"])
    op.create_index("ix_evidence_project_id", "evidence", ["project_id"])
    op.create_index("ix_evidence_kind", "evidence", ["kind"])
    op.create_index("ix_evidence_content_hash", "evidence", ["content_hash"])

    # Reports table
    op.create_table(
        "reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("markdown_body", sa.Text(), nullable=False),
        sa.Column("executive_summary", sa.Text(), nullable=True),
        sa.Column("generated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("verification_passed", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("evidence_references", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'[]'::jsonb")),
    )
    op.create_index("ix_reports_project_id", "reports", ["project_id"])
    op.create_index("ix_reports_alert_id", "reports", ["alert_id"])
    op.create_index("ix_reports_generated_at", "reports", ["generated_at"])

    # Audit log table
    op.create_table(
        "audit_log",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("actor", sa.String(255), nullable=False),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("target_table", sa.String(50), nullable=False),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("prev_hash", sa.String(64), nullable=True),
        sa.Column("hash", sa.String(64), nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_audit_log_target_table_target_id", "audit_log", ["target_table", "target_id"])
    op.create_index("ix_audit_log_actor", "audit_log", ["actor"])
    op.create_index("ix_audit_log_action", "audit_log", ["action"])
    op.create_index("ix_audit_log_created_at", "audit_log", ["created_at"])

    # Scope policies table
    op.create_table(
        "scope_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("allowed_paths", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'[]'::jsonb")),
        sa.Column("forbidden_payload_classes", postgresql.JSONB(astext_type=sa.Text()), nullable=True, server_default=sa.text("'[]'::jsonb")),
        sa.Column("max_proofs_per_run", sa.Integer(), server_default="10", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_scope_policies_project_id", "scope_policies", ["project_id"])
    op.create_unique_constraint("uq_scope_policies_project_id", "scope_policies", ["project_id"])


def downgrade() -> None:
    op.drop_table("scope_policies")
    op.drop_table("audit_log")
    op.drop_table("reports")
    op.drop_table("evidence")
    op.drop_table("verdicts")
    op.drop_table("refutations")
    op.drop_table("proofs")
    op.drop_table("builds")
    op.drop_table("hypotheses")
    op.drop_table("alerts")
    op.drop_table("scan_runs")
    op.drop_table("projects")

    op.execute("DROP TYPE IF EXISTS user_role")
    op.execute("DROP TYPE IF EXISTS evidence_kind")
    op.execute("DROP TYPE IF EXISTS final_verdict")
    op.execute("DROP TYPE IF EXISTS refutation_verdict")
    op.execute("DROP TYPE IF EXISTS proof_result")
    op.execute("DROP TYPE IF EXISTS proof_mode")
    op.execute("DROP TYPE IF EXISTS alert_state")
    op.execute("DROP TYPE IF EXISTS severity_level")
    op.execute("DROP TYPE IF EXISTS engine_type")
    op.execute("DROP TYPE IF EXISTS scan_status")
    op.execute("DROP TYPE IF EXISTS project_status")


# =============================================================================
# Row-Level Security (RLS) Policies
# =============================================================================

# Note: RLS policies are applied via SQL executed after migration.
# See sql/rls_policies.sql for the full policy definitions.

