"""ProveIt-SAST Models - SQLAlchemy ORM definitions.

Schema source of truth: supabase/migrations/0001_init_schema.sql
These SQLAlchemy models are a typed read/write layer ON TOP of that schema,
not an independent source of it. They must stay in sync with
supabase/migrations/ manually.
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from uuid import UUID, uuid4
from sqlalchemy import (
    Column, String, Integer, DateTime, ForeignKey, Text, JSON, Boolean,
    Enum, Index, UniqueConstraint, CheckConstraint, func
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID, JSONB
from sqlalchemy.orm import relationship, declarative_base
import enum

Base = declarative_base()


class ProjectStatus(str, enum.Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    ARCHIVED = "archived"


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class EngineType(str, enum.Enum):
    SEMGREP = "semgrep"
    CODEQL = "codeql"


class SeverityLevel(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertState(str, enum.Enum):
    NEW = "new"
    HYPOTHESIZING = "hypothesizing"
    BUILDING = "building"
    PROVING = "proving"
    PROVEN = "proven"
    REFUTED = "refuted"
    UNKNOWN = "unknown"


class ProofMode(str, enum.Enum):
    DRY_RUN = "dry_run"
    VERIFY = "verify"


class ProofResult(str, enum.Enum):
    FIRED = "fired"
    NOT_FIRED = "not_fired"
    ERRORED = "errored"


class RefutationVerdict(str, enum.Enum):
    CONFIRM = "confirm"
    REFUTE = "refute"
    INCONCLUSIVE = "inconclusive"


class FinalVerdict(str, enum.Enum):
    PROVEN = "proven"
    REFUTED = "refuted"
    UNKNOWN = "unknown"


class EvidenceKind(str, enum.Enum):
    REQUEST_RESPONSE = "request_response"
    TRANSCRIPT = "transcript"
    DIFF = "diff"
    SCREENSHOT = "screenshot"


class UserRole(str, enum.Enum):
    ADMIN = "admin"
    SECURITY_ENGINEER = "security-engineer"
    DEVELOPER = "developer"
    AUDITOR = "auditor"


class Projects(Base):
    __tablename__ = "projects"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    name = Column(String(255), nullable=False)
    repo_url = Column(Text, nullable=True)
    build_cmd = Column(Text, nullable=True)
    scope_policy = Column(JSONB, nullable=True, default={})
    owner_id = Column(PG_UUID(as_uuid=True), nullable=False)
    status = Column(Enum(ProjectStatus), default=ProjectStatus.ACTIVE)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    scan_runs = relationship("ScanRuns", back_populates="project", cascade="all, delete-orphan")
    alerts = relationship("Alerts", back_populates="project", cascade="all, delete-orphan")
    builds = relationship("Builds", back_populates="project", cascade="all, delete-orphan")
    reports = relationship("Reports", back_populates="project", cascade="all, delete-orphan")
    scope_policies = relationship("ScopePolicies", back_populates="project", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_projects_owner_id", "owner_id"),
        Index("ix_projects_status", "status"),
    )


class ScanRuns(Base):
    __tablename__ = "scan_runs"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    commit_sha = Column(String(64), nullable=False)
    engine = Column(Enum(EngineType), nullable=False)
    started_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)
    status = Column(Enum(ScanStatus), default=ScanStatus.PENDING)
    sarif_path = Column(Text, nullable=True)
    alert_count = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    project = relationship("Projects", back_populates="scan_runs")
    alerts = relationship("Alerts", back_populates="scan_run", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_scan_runs_project_id", "project_id"),
        Index("ix_scan_runs_commit_sha", "commit_sha"),
        Index("ix_scan_runs_engine", "engine"),
        Index("ix_scan_runs_status", "status"),
    )


class Alerts(Base):
    __tablename__ = "alerts"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    scan_run_id = Column(PG_UUID(as_uuid=True), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    rule_id = Column(String(255), nullable=False)
    cwe = Column(String(20), nullable=True)
    file = Column(Text, nullable=False)
    line_start = Column(Integer, nullable=False)
    line_end = Column(Integer, nullable=False)
    raw_severity = Column(Enum(SeverityLevel), nullable=False)
    message = Column(Text, nullable=True)
    data_flow_steps = Column(JSONB, nullable=True, default=list)
    dedup_group_id = Column(PG_UUID(as_uuid=True), nullable=True)
    current_state = Column(Enum(AlertState), default=AlertState.NEW)
    previous_state = Column(Enum(AlertState), nullable=True)
    assigned_agent = Column(String(50), nullable=True)
    processing_budget = Column(Integer, nullable=True)
    error_info = Column(JSONB, nullable=True)
    final_verdict_id = Column(PG_UUID(as_uuid=True), ForeignKey("verdicts.id", ondelete="SET NULL"), nullable=True)
    processing_timestamp = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    scan_run = relationship("ScanRuns", back_populates="alerts")
    project = relationship("Projects", back_populates="alerts")
    hypotheses = relationship("Hypotheses", back_populates="alert", cascade="all, delete-orphan")
    verdicts = relationship("Verdicts", back_populates="alert", cascade="all, delete-orphan")
    final_verdict = relationship("Verdicts", foreign_keys=[final_verdict_id], post_update=True)

    __table_args__ = (
        Index("ix_alerts_scan_run_id", "scan_run_id"),
        Index("ix_alerts_project_id", "project_id"),
        Index("ix_alerts_cwe", "cwe"),
        Index("ix_alerts_file", "file"),
        Index("ix_alerts_current_state", "current_state"),
        Index("ix_alerts_dedup_group_id", "dedup_group_id"),
        Index("ix_alerts_rule_id", "rule_id"),
        CheckConstraint("line_end >= line_start", name="chk_alerts_line_range"),
    )


class Hypotheses(Base):
    __tablename__ = "hypotheses"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    alert_id = Column(PG_UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    entry_point = Column(Text, nullable=True)
    path = Column(JSONB, nullable=True, default=list)
    required_inputs = Column(JSONB, nullable=True, default=list)
    candidate_bypasses = Column(JSONB, nullable=True, default=list)
    sanitizer_analysis = Column(JSONB, nullable=True, default={})
    authentication_requirements = Column(JSONB, nullable=True, default=list)
    reachability_status = Column(String(50), nullable=True)
    confidence = Column(Integer, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    alert = relationship("Alerts", back_populates="hypotheses")
    project = relationship("Projects")
    proofs = relationship("Proofs", back_populates="hypothesis", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_hypotheses_alert_id", "alert_id"),
        Index("ix_hypotheses_project_id", "project_id"),
        Index("ix_hypotheses_reachability_status", "reachability_status"),
    )


class Builds(Base):
    __tablename__ = "builds"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    commit_sha = Column(String(64), nullable=False)
    image_digest = Column(String(255), nullable=True)
    build_log_ref = Column(Text, nullable=True)
    status = Column(Enum(ScanStatus), default=ScanStatus.PENDING)
    dockerfile_path = Column(Text, nullable=True)
    buildpack_plan = Column(JSONB, nullable=True, default={})
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    project = relationship("Projects", back_populates="builds")
    proofs = relationship("Proofs", back_populates="build", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_builds_project_id", "project_id"),
        Index("ix_builds_commit_sha", "commit_sha"),
        Index("ix_builds_status", "status"),
        UniqueConstraint("project_id", "commit_sha", name="uq_builds_project_commit"),
    )


class Proofs(Base):
    __tablename__ = "proofs"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    hypothesis_id = Column(PG_UUID(as_uuid=True), ForeignKey("hypotheses.id", ondelete="CASCADE"), nullable=False)
    build_id = Column(PG_UUID(as_uuid=True), ForeignKey("builds.id", ondelete="CASCADE"), nullable=False)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    payload = Column(JSONB, nullable=True, default={})
    mode = Column(Enum(ProofMode), nullable=False)
    result = Column(Enum(ProofResult), nullable=True)
    transcript_ref = Column(Text, nullable=True)
    sandbox_id = Column(String(255), nullable=True)
    execution_started_at = Column(DateTime(timezone=True), nullable=True)
    execution_completed_at = Column(DateTime(timezone=True), nullable=True)
    validation_status = Column(String(50), nullable=True)
    safety_classification = Column(String(50), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    hypothesis = relationship("Hypotheses", back_populates="proofs")
    build = relationship("Builds", back_populates="proofs")
    project = relationship("Projects")
    refutations = relationship("Refutations", back_populates="proof", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_proofs_hypothesis_id", "hypothesis_id"),
        Index("ix_proofs_build_id", "build_id"),
        Index("ix_proofs_project_id", "project_id"),
        Index("ix_proofs_mode", "mode"),
        Index("ix_proofs_result", "result"),
    )


class Refutations(Base):
    __tablename__ = "refutations"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    proof_id = Column(PG_UUID(as_uuid=True), ForeignKey("proofs.id", ondelete="CASCADE"), nullable=False)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    verdict = Column(Enum(RefutationVerdict), nullable=False)
    reasoning = Column(Text, nullable=False)
    differential_test_result = Column(JSONB, nullable=True, default={})
    protection_analysis = Column(JSONB, nullable=True, default={})
    evidence_ref = Column(Text, nullable=True)
    final_recommendation = Column(String(20), nullable=True)
    confidence = Column(Integer, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    proof = relationship("Proofs", back_populates="refutations")
    project = relationship("Projects")

    __table_args__ = (
        Index("ix_refutations_proof_id", "proof_id"),
        Index("ix_refutations_project_id", "project_id"),
        Index("ix_refutations_verdict", "verdict"),
    )


class Verdicts(Base):
    __tablename__ = "verdicts"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    alert_id = Column(PG_UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    final_state = Column(Enum(FinalVerdict), nullable=False)
    verified_severity = Column(Enum(SeverityLevel), nullable=True)
    calibrated_confidence = Column(Integer, nullable=True)
    raw_confidence = Column(Integer, nullable=True)
    scoring_explanation = Column(Text, nullable=True)
    cwe_base_severity = Column(Enum(SeverityLevel), nullable=True)
    demonstrated_impact = Column(JSONB, nullable=True, default={})
    reachability_constraints = Column(JSONB, nullable=True, default={})
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    alert = relationship("Alerts", back_populates="verdicts")
    project = relationship("Projects")

    __table_args__ = (
        Index("ix_verdicts_alert_id", "alert_id"),
        Index("ix_verdicts_project_id", "project_id"),
        Index("ix_verdicts_final_state", "final_state"),
        Index("ix_verdicts_verified_severity", "verified_severity"),
    )


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    owner_type = Column(String(50), nullable=False)
    owner_id = Column(PG_UUID(as_uuid=True), nullable=False)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    kind = Column(Enum(EvidenceKind), nullable=False)
    storage_path = Column(Text, nullable=False)
    content_hash = Column(String(64), nullable=False)
    size_bytes = Column(Integer, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    project = relationship("Projects")

    __table_args__ = (
        Index("ix_evidence_owner_type_owner_id", "owner_type", "owner_id"),
        Index("ix_evidence_project_id", "project_id"),
        Index("ix_evidence_kind", "kind"),
        Index("ix_evidence_content_hash", "content_hash"),
    )


class Reports(Base):
    __tablename__ = "reports"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    alert_id = Column(PG_UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    markdown_body = Column(Text, nullable=False)
    executive_summary = Column(Text, nullable=True)
    generated_at = Column(DateTime(timezone=True), server_default=func.now())
    verification_passed = Column(Boolean, default=False)
    evidence_references = Column(JSONB, nullable=True, default=list)

    project = relationship("Projects", back_populates="reports")
    alert = relationship("Alerts")

    __table_args__ = (
        Index("ix_reports_project_id", "project_id"),
        Index("ix_reports_alert_id", "alert_id"),
        Index("ix_reports_generated_at", "generated_at"),
    )


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    actor = Column(String(255), nullable=False)
    action = Column(String(100), nullable=False)
    target_table = Column(String(50), nullable=False)
    target_id = Column(PG_UUID(as_uuid=True), nullable=True)
    prev_hash = Column(String(64), nullable=True)
    hash = Column(String(64), nullable=False)
    details = Column(JSONB, nullable=True, default={})
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_audit_log_target_table_target_id", "target_table", "target_id"),
        Index("ix_audit_log_actor", "actor"),
        Index("ix_audit_log_action", "action"),
        Index("ix_audit_log_created_at", "created_at"),
    )


class ScopePolicies(Base):
    __tablename__ = "scope_policies"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    project_id = Column(PG_UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    allowed_paths = Column(JSONB, nullable=True, default=list)
    forbidden_payload_classes = Column(JSONB, nullable=True, default=list)
    max_proofs_per_run = Column(Integer, default=10)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    project = relationship("Projects", back_populates="scope_policies")

    __table_args__ = (
        Index("ix_scope_policies_project_id", "project_id"),
        UniqueConstraint("project_id", name="uq_scope_policies_project_id"),
    )