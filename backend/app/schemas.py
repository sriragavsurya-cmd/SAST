"""ProveIt-SAST API Schemas - Pydantic models for request/response validation."""

from datetime import datetime
from typing import Optional, List, Dict, Any, Union
from uuid import UUID
from pydantic import BaseModel, Field, ConfigDict
from enum import Enum


# =============================================================================
# Enums
# =============================================================================

class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class EngineType(str, Enum):
    SEMGREP = "semgrep"
    CODEQL = "codeql"


class SeverityLevel(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertState(str, Enum):
    NEW = "new"
    HYPOTHESIZING = "hypothesizing"
    BUILDING = "building"
    PROVING = "proving"
    PROVEN = "proven"
    REFUTED = "refuted"
    UNKNOWN = "unknown"


class ProofMode(str, Enum):
    DRY_RUN = "dry_run"
    VERIFY = "verify"


class ProofResult(str, Enum):
    FIRED = "fired"
    NOT_FIRED = "not_fired"
    ERRORED = "errored"


class RefutationVerdict(str, Enum):
    CONFIRM = "confirm"
    REFUTE = "refute"
    INCONCLUSIVE = "inconclusive"


class FinalVerdict(str, Enum):
    PROVEN = "proven"
    REFUTED = "refuted"
    UNKNOWN = "unknown"


class EvidenceKind(str, Enum):
    REQUEST_RESPONSE = "request_response"
    TRANSCRIPT = "transcript"
    DIFF = "diff"
    SCREENSHOT = "screenshot"


class UserRole(str, Enum):
    ADMIN = "admin"
    SECURITY_ENGINEER = "security-engineer"
    DEVELOPER = "developer"
    AUDITOR = "auditor"


# =============================================================================
# Projects
# =============================================================================

class ProjectBase(BaseModel):
    name: str = Field(..., min=1, max=255)
    repo_url: Optional[str] = None
    build_cmd: Optional[str] = None
    scope_policy: Optional[Dict[str, Any]] = None
    owner_id: UUID


class ProjectCreate(BaseModel):
    name: str = Field(..., min=1, max=255)
    repo_url: Optional[str] = None
    build_cmd: Optional[str] = None
    scope_policy: Optional[Dict[str, Any]] = None
    owner_id: Optional[UUID] = None


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(None, min=1, max=255)
    repo_url: Optional[str] = None
    build_cmd: Optional[str] = None
    scope_policy: Optional[Dict[str, Any]] = None
    status: Optional[str] = None


class ProjectResponse(ProjectBase):
    id: UUID
    status: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Scan Runs
# =============================================================================

class ScanRunBase(BaseModel):
    project_id: UUID
    commit_sha: str = Field(..., min=1, max=64)
    engine: EngineType


class ScanRunCreate(ScanRunBase):
    pass


class ScanRunResponse(ScanRunBase):
    id: UUID
    started_at: datetime
    completed_at: Optional[datetime] = None
    status: ScanStatus
    sarif_path: Optional[str] = None
    alert_count: int
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Alerts
# =============================================================================

class AlertBase(BaseModel):
    scan_run_id: UUID
    project_id: UUID
    rule_id: str = Field(..., min=1, max=255)
    cwe: Optional[str] = Field(None, max=20)
    file: str
    line_start: int
    line_end: int
    raw_severity: SeverityLevel
    message: Optional[str] = None
    data_flow_steps: Optional[List[Dict[str, Any]]] = None
    dedup_group_id: Optional[UUID] = None


class AlertCreate(AlertBase):
    pass


class AlertUpdate(BaseModel):
    current_state: Optional[AlertState] = None
    previous_state: Optional[AlertState] = None
    assigned_agent: Optional[str] = None
    processing_budget: Optional[int] = None
    error_info: Optional[Dict[str, Any]] = None
    final_verdict_id: Optional[UUID] = None
    processing_timestamp: Optional[datetime] = None


class AlertResponse(AlertBase):
    id: UUID
    current_state: AlertState
    previous_state: Optional[AlertState] = None
    assigned_agent: Optional[str] = None
    processing_budget: Optional[int] = None
    error_info: Optional[Dict[str, Any]] = None
    final_verdict_id: Optional[UUID] = None
    processing_timestamp: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Hypotheses
# =============================================================================

class HypothesisBase(BaseModel):
    alert_id: UUID
    project_id: UUID
    entry_point: Optional[str] = None
    path: Optional[List[Dict[str, Any]]] = None
    required_inputs: Optional[List[Dict[str, Any]]] = None
    candidate_bypasses: Optional[List[Dict[str, Any]]] = None
    sanitizer_analysis: Optional[Dict[str, Any]] = None
    authentication_requirements: Optional[List[Dict[str, Any]]] = None
    reachability_status: Optional[str] = None
    confidence: Optional[int] = Field(None, ge=0, le=100)


class HypothesisCreate(HypothesisBase):
    pass


class HypothesisResponse(HypothesisBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Builds
# =============================================================================

class BuildBase(BaseModel):
    project_id: UUID
    commit_sha: str = Field(..., min=1, max=64)
    image_digest: Optional[str] = None
    build_log_ref: Optional[str] = None
    status: ScanStatus = ScanStatus.PENDING
    dockerfile_path: Optional[str] = None
    buildpack_plan: Optional[Dict[str, Any]] = None


class BuildCreate(BuildBase):
    pass


class BuildResponse(BuildBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Proofs
# =============================================================================

class ProofBase(BaseModel):
    hypothesis_id: UUID
    build_id: UUID
    project_id: UUID
    payload: Optional[Dict[str, Any]] = None
    mode: ProofMode
    result: Optional[ProofResult] = None
    transcript_ref: Optional[str] = None
    sandbox_id: Optional[str] = None
    validation_status: Optional[str] = None
    safety_classification: Optional[str] = None


class ProofCreate(ProofBase):
    pass


class ProofResponse(ProofBase):
    id: UUID
    execution_started_at: Optional[datetime] = None
    execution_completed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Refutations
# =============================================================================

class RefutationBase(BaseModel):
    proof_id: UUID
    project_id: UUID
    verdict: RefutationVerdict
    reasoning: str = Field(..., min=1)
    differential_test_result: Optional[Dict[str, Any]] = None
    protection_analysis: Optional[Dict[str, Any]] = None
    evidence_ref: Optional[str] = None
    final_recommendation: Optional[str] = None
    confidence: Optional[int] = Field(None, ge=0, le=100)


class RefutationCreate(RefutationBase):
    pass


class RefutationResponse(RefutationBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Verdicts
# =============================================================================

class VerdictBase(BaseModel):
    alert_id: UUID
    project_id: UUID
    final_state: FinalVerdict
    verified_severity: Optional[SeverityLevel] = None
    calibrated_confidence: Optional[int] = Field(None, ge=0, le=100)
    raw_confidence: Optional[int] = Field(None, ge=0, le=100)
    scoring_explanation: Optional[str] = None
    cwe_base_severity: Optional[SeverityLevel] = None
    demonstrated_impact: Optional[Dict[str, Any]] = None
    reachability_constraints: Optional[Dict[str, Any]] = None


class VerdictCreate(VerdictBase):
    pass


class VerdictResponse(VerdictBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Evidence
# =============================================================================

class EvidenceBase(BaseModel):
    owner_type: str = Field(..., min=1, max=50)
    owner_id: UUID
    project_id: UUID
    kind: EvidenceKind
    storage_path: str
    content_hash: str = Field(..., min=64, max=64)
    size_bytes: Optional[int] = None


class EvidenceCreate(EvidenceBase):
    pass


class EvidenceResponse(EvidenceBase):
    id: UUID
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Reports
# =============================================================================

class ReportBase(BaseModel):
    project_id: UUID
    alert_id: Optional[UUID] = None
    markdown_body: str
    executive_summary: Optional[str] = None
    verification_passed: bool = False
    evidence_references: Optional[List[UUID]] = None


class ReportCreate(ReportBase):
    pass


class ReportResponse(ReportBase):
    id: UUID
    generated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Audit Log
# =============================================================================

class AuditLogBase(BaseModel):
    actor: str = Field(..., min=1, max=255)
    action: str = Field(..., min=1, max=100)
    target_table: str = Field(..., min=1, max=50)
    target_id: Optional[UUID] = None
    prev_hash: Optional[str] = None
    hash: str = Field(..., min=64, max=64)
    details: Optional[Dict[str, Any]] = None


class AuditLogResponse(AuditLogBase):
    id: UUID
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Scope Policies
# =============================================================================

class ScopePolicyBase(BaseModel):
    project_id: UUID
    allowed_paths: Optional[List[str]] = None
    forbidden_payload_classes: Optional[List[str]] = None
    max_proofs_per_run: int = Field(default=10, ge=1)


class ScopePolicyCreate(ScopePolicyBase):
    pass


class ScopePolicyUpdate(BaseModel):
    allowed_paths: Optional[List[str]] = None
    forbidden_payload_classes: Optional[List[str]] = None
    max_proofs_per_run: Optional[int] = Field(None, ge=1)


class ScopePolicyResponse(ScopePolicyBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Authentication
# =============================================================================

class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    username: Optional[str] = None
    user_id: Optional[UUID] = None
    role: Optional[UserRole] = None


class UserLogin(BaseModel):
    username: str
    password: str


class UserRegister(BaseModel):
    username: str = Field(..., min=3, max=50)
    email: str
    password: str = Field(..., min=8)
    role: UserRole = UserRole.SECURITY_ENGINEER


class UserResponse(BaseModel):
    id: UUID
    username: str
    email: str
    role: UserRole
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Agent / Orchestration
# =============================================================================

class AgentAction(str, Enum):
    INGEST = "ingest"
    HYPOTHESIZE = "hypothesize"
    BUILD = "build"
    PROVE = "prove"
    REFUTE = "refute"
    SCORE = "score"
    REPORT = "report"


class StateTransition(BaseModel):
    alert_id: UUID
    from_state: AlertState
    to_state: AlertState
    actor: str
    details: Optional[Dict[str, Any]] = None


class OrchestrationRequest(BaseModel):
    alert_id: UUID
    action: AgentAction
    budget: Optional[int] = None


class OrchestrationResponse(BaseModel):
    alert_id: UUID
    previous_state: AlertState
    current_state: AlertState
    success: bool
    message: str
    evidence_ids: List[UUID] = []


# =============================================================================
# Analytics
# =============================================================================

class AnalyticsSummary(BaseModel):
    total_alerts: int
    proven_count: int
    refuted_count: int
    unknown_count: int
    false_positive_reduction_rate: float
    mean_time_to_verdict_seconds: float
    average_proof_cost: float
    total_tokens: int
    total_compute_seconds: float
    verdict_distribution: Dict[str, int]
    severity_distribution: Dict[str, int]
    cwe_distribution: Dict[str, int]


class CalibrationMetrics(BaseModel):
    expected_calibration_error: float
    brier_score: float
    reliability_diagram_data: List[Dict[str, Any]]


# =============================================================================
# Error
# =============================================================================

class ErrorResponse(BaseModel):
    error: str
    detail: Optional[str] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)