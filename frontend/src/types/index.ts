export interface Project {
  id: string
  name: string
  repo_url?: string
  build_cmd?: string
  scope_policy?: Record<string, any>
  owner_id: string
  status: string
  created_at: string
  updated_at: string
}

export interface Alert {
  id: string
  scan_run_id: string
  project_id: string
  rule_id: string
  cwe?: string
  file: string
  line_start: number
  line_end: number
  raw_severity: string
  message?: string
  data_flow_steps?: any[]
  dedup_group_id?: string
  current_state: string
  previous_state?: string
  assigned_agent?: string
  processing_budget?: number
  error_info?: any
  final_verdict_id?: string
  processing_timestamp?: string
  created_at: string
  updated_at: string
}

export interface ScanRun {
  id: string
  project_id: string
  commit_sha: string
  engine: string
  started_at: string
  completed_at?: string
  status: string
  sarif_path?: string
  alert_count: number
  created_at: string
  updated_at: string
}

export interface Hypothesis {
  id: string
  alert_id: string
  project_id: string
  entry_point?: string
  path?: any[]
  required_inputs?: any[]
  candidate_bypasses?: any[]
  sanitizer_analysis?: Record<string, any>
  authentication_requirements?: any[]
  reachability_status?: string
  confidence?: number
  created_at: string
  updated_at: string
}

export interface Proof {
  id: string
  hypothesis_id: string
  build_id: string
  project_id: string
  payload?: Record<string, any>
  mode: string
  result?: string
  transcript_ref?: string
  sandbox_id?: string
  created_at: string
  updated_at: string
}

export interface Refutation {
  id: string
  proof_id: string
  project_id: string
  verdict: string
  reasoning: string
  differential_test_result?: Record<string, any>
  protection_analysis?: Record<string, any>
  evidence_ref?: string
  final_recommendation?: string
  confidence?: number
  created_at: string
  updated_at: string
}

export interface Verdict {
  id: string
  alert_id: string
  project_id: string
  final_state: string
  verified_severity?: string
  calibrated_confidence?: number
  raw_confidence?: number
  scoring_explanation?: string
  cwe_base_severity?: string
  demonstrated_impact?: Record<string, any>
  reachability_constraints?: Record<string, any>
  created_at: string
  updated_at: string
}

export interface Evidence {
  id: string
  owner_type: string
  owner_id: string
  project_id: string
  kind: string
  storage_path: string
  content_hash: string
  size_bytes?: number
  created_at: string
}

export interface Report {
  id: string
  project_id: string
  alert_id?: string
  markdown_body: string
  executive_summary?: string
  generated_at: string
  verification_passed: boolean
  evidence_references?: string[]
}

export interface AnalyticsSummary {
  total_alerts: number
  proven_count: number
  refuted_count: number
  unknown_count: number
  false_positive_reduction_rate: number
  mean_time_to_verdict_seconds: number
  average_proof_cost: number
  total_tokens: number
  total_compute_seconds: number
  verdict_distribution: Record<string, number>
  severity_distribution: Record<string, number>
  cwe_distribution: Record<string, number>
}

export interface User {
  id: string
  username: string
  email: string
  role: string
  is_active: boolean
  created_at: string
}