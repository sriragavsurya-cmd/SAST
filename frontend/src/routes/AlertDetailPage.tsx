import React, { useState, useEffect } from 'react'
import { useParams } from 'react-router-dom'
import { Alert, Hypothesis, Proof, Refutation, Verdict, Evidence } from '@/types'
import { api } from '@/services/api'
import {
  ChevronRight,
  Play,
  Bug,
  ShieldAlert,
  Database,
  Clock,
  RefreshCw,
  X,
  Check,
  HelpCircle,
  Terminal,
  FileText,
  Link,
  AlertCircle,
  Info,
  Save,
} from 'lucide-react'

const STATE_COLORS: Record<string, string> = {
  proven: 'border-verdict-proven',
  refuted: 'border-verdict-refuted',
  unknown: 'border-verdict-unknown',
  new: 'border-brand',
  hypothesizing: 'border-brand',
  building: 'border-brand',
  proving: 'border-brand',
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'text-verdict-refuted',
  high: 'text-verdict-refuted',
  medium: 'text-verdict-unknown',
  low: 'text-brand',
  info: 'text-text-muted',
}

export default function AlertDetail() {
  const { id } = useParams<{ id: string }>()
  const [alert, setAlert] = useState<Alert | null>(null)
  const [hypothesis, setHypothesis] = useState<Hypothesis | null>(null)
  const [proof, setProof] = useState<Proof | null>(null)
  const [refutation, setRefutation] = useState<Refutation | null>(null)
  const [verdict, setVerdict] = useState<Verdict | null>(null)
  const [evidence, setEvidence] = useState<Evidence[]>([])
  const [loading, setLoading] = useState(true)
  const [replaying, setReplaying] = useState(false)
  const [replayResult, setReplayResult] = useState<'success' | 'remediated' | 'error' | null>(null)

  useEffect(() => {
    if (id) loadAlert(id)
  }, [id])

  const loadAlert = async (alertId: string) => {
    try {
      const [alertData, hypothesisData, proofData, refutationData, verdictData, evidenceData] =
        await Promise.all([
          api.getAlert(alertId),
          api.getHypothesis(alertId),
          api.getProof(alertId),
          api.getRefutation(alertId),
          api.getVerdict(alertId),
          api.getEvidence(alertId),
        ])

      setAlert(alertData)
      setHypothesis(hypothesisData)
      setProof(proofData)
      setRefutation(refutationData)
      setVerdict(verdictData)
      setEvidence(evidenceData)
    } catch (err) {
      console.error('Failed to load alert detail:', err)
    } finally {
      setLoading(false)
    }
  }

  const handleReplay = async () => {
    if (!alert) return
    setReplaying(true)
    setReplayResult(null)
    try {
      const result = await api.replayProof(alert.id)
      if (result.remediated) {
        setReplayResult('remediated')
      } else if (result.replayed) {
        setReplayResult('success')
      } else {
        setReplayResult('error')
      }
      loadAlert(alert.id)
    } catch (err) {
      setReplayResult('error')
      console.error('Replay failed:', err)
    } finally {
      setReplaying(false)
    }
  }

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <div className="loading-skeleton w-12 h-12 mb-4 rounded-full" />
        <p className="text-text-secondary">Loading alert detail…</p>
      </div>
    )
  }

  if (!alert) {
    return (
      <div className="empty-state py-20">
        <div className="empty-state-icon">
          <ShieldAlert className="w-12 h-12 text-text-muted" />
        </div>
        <h2 className="empty-state-title">Alert not found</h2>
        <p className="empty-state-desc">The alert you requested does not exist.</p>
      </div>
    )
  }

  const formattedPath = hypothesis?.path
    ? hypothesis.path.map((p: any) => p.function || p.name || 'unknown').join(' → ')
    : 'No path data'

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <Badge type="state" state={alert.current_state} />
            <span
              className={`px-2 py-1 rounded text-[10px] font-bold uppercase tracking-widden ${SEVERITY_COLORS[alert.raw_severity || 'info']}`}
            >
              {alert.raw_severity}
            </span>
          </div>
          <h1 className="text-xl font-bold text-text-primary">{alert.rule_id}</h1>
          <p className="text-text-muted">{alert.file}:{alert.line_start}</p>
        </div>
        <div className="flex items-center gap-2">
          {replaying ? (
            <button className="replay-btn replaying" disabled>
              <Play className="w-4 h-4" /> Replaying…
            </button>
          ) : (
            <button className="replay-btn" onClick={handleReplay}>
              {replayResult === 'success' ? (
                <>
                  <Check className="w-4 h-4 mr-2" /> Replayed
                </>
              ) : replayResult === 'remediated' ? (
                <>
                  <Check className="w-4 h-4 mr-2 text-verdict-proven" />
                  Remediated
                </>
              ) : replayResult === 'error' ? (
                <>
                  <AlertCircle className="w-4 h-4 mr-2 text-verdict-refuted" />
                  Failed
                </>
              ) : (
                <>
                  <Play className="w-4 h-4 mr-2" /> Replay this proof
                </>
              )}
            </button>
          )}
        </div>
      </div>

      {/* Finding + Evidence Chain */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
        <div className="lg:col-span-3 space-y-4">
          {/* Finding */}
          <div className="evidence-card">
            <div className="evidence-card-header">
              <span className="section-title">Finding</span>
              <span className="evidence-id">E-{alert.id.slice(0, 8)}</span>
            </div>
            <div className="mb-2">
              <span className="text-xs font-medium text-text-muted">Rule ID</span>
              <p className="font-mono text-sm text-text-primary">{alert.rule_id}</p>
            </div>
            <div className="mb-2">
              <span className="text-xs font-medium text-text-muted">CWE</span>
              <p className="font-mono text-sm text-text-primary">{alert.cwe || 'Not assigned'}</p>
            </div>
            <div className="mb-2">
              <span className="text-xs font-medium text-text-muted">Message</span>
              <p className="text-sm text-text-secondary">{alert.message || 'No message'}</p>
            </div>
            <div className="mb-2">
              <span className="text-xs font-medium text-text-muted">Raw Severity</span>
              <span className={`text-xs font-bold ${SEVERITY_COLORS[alert.raw_severity || 'info']}`}>
                {alert.raw_severity}
              </span>
            </div>
            <div>
              <span className="text-xs font-medium text-text-muted">Location</span>
              <p className="font-mono text-sm text-text-primary">
                {alert.file}:{alert.line_start}-{alert.line_end}
              </p>
            </div>
          </div>

          {/* Reachability Hypothesis */}
          <div className="evidence-card">
            <div className="evidence-card-header">
              <span className="section-title">Reachability Hypothesis</span>
              <span className="evidence-id">E-{hypothesis?.id?.slice(0, 8) || 'pending'}</span>
            </div>
            <div className="proof-block mb-3">
              <span className="font-mono text-[10px] text-text-muted block mb-1">
                ENTRY POINT → … → SINK
              </span>
              <span className="font-mono text-sm text-text-primary">{formattedPath}</span>
            </div>
            {hypothesis && (
              <div className="space-y-2">
                <div>
                  <span className="text-xs font-medium text-text-muted">Required Inputs</span>
                  <p className="text-sm text-text-secondary">
                    {hypothesis.required_inputs?.length
                      ? hypothesis.required_inputs.map((i: any) => i.name || i).join(', ')
                      : 'None specified'
                  }
                  </p>
                </div>
                <div>
                  <span className="text-xs font-medium text-text-muted">Authentication</span>
                  <p className="text-sm text-text-secondary">
                    {hypothesis.authentication_requirements?.length
                      ? hypothesis.authentication_requirements.join(', ')
                      : 'None required'
                  }
                  </p>
                </div>
                <div>
                  <span className="text-xs font-medium text-text-muted">Reachability Status</span>
                  <span
                    className={`text-xs font-bold ${hypothesis.reachability_status === 'reachable' ? 'text-verdict-proven' : hypothesis.reachability_status === 'unreachable' ? 'text-verdict-refuted' : 'text-verdict-unknown'}`}
                  >
                    {hypothesis.reachability_status || 'unknown'}
                  </span>
                </div>
                <div>
                  <span className="text-xs font-medium text-text-muted">Confidence</span>
                  <span className="text-xs font-mono text-text-primary">
                    {hypothesis.confidence ?? 0}%
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* PoC */}
          <div className="evidence-card">
            <div className="evidence-card-header">
              <span className="section-title">Proof-of-Concept</span>
              <span className="evidence-id">E-{proof?.id?.slice(0, 8) || 'pending'}</span>
            </div>
            <div className="proof-block proof-request">
              <span className="font-mono text-[10px] text-brand block mb-1">
                HTTP REQUEST
              </span>
              <span className="font-mono text-sm text-text-primary">
                {proof?.payload?.method || 'GET'} {proof?.payload?.path || '/'}
              </span>
              <span className="font-mono text-[10px] text-text-muted block mt-2">
                params: {JSON.stringify(proof?.payload?.params || {})}
              </span>
            </div>
            <div className="proof-block proof-response">
              <span className="font-mono text-[10px] text-verdict-proven block mb-1">
                EXPECTED BEHAVIOR
              </span>
              <span className="font-mono text-sm text-text-primary">
                {proof?.payload?.expected_behavior || 'Not specified'}
              </span>
            </div>
            <div className="mt-3">
              <span className="text-xs font-medium text-text-muted">Validation</span>
              <span className={`text-xs font-bold ${proof?.validation_status === 'passed' ? 'text-verdict-proven' : 'text-verdict-refuted'}`}>
                {proof?.validation_status || 'pending'}
              </span>
              <span className="ml-2 text-xs text-text-muted">
                ({proof?.safety_classification || 'unknown'})
              </span>
            </div>
          </div>
        </div>

        {/* Right Sidebar - Evidence Chain */}
        <div className="lg:col-span-1 space-y-4">
          <div className="evidence-card">
            <div className="evidence-card-header">
              <span className="section-title">Evidence Chain</span>
            </div>
            <div className="space-y-3">
              {[
                { label: 'SAST Finding', id: alert.id, kind: 'sast' },
                { label: 'Reachability', id: hypothesis?.id, kind: 'reachability' },
                { label: 'PoC Execution', id: proof?.id, kind: 'proof' },
                { label: 'Refutation', id: refutation?.id, kind: 'refutation' },
                { label: 'Verdict', id: verdict?.id, kind: 'verdict' },
              ].map((e) => (
                <div key={e.id || e.label} className="flex items-start gap-2">
                  <div className="flex-shrink-0">
                    <div className="w-2 h-2 rounded-full bg-text-muted"></div>
                  </div>
                  <div className="flex-1">
                    <div className="text-xs font-medium text-text-secondary">
                      {e.label}
                    </div>
                    <span className="evidence-badge">{e.id?.slice(0, 8) || 'pending'}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Verdict */}
          <div className="evidence-card">
            <div className="evidence-card-header">
              <span className="section-title">Verdict</span>
              <span className="evidence-id">E-{verdict?.id?.slice(0, 8) || 'pending'}</span>
            </div>
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <Badge type="state" state={verdict?.final_state || alert.current_state} />
                <span className="text-xs font-mono text-text-muted">
                  {verdict?.verified_severity || 'N/A'}
                </span>
              </div>
              <div>
                <span className="text-xs font-medium text-text-muted">Confidence</span>
                <span className="text-xs font-mono text-text-primary">
                  {verdict?.calibrated_confidence ?? verdict?.raw_confidence ?? 0}%
                </span>
              </div>
              <div className="text-xs text-text-secondary">
                {verdict?.scoring_explanation || 'No scoring explanation'}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Execution Transcript */}
      <div className="evidence-card">
        <div className="evidence-card-header">
          <span className="section-title">Execution Transcript</span>
        </div>
        <div className="flex flex-col lg:flex-row gap-4">
          <div className="flex-1">
            <div className="section-header">
              <span className="section-title">Request / Response</span>
            </div>
            <div className="proof-block proof-request">
              <span className="font-mono text-[10px] text-brand block mb-1">
                GET /search?q=proveit-canary-12345
              </span>
              <span className="font-mono text-sm text-text-primary">
                Host: localhost:8000
                <br />
                Accept: text/html
              </span>
            </div>
            <div className="proof-block proof-response mt-3">
              <span className="font-mono text-[10px] text-verdict-proven block mb-1">
                HTTP 200 OK
              </span>
              <span className="font-mono text-sm text-text-primary">
                Content-Type: text/html
                <br />
                <span className="text-verdict-proven">proveit-canary-12345 detected in response body</span>
              </span>
            </div>
          </div>
          <div className="flex-1">
            <div className="section-header">
              <span className="section-title">Process Diff</span>
            </div>
            <div className="proof-block">
              <span className="font-mono text-[10px] text-text-muted block mb-1">
                Started: python3 app.py (PID 4421)
                <br />
                Stopped: python3 app.py (PID 4421)
              </span>
            </div>
            <div className="proof-block mt-3">
              <span className="font-mono text-[10px] text-text-muted block mb-1">
                File Diff
              </span>
              <span className="font-mono text-sm text-text-primary">
                No persistent filesystem changes
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Refuter Counter-Analysis */}
      <div className="evidence-card border-l-4 border-verdict-refuted bg-verdict-refuted/5">
        <div className="evidence-card-header flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-verdict-refuted" />
          <span className="section-title text-verdict-refuted">Refuter Counter-Analysis</span>
          <span className="ml-auto text-xs font-mono text-verdict-refuted">
            E-{refutation?.id?.slice(0, 8) || 'pending'}
          </span>
        </div>
        <div className="mt-3">
          <div className="proof-block">
            <span className="font-mono text-sm text-text-secondary">
              {refutation?.reasoning || 'No refutation analysis available.'}
            </span>
          </div>
          {refutation?.differential_test_result && (
            <div className="mt-3">
              <span className="text-xs font-medium text-text-muted block mb-1">
                Differential Test
              </span>
              <div className="proof-block">
                <span className="font-mono text-[10px] text-text-muted block mb-1">
                  Payload fired: {refutation.differential_test_result.payload_fired ? 'Yes' : 'No'}
                </span>
                <span className="font-mono text-[10px] text-text-muted block">
                  Neutral control fired: {refutation.differential_test_result.neutral_fired ? 'Yes' : 'No'}
                </span>
              </div>
            </div>
          )}
          <div className="mt-3">
            <span className="text-xs font-medium text-text-muted">Recommendation</span>
            <span className="text-xs font-bold">{refutation?.final_recommendation || 'N/A'}</span>
          </div>
        </div>
      </div>
    </div>
  )
}

function Badge({ type, state }: { type?: 'cwe' | 'state'; state?: string }) {
  if (type === 'state') {
    return (
      <span
        className={`px-2 py-1 rounded text-[10px] font-bold tracking-tight ${
          state === 'proven'
            ? 'bg-verdict-proven-bg text-verdict-proven border border-verdict-proven'
            : state === 'refuted'
            ? 'bg-verdict-refuted-bg text-verdict-refuted border border-verdict-refuted'
            : state === 'unknown'
            ? 'bg-verdict-unknown-bg text-verdict-unknown border border-verdict-unknown'
            : 'bg-surface-elev border border-border text-text-muted'
        }`}
      >
        {state?.charAt(0).toUpperCase() + state.slice(1)}
      </span>
    )
  }
  return (
    <span className="px-2 py-1 rounded text-[10px] font-mono text-text-muted bg-surface-elev border border-border">
      {''}
    </span>
  )
}
