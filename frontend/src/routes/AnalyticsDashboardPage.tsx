import React, { useState, useEffect } from 'react'
import { api } from '@/services/api'
import { AnalyticsSummary } from '@/types'
import { BarChart3, Clock, RefreshCw, TrendingUp, AlertCircle, Check } from 'lucide-react'

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'text-verdict-refuted',
  high: 'text-verdict-refuted',
  medium: 'text-verdict-unknown',
  low: 'text-brand',
  info: 'text-text-muted',
}

const VERDICT_COLORS: Record<string, string> = {
  proven: 'bg-verdict-proven-bg text-verdict-proven border border-verdict-proven',
  refuted: 'bg-verdict-refuted-bg text-verdict-refuted border border-verdict-refuted',
  unknown: 'bg-verdict-unknown-bg text-verdict-unknown border border-verdict-unknown',
}

export default function AnalyticsDashboard() {
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null)
  const [calibration, setCalibration] = useState<any>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    loadData()
  }, [])

  const loadData = async () => {
    try {
      const [summaryData, calibrationData] = await Promise.all([
        api.getAnalytics(),
        api.getCalibration(),
      ])
      setSummary(summaryData)
      setCalibration(calibrationData)
    } catch (err) {
      console.error('Failed to load analytics:', err)
    } finally {
      setLoading(false)
    }
  }

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <div className="loading-skeleton w-12 h-12 mb-4 rounded-full" />
        <p className="text-text-secondary">Loading analytics…</p>
      </div>
    )
  }

  if (!summary) {
    return (
      <div className="empty-state py-20">
        <div className="empty-state-icon">
          <BarChart3 className="w-12 h-12 text-text-muted" />
        </div>
        <h2 className="empty-state-title">No analytics data</h2>
        <p className="empty-state-desc">Scan a project to generate analytics.</p>
      </div>
    )
  }

  const fpr = summary.false_positive_reduction_rate
  const cweList = Object.entries(summary.cwe_distribution)
    .sort(([, a], [, b]) => (b as number) - (a as number))
    .slice(0, 5)
  const verdictList = Object.entries(summary.verdict_distribution)

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-text-primary">Analytics Dashboard</h1>
          <p className="text-text-muted">
            False-positive reduction and triage metrics
          </p>
        </div>
        <button
          className="bg-surface border border-border rounded-md px-3 py-2 text-sm font-medium text-text-primary hover:bg-surface-hover transition-colors"
          onClick={() => window.location.reload()}
        >
          <RefreshCw className="w-4 h-4 mr-2" /> Refresh
        </button>
      </div>

      {/* Key Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <MetricCard
          title="Total Alerts"
          value={summary.total_alerts.toLocaleString()}
          icon={<BarChart3 className="w-5 h-5 text-brand" />}
          subtitle="Raw SAST findings"
        />
        <MetricCard
          title="Proven"
          value={summary.proven_count}
          icon={<Check className="w-5 h-5 text-verdict-proven" />}
          subtitle={
            summary.total_alerts > 0
              ? Math.round((summary.proven_count / summary.total_alerts) * 100) + '% of findings'
              : '0% of findings'
          }
        />
        <MetricCard
          title="Refuted"
          value={summary.refuted_count}
          icon={<AlertCircle className="w-5 h-5 text-verdict-refuted" />}
          subtitle={
            summary.total_alerts > 0
              ? Math.round((summary.refuted_count / summary.total_alerts) * 100) + '% of findings'
              : '0% of findings'
          }
        />
        <MetricCard
          title="FP Reduction"
          value={fpr + '%'}
          icon={<TrendingUp className="w-5 h-5 text-verdict-proven" />}
          subtitle="vs. raw scanner output"
        />
      </div>

      {/* CWE Distribution */}
      <div className="evidence-card">
        <div className="evidence-card-header">
          <span className="section-title">CWE Distribution</span>
        </div>
        <div className="space-y-3">
          {cweList.map(([cwe, count]) => {
            const pct =
              summary.total_alerts > 0
                ? Math.round((count as number / summary.total_alerts) * 100)
                : 0
            return (
              <div key={cwe} className="flex items-center justify-between py-2">
                <span className="text-sm font-mono text-text-secondary">{cwe}</span>
                <div className="w-20 bg-surface-elev rounded-full h-2 overflow-hidden">
                  <div
                    className={`h-full rounded-full ${
                      cwe === 'CWE-89' || cwe === 'CWE-78'
                        ? SEVERITY_COLORS.critical
                        : SEVERITY_COLORS.info
                    }`}
                    style={{ width: pct + '%' }}
                  />
                </div>
                <span className="text-xs font-mono text-text-primary">{count}</span>
              </div>
            )
          })}
        </div>
      </div>

      {/* Calibration + Cost Side by Side */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Reliability Diagram */}
        <div className="evidence-card">
          <div className="evidence-card-header">
            <span className="section-title">Confidence Calibration</span>
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between text-sm">
              <span className="text-text-secondary">Expected Calibration Error</span>
              <span className="font-mono text-text-primary">
                {(calibration?.expected_calibration_error ?? 0).toFixed(4)}
              </span>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-text-secondary">Brier Score</span>
              <span className="font-mono text-text-primary">
                {(calibration?.brier_score ?? 0).toFixed(4)}
              </span>
            </div>
            <div className="proof-block">
              <span className="font-mono text-[10px] text-text-muted block mb-1">
                Reliability Diagram
              </span>
              <div className="flex items-center justify-between text-xs text-text-muted mb-1">
                <span>Confidence</span>
                <span>Accuracy</span>
              </div>
              {calibration?.reliability_diagram_data?.slice(0, 5).map((bin: any, i: number) => (
                <div key={i} className="flex items-center justify-between text-xs">
                  <span className="font-mono text-text-secondary">
                    {Math.round(bin.avg_confidence * 100)}%
                  </span>
                  <span className="font-mono text-text-primary">
                    {Math.round(bin.accuracy * 100)}%
                  </span>
                </div>
              ))}
              <p className="text-xs text-text-muted mt-2">
                45° diagonal = perfect calibration. Each bin shows confidence vs actual accuracy.
              </p>
            </div>
            <p className="text-xs text-text-muted">
              {calibration?.calibration_available
                ? 'Calibration based on labeled benchmark data.'
                : 'Calibration provisional — insufficient labeled benchmark data.'}
            </p>
          </div>
        </div>

        {/* Cost & Time */}
        <div className="evidence-card">
          <div className="evidence-card-header">
            <span className="section-title">Cost & Time</span>
          </div>
          <div className="space-y-4">
            <div className="flex items-center justify-between py-2 border-b border-border/50">
              <span className="text-sm text-text-secondary">Mean Time to Verdict</span>
              <span className="font-mono text-sm text-text-primary">
                ${(summary.mean_time_to_verdict_seconds / 60).toFixed(1)} min
              </span>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-border/50">
              <span className="text-sm text-text-secondary">Avg Proof Cost</span>
              <span className="font-mono text-sm text-text-primary">
                $${summary.average_proof_cost.toFixed(4)}
              </span>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-border/50">
              <span className="text-sm text-text-secondary">Total Tokens</span>
              <span className="font-mono text-sm text-text-primary">
                {summary.total_tokens.toLocaleString()}
              </span>
            </div>
            <div className="flex items-center justify-between py-2">
              <span className="text-sm text-text-secondary">Total Compute</span>
              <span className="font-mono text-sm text-text-primary">
                ${summary.total_compute_seconds.toFixed(1)}s
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Verdict Distribution */}
      <div className="evidence-card">
        <div className="evidence-card-header">
          <span className="section-title">Verdict Distribution</span>
        </div>
        <div className="space-y-3">
          {verdictList.map(([state, count]) => {
            const pct =
              summary.total_alerts > 0
                ? Math.round((count as number / summary.total_alerts) * 100)
                : 0
            return (
              <div key={state} className="flex items-center justify-between py-2">
                <div className="flex items-center gap-2">
                  <Badge type="state" state={state} className="text-xs" />
                  <span className="text-sm font-mono text-text-secondary">
                    {state.charAt(0).toUpperCase() + state.slice(1)}
                  </span>
                </div>
                <div className="w-24 bg-surface-elev rounded-full h-2 overflow-hidden">
                  <div
                    className={`h-full rounded-full ${
                      VERDICT_COLORS[state]?.split(' ').pop() || 'bg-surface'
                    }`}
                    style={{ width: pct + '%' }}
                  />
                </div>
                <span className="text-xs font-mono text-text-primary">
                  {count} ({pct}%)
                </span>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}

function MetricCard({
  title,
  value,
  icon,
  subtitle,
}: {
  title: string
  value: string | number
  icon: React.ReactNode
  subtitle: string
}) {
  return (
    <div className="evidence-card">
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs font-medium text-text-muted">{title}</span>
        <div className="text-text-muted">{icon}</div>
      </div>
      <div className="text-2xl font-bold text-text-primary">{value}</div>
      <p className="text-xs text-text-muted">{subtitle}</p>
    </div>
  )
}

function Badge({
  type,
  state,
}: {
  type?: 'cwe' | 'state'
  state?: string
}) {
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
