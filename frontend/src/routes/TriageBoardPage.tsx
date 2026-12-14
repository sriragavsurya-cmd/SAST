import React, { useState, useEffect, useCallback } from 'react'
import { Alert, ScanRun, Hypothesis, Proof, Refutation, Verdict, Evidence } from '@/types'
import { api } from '@/services/api'
import {
  ChevronRight,
  Play,
  Bug,
  ShieldAlert,
  Database,
  Clock,
  BarChart3,
  RefreshCw,
  X,
  Check,
  HelpCircle,
} from 'lucide-react'

const STATE_COLORS: Record<string, string> = {
  new: 'border-brand',
  hypothesizing: 'border-brand',
  building: 'border-brand',
  proving: 'border-brand',
  proven: 'border-verdict-proven',
  refuted: 'border-verdict-refuted',
  unknown: 'border-verdict-unknown',
}

const STATE_LABELS: Record<string, string> = {
  new: 'New',
  hypothesizing: 'Hypothesizing',
  building: 'Building',
  proving: 'Proving',
  proven: 'Proven',
  refuted: 'Refuted',
  unknown: 'Unknown',
}

const COLUMNS = [
  { id: 'new', label: 'New' },
  { id: 'hypothesizing', label: 'Hypothesizing' },
  { id: 'building', label: 'Building' },
  { id: 'proving', label: 'Proving' },
  { id: 'proven', label: 'Proven' },
  { id: 'refuted', label: 'Refuted' },
  { id: 'unknown', label: 'Unknown' },
]

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'text-verdict-refuted',
  high: 'text-verdict-refuted',
  medium: 'text-verdict-unknown',
  low: 'text-brand',
  info: 'text-text-muted',
}

export default function TriageBoardPage() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [loading, setLoading] = useState(true)
  const [filterCwe, setFilterCwe] = useState<string>('')
  const [filterState, setFilterState] = useState<string>('')
  const [filterConfidence, setFilterConfidence] = useState<number | null>(null)

  useEffect(() => {
    loadAlerts()
  }, [])

  const loadAlerts = async () => {
    try {
      const data = await api.getAlerts()
      setAlerts(data)
    } catch (err) {
      console.error('Failed to load alerts:', err)
    } finally {
      setLoading(false)
    }
  }

  const filteredAlerts = alerts.filter((alert) => {
    if (filterCwe && alert.cwe !== filterCwe) return false
    if (filterState && alert.current_state !== filterState) return false
    if (filterConfidence !== null) {
      // Alert doesn't have confidence directly; would come from verdict
      return true
    }
    return true
  })

  const alertsByState = COLUMNS.reduce((acc, col) => {
    acc[col.id] = filteredAlerts.filter((a) => a.current_state === col.id)
    return acc
  }, {} as Record<string, Alert[]>)

  const cweList = [...new Set(alerts.map((a) => a.cwe).filter(Boolean))] as string[]

  const handleStateChange = async (alertId: string, newState: string) => {
    const alert = alerts.find((a) => a.id === alertId)
    if (!alert) return

    try {
      await api.updateAlert(alertId, { current_state: newState as any })
      setAlerts(alerts.map((a) =>
        a.id === alertId ? { ...a, current_state: newState } : a
      ))
    } catch (err) {
      console.error('Failed to update alert state:', err)
    }
  }

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <div className="loading-skeleton w-12 h-12 mb-4 rounded-full" />
        <p className="text-text-secondary">Loading triage board…</p>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-text-primary">Triage Board</h1>
          <p className="text-text-muted">
            {alerts.length} alerts across {alertsByState.proven.length + alertsByState.refuted.length + alertsByState.unknown.length} verdicts
          </p>
        </div>
        <button
          className="bg-surface border border-border rounded-md px-3 py-2 text-sm font-medium text-text-primary hover:bg-surface-hover transition-colors"
          onClick={loadAlerts}
        >
          <RefreshCw className="w-4 h-4 mr-2" /> Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="bg-surface border border-border rounded-sm p-3 mb-4">
        <div className="flex flex-wrap gap-4">
          <div className="flex items-center gap-2">
            <span className="text-xs font-medium text-text-muted">CWE:</span>
            <select
              value={filterCwe}
              onChange={(e) => setFilterCwe(e.target.value)}
              className="bg-surface-dark border border-border rounded px-2 py-1 text-xs text-text-primary focus:border-brand-focus focus:outline-none"
            >
              <option value="">All</option>
              {cweList.map((cwe) => (
                <option key={cwe} value={cwe}>{cwe}</option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs font-medium text-text-muted">State:</span>
            <select
              value={filterState}
              onChange={(e) => setFilterState(e.target.value)}
              className="bg-surface-dark border border-border rounded px-2 py-1 text-xs text-text-primary focus:border-brand-focus focus:outline-none"
            >
              <option value="">All</option>
              {COLUMNS.map((col) => (
                <option key={col.id} value={col.id}>{col.label}</option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs font-medium text-text-muted">Confidence ≥:</span>
            <select
              value={filterConfidence ?? ''}
              onChange={(e) => setFilterConfidence(e.target.value ? Number(e.target.value) : null)}
              className="bg-surface-dark border border-border rounded px-2 py-1 text-xs text-text-primary focus:border-brand-focus focus:outline-none"
            >
              <option value="">Any</option>
              <option value="70">70%</option>
              <option value="85">85%</option>
              <option value="95">95%</option>
            </select>
          </div>
        </div>
      </div>

      {/* Kanban Board */}
      <div className="flex gap-3 overflow-x-auto pb-4">
        {COLUMNS.map((column) => {
          const columnAlerts = alertsByState[column.id]
          return (
            <div
              key={column.id}
              className="kanban-column flex flex-col min-w-[280px] shrink-0"
            >
              <div className="kanban-column-header">
                <span className="kanban-column-title">{column.label}</span>
                <span className="kanban-column-count">{columnAlerts.length}</span>
              </div>
              <div className="flex flex-col gap-2">
                {columnAlerts.map((alert) => (
                  <div
                    key={alert.id}
                    className={`alert-card ${STATE_COLORS[alert.current_state] || 'border-brand'}`}
                    onClick={() => {}}
                  >
                    <div className="alert-card-header">
                      <div className="flex items-center gap-2">
                        <Badge cwe={alert.cwe} />
                        <div className={`text-xs font-mono text-text-muted ${SEVERITY_COLORS[alert.raw_severity || 'info']}`}>
                          {alert.raw_severity}
                        </div>
                      </div>
                      <Badge type="state" state={alert.current_state} />
                    </div>
                    <div className="alert-card-meta">
                      {alert.file}:{alert.line_start}
                    </div>
                    <div className="alert-card-title line-clamp-1">
                      {alert.rule_id}
                    </div>
                    <div className="alert-card-footer">
                      <span className="text-[10px] font-mono text-text-muted">
                        {alert.cwe}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )
        })}
      </div>

      {/* Empty state */}
      {filteredAlerts.length === 0 && (
        <div className="empty-state py-20">
          <div className="empty-state-icon">
            <ShieldAlert className="w-12 h-12 text-text-muted" />
          </div>
          <h2 className="empty-state-title">No alerts</h2>
          <p className="empty-state-desc">
            No alerts match the current filters. Onboard a project and run a scan to begin.
          </p>
          <button
            className="bg-brand text-white px-4 py-2 rounded hover:bg-brand-hover transition-colors"
          >
            Onboard Project
          </button>
        </div>
      )}
    </div>
  )
}

function Badge({ cwe, type, state }: { cwe?: string; type?: 'cwe' | 'state'; state?: string }) {
  if (type === 'state') {
    return (
      <span
        className={`px-2 py-1 rounded text-[10px] font-bold tracking-tight ${
          state === 'proven' ? 'bg-verdict-proven-bg text-verdict-proven border border-verdict-proven' :
          state === 'refuted' ? 'bg-verdict-refuted-bg text-verdict-refuted border border-verdict-refuted' :
          state === 'unknown' ? 'bg-verdict-unknown-bg text-verdict-unknown border border-verdict-unknown' :
          'bg-surface-elev border border-border text-text-muted'
        }`}
      >
        {state?.charAt(0).toUpperCase() + state.slice(1)}
      </span>
    )
  }
  return (
    <span className="px-2 py-1 rounded text-[10px] font-mono text-text-muted bg-surface-elev border border-border">
      {cwe}
    </span>
  )
}