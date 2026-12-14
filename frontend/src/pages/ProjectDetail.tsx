import { useParams } from 'react-router-dom'
import { useState, useEffect } from 'react'
import { api } from '@/services/api'
import { Alert } from '@/types'

export default function ProjectDetail() {
  const { id } = useParams<{ id: string }>()
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (!id) {
      setLoading(false)
      return
    }
    api
      .getAlerts(id)
      .then((data) => {
        setAlerts(data)
      })
      .catch((err) => {
        console.error('Failed to load project alerts:', err)
      })
      .finally(() => {
        setLoading(false)
      })
  }, [id])

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <div className="loading-skeleton w-12 h-12 mb-4 rounded-full" />
        <p className="text-text-secondary">Loading project…</p>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-text-primary">Project Details</h1>
        <p className="text-text-muted">Alerts for project {id}</p>
      </div>

      <div className="evidence-card overflow-hidden">
        <table className="w-full text-left">
          <thead className="border-b border-border bg-surface-elev">
            <tr>
              <th className="px-4 py-3 text-xs font-semibold uppercase tracking-wider text-text-muted">Rule ID</th>
              <th className="px-4 py-3 text-xs font-semibold uppercase tracking-wider text-text-muted">CWE</th>
              <th className="px-4 py-3 text-xs font-semibold uppercase tracking-wider text-text-muted">File</th>
              <th className="px-4 py-3 text-xs font-semibold uppercase tracking-wider text-text-muted">Line</th>
              <th className="px-4 py-3 text-xs font-semibold uppercase tracking-wider text-text-muted">Severity</th>
              <th className="px-4 py-3 text-xs font-semibold uppercase tracking-wider text-text-muted">State</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/50">
            {alerts.map((alert) => (
              <tr key={alert.id} className="hover:bg-surface-hover transition-colors">
                <td className="px-4 py-3 text-sm text-text-primary">{alert.rule_id}</td>
                <td className="px-4 py-3 text-sm font-mono text-text-secondary">{alert.cwe || 'N/A'}</td>
                <td className="px-4 py-3 text-sm font-mono text-text-secondary">{alert.file}</td>
                <td className="px-4 py-3 text-sm font-mono text-text-secondary">{alert.line_start}</td>
                <td className="px-4 py-3 text-sm text-text-primary">{alert.raw_severity}</td>
                <td className="px-4 py-3 text-sm font-mono text-brand">{alert.current_state}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}