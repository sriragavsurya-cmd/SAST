import { useParams } from 'react-router-dom'
import { useState, useEffect } from 'react'
import { api } from '@/services/api'
import { Alert } from '@/types'

export default function ProjectDetail() {
  const { id } = useParams<{ id: string }>()
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (id) {
      api.getAlerts(id).then((data) => {
        setAlerts(data)
        setLoading(false)
      })
    }
  }, [id])

  if (loading) return <div className="text-center py-10">Loading project...</div>

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Project Details</h1>
        <p className="text-gray-600">Alerts for project {id}</p>
      </div>

      <div className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
        <table className="w-full text-left">
          <thead className="bg-gray-50 border-b border-gray-200">
            <tr>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Rule ID</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">CWE</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">File</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Line</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Severity</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">State</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-200">
            {alerts.map((alert) => (
              <tr key={alert.id}>
                <td className="px-4 py-3 text-sm">{alert.rule_id}</td>
                <td className="px-4 py-3 text-sm">{alert.cwe || 'N/A'}</td>
                <td className="px-4 py-3 text-sm font-mono">{alert.file}</td>
                <td className="px-4 py-3 text-sm">{alert.line_start}</td>
                <td className="px-4 py-3 text-sm">{alert.raw_severity}</td>
                <td className="px-4 py-3 text-sm">{alert.current_state}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}