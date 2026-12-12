import { useState, useEffect } from 'react'
import { api } from '@/services/api'
import { Alert } from '@/types'

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'bg-red-100 text-red-700',
  high: 'bg-orange-100 text-orange-700',
  medium: 'bg-yellow-100 text-yellow-700',
  low: 'bg-blue-100 text-blue-700',
  info: 'bg-gray-100 text-gray-700',
}

const STATE_COLORS: Record<string, string> = {
  proven: 'bg-green-100 text-green-700',
  refuted: 'bg-red-100 text-red-700',
  unknown: 'bg-yellow-100 text-yellow-700',
  new: 'bg-blue-100 text-blue-700',
  hypothesizing: 'bg-indigo-100 text-indigo-700',
  building: 'bg-purple-100 text-purple-700',
  proving: 'bg-fuchsia-100 text-fuchsia-700',
}

export default function Dashboard() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.getAlerts().then((data) => {
      setAlerts(data)
      setLoading(false)
    })
  }, [])

  if (loading) return <div className="text-center py-10">Loading alerts...</div>

  const proven = alerts.filter((a) => a.current_state === 'proven').length
  const refuted = alerts.filter((a) => a.current_state === 'refuted').length
  const unknown = alerts.filter((a) => a.current_state === 'unknown').length

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Triage Dashboard</h1>
        <p className="text-gray-600">ProveIt-SAST - Exploitability-Proven Static Analysis</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
          <div className="text-sm font-medium text-gray-500">Total Alerts</div>
          <div className="text-2xl font-bold mt-1">{alerts.length}</div>
        </div>
        <div className="bg-white p-6 rounded-lg border border-green-200 shadow-sm">
          <div className="text-sm font-medium text-green-700">Proven</div>
          <div className="text-2xl font-bold mt-1">{proven}</div>
        </div>
        <div className="bg-white p-6 rounded-lg border border-red-200 shadow-sm">
          <div className="text-sm font-medium text-red-700">Refuted</div>
          <div className="text-2xl font-bold mt-1">{refuted}</div>
        </div>
        <div className="bg-white p-6 rounded-lg border border-yellow-200 shadow-sm">
          <div className="text-sm font-medium text-yellow-700">Unknown</div>
          <div className="text-2xl font-bold mt-1">{unknown}</div>
        </div>
      </div>

      <div className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
        <table className="w-full text-left">
          <thead className="bg-gray-50 border-b border-gray-200">
            <tr>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">ID</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">CWE</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">File</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Line</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Severity</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">State</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-200">
            {alerts.map((alert) => (
              <tr key={alert.id} className="hover:bg-gray-50 cursor-pointer">
                <td className="px-4 py-3 text-sm text-gray-900">{alert.id.slice(0, 8)}</td>
                <td className="px-4 py-3 text-sm">{alert.cwe || 'N/A'}</td>
                <td className="px-4 py-3 text-sm font-mono">{alert.file}</td>
                <td className="px-4 py-3 text-sm">{alert.line_start}</td>
                <td className="px-4 py-3 text-sm">
                  <span className={`px-2 py-1 rounded-full text-xs font-semibold ${SEVERITY_COLORS[alert.raw_severity] || 'bg-gray-100'}`}>
                    {alert.raw_severity}
                  </span>
                </td>
                <td className="px-4 py-3 text-sm">
                  <span className={`px-2 py-1 rounded-full text-xs font-semibold ${STATE_COLORS[alert.current_state] || 'bg-gray-100'}`}>
                    {alert.current_state}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}