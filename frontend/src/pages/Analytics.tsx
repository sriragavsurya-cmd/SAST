import { useState, useEffect } from 'react'
import { api } from '@/services/api'

export default function Analytics() {
  const [summary, setSummary] = useState<any>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.getAnalytics().then((data) => {
      setSummary(data)
      setLoading(false)
    })
  }, [])

  if (loading) return <div className="text-center py-10">Loading analytics...</div>

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Analytics Dashboard</h1>
        <p className="text-gray-600">False-positive reduction and triage metrics</p>
      </div>

      {summary && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
            <div className="text-sm font-medium text-gray-500">Total Alerts</div>
            <div className="text-2xl font-bold mt-1">{summary.total_alerts}</div>
          </div>
          <div className="bg-white p-6 rounded-lg border border-green-200 shadow-sm">
            <div className="text-sm font-medium text-green-700">Proven</div>
            <div className="text-2xl font-bold mt-1">{summary.proven_count}</div>
          </div>
          <div className="bg-white p-6 rounded-lg border border-red-200 shadow-sm">
            <div className="text-sm font-medium text-red-700">Refuted</div>
            <div className="text-2xl font-bold mt-1">{summary.refuted_count}</div>
          </div>
          <div className="bg-white p-6 rounded-lg border border-yellow-200 shadow-sm">
            <div className="text-sm font-medium text-yellow-700">Unknown</div>
            <div className="text-2xl font-bold mt-1">{summary.unknown_count}</div>
          </div>
        </div>
      )}

      {summary && (
        <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
          <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-3">False Positive Reduction Rate</h3>
          <div className="text-3xl font-bold">{summary.false_positive_reduction_rate}%</div>
        </div>
      )}
    </div>
  )
}