import { useParams } from 'react-router-dom'
import { useState, useEffect } from 'react'
import { api } from '@/services/api'
import { Alert } from '@/types'

export default function AlertDetail() {
  const { id } = useParams<{ id: string }>()
  const [alert, setAlert] = useState<Alert | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (id) {
      api.getAlert(id).then((data) => {
        setAlert(data)
        setLoading(false)
      })
    }
  }, [id])

  if (loading) return <div className="text-center py-10">Loading alert...</div>
  if (!alert) return <div className="text-center py-10">Alert not found</div>

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Alert Detail</h1>
        <p className="text-gray-600">{alert.id}</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
          <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-3">Finding</h3>
          <p className="text-lg font-medium">{alert.rule_id}</p>
          <p className="text-gray-600">{alert.cwe || 'No CWE assigned'}</p>
          <p className="text-gray-600">{alert.message || 'No message'}</p>
        </div>

        <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
          <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-3">Location</h3>
          <p className="font-mono">{alert.file}:{alert.line_start}</p>
          <p className="text-gray-600 mt-2">Severity: {alert.raw_severity}</p>
          <p className="text-gray-600 mt-2">State: {alert.current_state}</p>
        </div>

        <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
          <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-3">Actions</h3>
          <button className="w-full bg-blue-600 text-white py-2 rounded mb-2 hover:bg-blue-700">
            View Reachability
          </button>
          <button className="w-full bg-green-600 text-white py-2 rounded mb-2 hover:bg-green-700">
            Generate Proof
          </button>
          <button className="w-full bg-purple-600 text-white py-2 rounded hover:bg-purple-700">
            Replay Proof
          </button>
        </div>
      </div>
    </div>
  )
}