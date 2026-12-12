import { useState, useEffect } from 'react'
import { api } from '@/services/api'

export default function Admin() {
  const [servers, setServers] = useState<any[]>([])
  const [health, setHealth] = useState<Record<string, any>>({})
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.getMCPServers().then((data) => {
      setServers(data.servers || [])
      data.servers?.forEach(async (s: any) => {
        try {
          const h = await api.checkMCPHealth(s.name)
          setHealth((prev) => ({ ...prev, [s.name]: h }))
        } catch (e) {
          setHealth((prev) => ({ ...prev, [s.name]: { status: false, error: String(e) } }))
        }
      })
      setLoading(false)
    })
  }, [])

  if (loading) return <div className="text-center py-10">Loading admin panel...</div>

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Admin / Governance</h1>
        <p className="text-gray-600">MCP server health, sandbox pool, scope policies, audit log</p>
      </div>

      <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
        <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-4">MCP Server Health</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {servers.map((s) => (
            <div key={s.name} className="p-4 rounded-lg border border-gray-200">
              <div className="flex justify-between items-center mb-2">
                <span className="font-medium">{s.name}</span>
                <span className={`px-2 py-1 rounded text-xs font-bold ${
                  health[s.name]?.status ? 'bg-green-100 text-green-700' : 'bg-red-100 text-red-700'
                }`}>
                  {health[s.name]?.status ? 'Healthy' : 'Unhealthy'}
                </span>
              </div>
              <div className="text-xs text-gray-600">{s.url}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}