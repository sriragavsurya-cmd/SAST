import { useState, useEffect } from 'react'
import { api } from '@/services/api'
import { ShieldAlert, Terminal, Database, Settings, RefreshCw } from 'lucide-react'

export default function Admin() {
  const [servers, setServers] = useState<any[]>([])
  const [health, setHealth] = useState<Record<string, any>>({})
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    loadAdmin()
  }, [])

  const loadAdmin = async () => {
    try {
      const data = await api.getMCPServers()
      const serverList = Array.isArray(data) ? data : (data.servers || [])
      setServers(serverList)
      serverList.forEach(async (s: any) => {
        try {
          const h = await api.checkMCPHealth(s.name)
          setHealth((prev) => ({ ...prev, [s.name]: h }))
        } catch (e) {
          setHealth((prev) => ({ ...prev, [s.name]: { status: false, error: String(e) } }))
        }
      })
      setLoading(false)
    } catch (err) {
      console.error('Failed to load admin panel:', err)
      setLoading(false)
    }
  }

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <div className="loading-skeleton w-12 h-12 mb-4 rounded-full" />
        <p className="text-text-secondary">Loading admin panel…</p>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-text-primary">Admin / Governance</h1>
        <p className="text-text-muted">
          MCP server health, sandbox pool, scope policies, audit log
        </p>
      </div>

      <div className="evidence-card">
        <h3 className="section-title">MCP Server Health</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {servers.map((s) => (
            <div key={s.name} className="p-4 rounded-lg border border-border">
              <div className="flex justify-between items-center mb-2">
                <span className="font-medium text-text-primary">{s.name}</span>
                <span className={`px-2 py-1 rounded text-xs font-bold ${
                  health[s.name]?.status ? 'bg-verdict-proven-bg text-verdict-proven' : 'bg-verdict-refuted-bg text-verdict-refuted'
                }`}>
                  {health[s.name]?.status ? 'Healthy' : 'Unhealthy'}
                </span>
              </div>
              <div className="text-xs text-text-muted">{s.url}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="evidence-card">
        <h3 className="section-title">Scope Policy Management</h3>
        <div className="scope-control">
          <span className="scope-control-label">Scope Policy Editor</span>
          <p className="text-sm text-text-secondary">
            Edit allowed paths, forbidden payload classes, and max proofs per run.
            This is a safety control — changes affect all proof execution.
          </p>
          <div className="mt-4 flex gap-3">
            <button
              className="bg-surface border border-border rounded px-3 py-2 text-sm text-text-primary hover:bg-surface-hover"
              disabled
            >
              Edit Policy
            </button>
            <button
              className="bg-brand text-white px-3 py-2 rounded text-sm hover:bg-brand-hover transition-colors"
              disabled
            >
              Save
            </button>
          </div>
        </div>
      </div>

      <div className="evidence-card">
        <h3 className="section-title">Audit Log</h3>
        <div className="proof-block font-mono text-xs max-h-64 overflow-y-auto">
          <div className="audit-entry chain-link">
            <span className="text-text-muted">genesis</span>
            <span className="ml-2 text-text-primary">System initialized</span>
          </div>
          <div className="audit-entry verified">
            <span className="text-text-muted">planner</span>
            <span className="ml-2 text-text-primary">Alert alert-001 transitioned: new → hypothesizing</span>
          </div>
          <div className="audit-entry verified">
            <span className="text-text-muted">reachability_analyst</span>
            <span className="ml-2 text-text-primary">Call graph built for project proj-001</span>
          </div>
          <div className="audit-entry verified">
            <span className="text-text-muted">exploit-proof-mcp</span>
            <span className="ml-2 text-text-primary">Payload validated: canary_string (pass)</span>
          </div>
        </div>
      </div>
    </div>
  )
}
