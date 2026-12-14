import { useState, useEffect } from 'react'
import { api } from '@/services/api'
import { Project } from '@/types'
import { Folder, Plus, ShieldAlert, Database, RefreshCw } from 'lucide-react'

export default function Projects() {
  const [projects, setProjects] = useState<Project[]>([])
  const [loading, setLoading] = useState(true)
  const [name, setName] = useState('')
  const [repoUrl, setRepoUrl] = useState('')
  const [buildCmd, setBuildCmd] = useState('')

  useEffect(() => {
    loadProjects()
  }, [])

  const loadProjects = async () => {
    try {
      const data = await api.getProjects()
      setProjects(data)
    } catch (err) {
      console.error('Failed to load projects:', err)
    } finally {
      setLoading(false)
    }
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createProject({ name, repo_url: repoUrl, build_cmd: buildCmd })
      setName('')
      setRepoUrl('')
      setBuildCmd('')
      await loadProjects()
    } catch (err) {
      alert('Failed to create project')
    }
  }

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <div className="loading-skeleton w-12 h-12 mb-4 rounded-full" />
        <p className="text-text-secondary">Loading projects…</p>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-text-primary">Projects</h1>
        <p className="text-text-muted">
          Onboard codebases for SAST scanning and exploit verification.
        </p>
      </div>

      <div className="evidence-card">
        <h2 className="section-title">Onboard New Project</h2>
        <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div>
            <label className="block text-xs font-medium text-text-muted mb-1">Project Name</label>
            <input
              className="w-full border border-border rounded px-3 py-2 bg-surface-dark text-text-primary focus:border-brand-focus focus:outline-none"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="My Application"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-text-muted mb-1">Git Repository URL</label>
            <input
              className="w-full border border-border rounded px-3 py-2 bg-surface-dark text-text-primary focus:border-brand-focus focus:outline-none"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/org/repo.git"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-text-muted mb-1">Build Command</label>
            <input
              className="w-full border border-border rounded px-3 py-2 bg-surface-dark text-text-primary focus:border-brand-focus focus:outline-none"
              value={buildCmd}
              onChange={(e) => setBuildCmd(e.target.value)}
              placeholder="pip install -r requirements.txt"
            />
          </div>
          <button
            type="submit"
            className="bg-brand text-white px-4 py-2 rounded hover:bg-brand-hover transition-colors"
          >
            Create Project
          </button>
        </form>
      </div>

      <div className="evidence-card overflow-hidden">
        <div className="evidence-card-header">
          <span className="section-title">Onboarded Projects</span>
          <button
            className="bg-surface border border-border rounded px-2 py-1 text-xs text-text-primary hover:bg-surface-hover transition-colors"
            onClick={loadProjects}
          >
            <RefreshCw className="w-3 h-3 mr-1" />
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-surface-elev border-b border-border">
              <tr>
                <th className="px-4 py-2 text-xs font-medium text-text-muted">Name</th>
                <th className="px-4 py-2 text-xs font-medium text-text-muted">Repo URL</th>
                <th className="px-4 py-2 text-xs font-medium text-text-muted">Build Command</th>
                <th className="px-4 py-2 text-xs font-medium text-text-muted">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {projects.map((p) => (
                <tr key={p.id} className="hover:bg-surface-hover">
                  <td className="px-4 py-3 text-sm text-text-primary">{p.name}</td>
                  <td className="px-4 py-3 text-sm text-text-secondary font-mono">{p.repo_url || 'N/A'}</td>
                  <td className="px-4 py-3 text-sm text-text-secondary font-mono text-xs">{p.build_cmd || 'N/A'}</td>
                  <td className="px-4 py-3 text-sm">
                    <span className={`px-2 py-1 rounded text-[10px] font-bold tracking-tight ${
                      p.status === 'active' ? 'bg-verdict-proven-bg text-verdict-proven border border-verdict-proven' : 'bg-surface-elev border border-border text-text-muted'
                    }`}>
                      {p.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
