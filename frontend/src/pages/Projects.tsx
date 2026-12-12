import { useState, useEffect } from 'react'
import { api } from '@/services/api'
import { Project } from '@/types'

export default function Projects() {
  const [projects, setProjects] = useState<Project[]>([])
  const [loading, setLoading] = useState(true)
  const [name, setName] = useState('')
  const [repoUrl, setRepoUrl] = useState('')
  const [buildCmd, setBuildCmd] = useState('')

  useEffect(() => {
    api.getProjects().then((data) => {
      setProjects(data)
      setLoading(false)
    })
  }, [])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createProject({ name, repo_url: repoUrl, build_cmd: build_cmd })
      setName('')
      setRepoUrl('')
      setBuildCmd('')
      const data = await api.getProjects()
      setProjects(data)
    } catch (err) {
      alert('Failed to create project')
    }
  }

  if (loading) return <div className="text-center py-10">Loading projects...</div>

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Projects</h1>
        <p className="text-gray-600">Onboard codebases for SAST scanning and exploit verification.</p>
      </div>

      <div className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
        <h2 className="text-lg font-semibold mb-4">Onboard New Project</h2>
        <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">Project Name</label>
            <input
              className="w-full border border-gray-300 rounded px-3 py-2"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="My Application"
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">Git Repository URL</label>
            <input
              className="w-full border border-gray-300 rounded px-3 py-2"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/org/repo.git"
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">Build Command</label>
            <input
              className="w-full border border-gray-300 rounded px-3 py-2"
              value={buildCmd}
              onChange={(e) => setBuildCmd(e.target.value)}
              placeholder="pip install -r requirements.txt"
            />
          </div>
          <button
            type="submit"
            className="bg-blue-600 text-white px-4 py-2 rounded hover:bg-blue-700"
          >
            Create Project
          </button>
        </form>
      </div>

      <div className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
        <table className="w-full text-left">
          <thead className="bg-gray-50 border-b border-gray-200">
            <tr>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Name</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Repo URL</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Build Command</th>
              <th className="px-4 py-3 text-sm font-semibold text-gray-600">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-200">
            {projects.map((p) => (
              <tr key={p.id} className="hover:bg-gray-50">
                <td className="px-4 py-3 text-sm">{p.name}</td>
                <td className="px-4 py-3 text-sm text-gray-600">{p.repo_url || 'N/A'}</td>
                <td className="px-4 py-3 text-sm text-gray-600 font-mono text-xs">{p.build_cmd || 'N/A'}</td>
                <td className="px-4 py-3 text-sm">
                  <span className={`px-2 py-1 rounded-full text-xs font-semibold ${
                    p.status === 'active' ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-700'
                  }`}>{p.status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}