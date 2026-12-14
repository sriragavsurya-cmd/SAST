import { useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { BarChart3, Folder, ShieldAlert, Settings, LogIn, LogOut } from 'lucide-react'
import { api } from '@/services/api'

const navItems = [
  { path: '/', label: 'Triage Board', icon: BarChart3 },
  { path: '/projects', label: 'Projects', icon: Folder },
  { path: '/analytics', label: 'Analytics', icon: BarChart3 },
  { path: '/admin', label: 'Admin', icon: Settings },
]

export default function Layout() {
  const [hasToken, setHasToken] = useState<boolean>(() => Boolean(localStorage.getItem('token')))
  const [showAuth, setShowAuth] = useState(false)
  const [username, setUsername] = useState('security-engineer')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState('')

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    setAuthError('')
    try {
      const data = await api.login(username, password || 'dev')
      api.setToken(data.access_token)
      setHasToken(true)
      setShowAuth(false)
      window.location.reload()
    } catch {
      setAuthError('Sign in failed — verify backend connection.')
    }
  }

  const handleLogout = () => {
    localStorage.removeItem('token')
    setHasToken(false)
    window.location.reload()
  }

  return (
    <div className="min-h-screen bg-surface-dark text-text-primary">
      <nav className="bg-surface border-b border-border px-6 py-4">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <div className="w-8 h-8 rounded bg-brand flex items-center justify-center">
              <ShieldAlert className="w-5 h-5 text-white" />
            </div>
            <span className="text-xl font-bold text-text-primary tracking-tight">ProveIt-SAST</span>
          </div>
          <div className="flex items-center gap-4">
            {navItems.map((item) => (
              <NavLink
                key={item.path}
                to={item.path}
                className={({ isActive }) =>
                  `inline-flex items-center px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-surface-elev text-brand border border-brand/50'
                      : 'text-text-secondary hover:text-text-primary hover:bg-surface-hover'
                  }`
                }
              >
                <item.icon className="w-4 h-4" /> <span className="ml-1.5">{item.label}</span>
              </NavLink>
            ))}

            {hasToken ? (
              <button
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium border border-border text-text-secondary hover:text-text-primary hover:bg-surface-hover transition-colors"
                title="Sign out"
              >
                <LogOut className="w-3.5 h-3.5" /> Sign Out
              </button>
            ) : (
              <button
                onClick={() => setShowAuth((s) => !s)}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium bg-brand text-white hover:bg-brand-hover transition-colors"
              >
                <LogIn className="w-3.5 h-3.5" /> Sign In
              </button>
            )}
          </div>
        </div>

        {showAuth && !hasToken && (
          <form onSubmit={handleLogin} className="mt-4 pt-4 border-t border-border flex flex-wrap items-center gap-3">
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Username"
              className="border border-border rounded px-3 py-1.5 text-sm bg-surface-dark text-text-primary focus:border-border-focus focus:outline-none"
              required
            />
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Password"
              className="border border-border rounded px-3 py-1.5 text-sm bg-surface-dark text-text-primary focus:border-border-focus focus:outline-none"
            />
            <button
              type="submit"
              className="bg-brand text-white px-3 py-1.5 rounded text-sm font-medium hover:bg-brand-hover transition-colors"
            >
              Authenticate
            </button>
            {authError && <span className="text-xs text-verdict-refuted">{authError}</span>}
          </form>
        )}
      </nav>

      <main className="max-w-7xl mx-auto px-6 py-8">
        <Outlet />
      </main>
    </div>
  )
}
