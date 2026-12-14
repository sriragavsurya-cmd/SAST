import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { BarChart3, Folder, ShieldAlert, Settings, Terminal } from 'lucide-react'

const navItems = [
  { path: '/', label: 'Triage Board', icon: BarChart3 },
  { path: '/projects', label: 'Projects', icon: Folder },
  { path: '/analytics', label: 'Analytics', icon: BarChart3 },
  { path: '/admin', label: 'Admin', icon: Settings },
]

export default function Layout() {
  const location = useLocation()

  return (
    <div className="min-h-screen bg-surface-dark text-text-primary">
      <nav className="bg-surface border-b border-border px-6 py-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="w-8 h-8 rounded bg-brand flex items-center justify-center">
              <ShieldAlert className="w-5 h-5 text-white" />
            </div>
            <span className="text-xl font-bold text-text-primary tracking-tight">ProveIt-SAST</span>
          </div>
          <div className="flex gap-4">
            {navItems.map((item) => (
              <NavLink
                key={item.path}
                to={item.path}
                className={({ isActive }) =>
                  `px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-surface-elev text-brand border border-brand/50'
                      : 'text-text-secondary hover:text-text-primary hover:bg-surface-hover'
                  }`
                }
              >
                <item.icon className="w-4 h-4" /> <span className="ml-1">{item.label}</span>
              </NavLink>
            ))}
          </div>
        </div>
      </nav>

      <main className="max-w-7xl mx-auto px-6 py-8">
        <Outlet />
      </main>
    </div>
  )
}
