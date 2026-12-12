import { createBrowserRouter, RouterProvider } from 'react-router-dom'
import Layout from '@/components/layout/Layout'
import Dashboard from '@/pages/Dashboard'
import Projects from '@/pages/Projects'
import ProjectDetail from '@/pages/ProjectDetail'
import AlertDetail from '@/pages/AlertDetail'
import Analytics from '@/pages/Analytics'
import Admin from '@/pages/Admin'

const router = createBrowserRouter([
  {
    path: '/',
    element: <Layout />,
    children: [
      { index: true, element: <Dashboard /> },
      { path: 'projects', element: <Projects /> },
      { path: 'projects/:id', element: <ProjectDetail /> },
      { path: 'alerts/:id', element: <AlertDetail /> },
      { path: 'analytics', element: <Analytics /> },
      { path: 'admin', element: <Admin /> },
    ],
  },
])

function App() {
  return <RouterProvider router={router} />
}

export default App