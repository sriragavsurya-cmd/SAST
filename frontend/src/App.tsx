import { createBrowserRouter, RouterProvider } from 'react-router-dom'
import Layout from '@/components/layout/Layout'
import TriageBoardPage from '@/routes/TriageBoardPage'
import Projects from '@/pages/Projects'
import ProjectDetail from '@/pages/ProjectDetail'
import AlertDetail from '@/routes/AlertDetailPage'
import AnalyticsDashboard from '@/routes/AnalyticsDashboardPage'
import Admin from '@/pages/Admin'

const router = createBrowserRouter([
  {
    path: '/',
    element: <Layout />,
    children: [
      { index: true, element: <TriageBoardPage /> },
      { path: 'projects', element: <Projects /> },
      { path: 'projects/:id', element: <ProjectDetail /> },
      { path: 'alerts/:id', element: <AlertDetail /> },
      { path: 'analytics', element: <AnalyticsDashboard /> },
      { path: 'admin', element: <Admin /> },
    ],
  },
])

function App() {
  return <RouterProvider router={router} />
}

export default App