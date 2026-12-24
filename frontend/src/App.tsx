import { Navigate, Route, Routes } from 'react-router-dom'
import { AppShell } from './components/AppShell'
import { useAuth } from './auth/AuthContext'
import { GuidePage } from './pages/GuidePage'
import { LoginPage } from './pages/LoginPage'
import { CliApprovalPage } from './pages/CliApprovalPage'
import { ReportPage } from './pages/ReportPage'
import { DashboardPage } from './pages/DashboardPage'
import { AdminPage } from './pages/AdminPage'
import { GitHubCallbackPage } from './pages/GitHubCallbackPage'

function Protected({ children, adminOnly = false }: { children: React.ReactNode; adminOnly?: boolean }) {
  const { user } = useAuth()
  if (!user) return <Navigate to="/login" replace />
  if (adminOnly && user.role !== 'ADMIN') return <Navigate to="/" replace />
  return <>{children}</>
}

export default function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<GuidePage />} />
        <Route path="login" element={<LoginPage />} />
        <Route path="cli/approve" element={<CliApprovalPage />} />
        <Route path="github/callback" element={<GitHubCallbackPage />} />
        <Route path="report/:scanId" element={<Protected><ReportPage /></Protected>} />
        <Route path="dashboard" element={<Protected><DashboardPage /></Protected>} />
        <Route path="admin" element={<Protected adminOnly><AdminPage /></Protected>} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
