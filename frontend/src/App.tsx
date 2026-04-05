import { Routes, Route, Navigate } from 'react-router-dom'
import { AuthProvider, useAuth } from './context/AuthContext'
import { LangProvider } from './i18n/LangContext'
import LoginPage from './pages/LoginPage'
import RegisterPage from './pages/RegisterPage'
import OnboardingPage from './pages/OnboardingPage'
import DashboardPage from './pages/DashboardPage'
import ScanDetailPage from './pages/ScanDetailPage'
import NewScanPage from './pages/NewScanPage'
import AttackSurfacePage from './pages/AttackSurfacePage'
import SettingsPage from './pages/SettingsPage'
import GitHubScanPage from './pages/GitHubScanPage'
import PentestPage from './pages/PentestPage'
import ProxyPage from './pages/ProxyPage'
import ForgotPasswordPage from './pages/ForgotPasswordPage'
import ResetPasswordPage from './pages/ResetPasswordPage'
import AnalyticsPage from './pages/AnalyticsPage'
import Layout from './components/Layout'

function Protected({ children }: { children: React.ReactNode }) {
  const { token } = useAuth()
  if (!token) return <Navigate to="/login" replace />
  return <>{children}</>
}

function ProtectedWithOnboarding({ children }: { children: React.ReactNode }) {
  const { token, user } = useAuth()
  if (!token) return <Navigate to="/login" replace />
  if (user && !user.onboarding_done) return <Navigate to="/onboarding" replace />
  return <>{children}</>
}

export default function App() {
  return (
    <LangProvider>
      <AuthProvider>
        <Routes>
          <Route path="/login"           element={<LoginPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/reset-password"  element={<ResetPasswordPage />} />
          <Route path="/register"        element={<RegisterPage />} />

          <Route path="/onboarding" element={<Protected><OnboardingPage /></Protected>} />

          <Route path="/" element={<ProtectedWithOnboarding><Layout /></ProtectedWithOnboarding>}>
            <Route index element={<Navigate to="/dashboard" replace />} />
            <Route path="dashboard"         element={<DashboardPage />} />
            <Route path="scans/new"         element={<NewScanPage />} />
            <Route path="scans/:id"         element={<ScanDetailPage />} />
            <Route path="scans/:id/surface" element={<AttackSurfacePage />} />
            <Route path="settings"          element={<SettingsPage />} />
            <Route path="github"            element={<GitHubScanPage />} />
            <Route path="pentest"           element={<PentestPage />} />
            <Route path="proxy"             element={<ProxyPage />} />
            <Route path="analytics"         element={<AnalyticsPage />} />
          </Route>

          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </AuthProvider>
    </LangProvider>
  )
}