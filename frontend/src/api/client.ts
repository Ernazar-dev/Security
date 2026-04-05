import axios from 'axios'

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL ?? '',
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use(cfg => {
  const token = localStorage.getItem('token')
  if (token) cfg.headers.Authorization = `Bearer ${token}`
  return cfg
})

api.interceptors.response.use(
  r => r,
  err => {
    if (err.response?.status === 401) {
      const url = err.config?.url ?? ''
      const isAuthCheck = url.includes('/auth/')
      if (!isAuthCheck) {
        localStorage.removeItem('token')
        localStorage.removeItem('user')
        window.location.href = '/login'
      }
    }
    return Promise.reject(err)
  }
)

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type ScanStatus =
  | 'queued' | 'discovering' | 'interacting'
  | 'scanning' | 'analyzing' | 'reporting'
  | 'done' | 'failed'

export interface User {
  id: string
  email: string
  name: string
  plan: 'free' | 'pro' | 'enterprise'
  ai_mode: 'free' | 'byok' | 'premium'
  onboarding_done: boolean
  created_at: string
}

export interface Scan {
  id: string
  user_id: string
  target_type: 'url' | 'git'
  target_url?: string
  target_repo?: string
  status: ScanStatus
  progress: number
  error_message?: string
  config: Record<string, unknown>
  created_at: string
  started_at?: string
  completed_at?: string
}

export interface Vulnerability {
  id: string
  scan_id: string
  type: string
  severity: Severity
  title: string
  cvss_score?: number
  cwe_id?: string
  confirmed: boolean
  false_positive: boolean
  raw_evidence: Record<string, unknown>
  created_at: string
  analysis?: AiAnalysis
}

export interface AiAnalysis {
  id: string
  model_used: string
  explanation?: string
  root_cause?: string
  real_world_impact?: string
  remediation_plan?: string
  code_fix?: { language: string; before: string; after: string; explanation: string }
  confidence?: number
  tokens_used?: number
  created_at: string
}

export interface Report {
  id: string
  scan_id: string
  executive_summary: string
  risk_score: number
  vuln_counts: Record<Severity, number>
  created_at: string
}


export const scansApi = {
  list: (limit = 20, offset = 0) =>
    api.get<{ scans: Scan[]; total: number }>('/api/scans', { params: { limit, offset } }),
  get: (id: string) =>
    api.get<Scan>(`/api/scans/${id}`),
  create: (payload: { targetType: 'url'; targetUrl: string; config?: Record<string, unknown> }) =>
    api.post<{ scan: Scan; message: string }>('/api/scans', payload),
  delete: (id: string) =>
    api.delete(`/api/scans/${id}`),
  vulnerabilities: (id: string, severity?: Severity) =>
    api.get<{ vulnerabilities: Vulnerability[]; counts: Record<Severity, number> }>(
      `/api/scans/${id}/vulnerabilities`,
      { params: severity ? { severity } : {} }
    ),
  vulnerability: (scanId: string, vulnId: string) =>
    api.get<Vulnerability>(`/api/scans/${scanId}/vulnerabilities/${vulnId}`),
  surface: (id: string) =>
    api.get(`/api/scans/${id}/surface`),
}

export interface GitHubFinding {
  type: string
  severity: Severity
  title: string
  file: string
  line?: number
  snippet?: string
  cvssScore: number
  cweId: string
  evidence: Record<string, unknown>
}

export const githubApi = {
  scan: (repoUrl: string, githubToken?: string) =>
    api.post<{ scanId: string; repo: string; status: string; message: string; trackUrl: string }>(
      '/api/github/scan', { repoUrl, githubToken }
    ),
  rateLimit: () =>
    api.get<{ limit: number; remaining: number; reset: number }>('/api/github/rate-limit'),
}

export const reportsApi = {
  get: (scanId: string) =>
    api.get<Report>(`/api/reports/${scanId}`),
  summary: (scanId: string) =>
    api.get<{ risk_score: number; vuln_counts: Record<Severity, number>; executive_summary: string }>(
      `/api/reports/${scanId}/summary`
    ),
}

// ─── Analytics API ────────────────────────────────────────────────────────────

export interface AnalyticsOverview {
  overview: {
    totalScans:    number
    scansThisWeek: number
    totalVulns:    number
    totalCritical: number
    avgRiskScore:  number
    uniqueDomains: number
  }
  trend: {
    vulnsChange: number
    riskChange:  number
    improving:   boolean
  }
  recentScans: Array<{
    scan_id:        string
    target_url:     string
    created_at:     string
    risk_score:     number
    critical_count: number
    total_vulns:    number
  }>
}

export interface TrendPoint {
  scan_id:          string
  target_url:       string
  created_at:       string
  risk_score:       number
  critical_count:   number
  high_count:       number
  medium_count:     number
  low_count:        number
  total_vulns:      number
  duration_seconds: number
}

export const analyticsApi = {
  overview: () =>
    api.get<AnalyticsOverview>('/api/analytics/overview'),
  trend: (days = 90, domain?: string) =>
    api.get<{ points: TrendPoint[]; days: number }>('/api/analytics/trend', {
      params: { days, ...(domain ? { domain } : {}) },
    }),
  domains: () =>
    api.get<{ domains: Array<{
      domain:            string
      scan_count:        number
      last_scan:         string
      avg_risk_score:    number
      latest_risk_score: number
      risk_improvement:  number
      total_critical:    number
      total_vulns:       number
    }> }>('/api/analytics/domains'),
  vulnTypes: () =>
    api.get<{
      bySeverity: Record<string, number>
      byType:     Array<{ type: string; count: number; maxCvss: number }>
    }>('/api/analytics/vuln-types'),
  weekly: () =>
    api.get<{ weeks: Array<{
      week_start:           string
      scans_count:          number
      total_vulns_found:    number
      critical_found:       number
      avg_risk_score:       number
      avg_duration_seconds: number
    }> }>('/api/analytics/weekly'),
}

// ─── Integrations API ─────────────────────────────────────────────────────────

export const integrationsApi = {
  list: () =>
    api.get<{ integrations: Array<{ type: string; config: any; is_active: boolean }> }>('/api/integrations'),
  saveJira: (config: { host: string; email: string; token: string; projectKey: string; issueType?: string }) =>
    api.post('/api/integrations/jira', config),
  saveGithub: (config: { owner: string; repo: string; token: string; labels?: string[] }) =>
    api.post('/api/integrations/github', config),
  test: (type: 'jira' | 'github') =>
    api.post<{ ok: boolean; user?: string; project?: string; repo?: string }>(`/api/integrations/test/${type}`),
  remove: (type: string) =>
    api.delete(`/api/integrations/${type}`),
  exportToJira: (vulnId: string) =>
    api.post<{ issueKey: string; issueUrl: string }>(`/api/integrations/export/${vulnId}/jira`),
  exportToGithub: (vulnId: string) =>
    api.post<{ issueNumber: number; issueUrl: string }>(`/api/integrations/export/${vulnId}/github`),
  exports: (vulnId: string) =>
    api.get(`/api/integrations/exports/${vulnId}`),
}

// ─── Settings API ─────────────────────────────────────────────────────────────

export const settingsApi = {
  get: () =>
    api.get<{ settings: Record<string, any> }>('/api/settings'),
  update: (settings: Record<string, any>) =>
    api.put<{ settings: Record<string, any> }>('/api/settings', settings),
  verifyTelegram: (chatId: string) =>
    api.post<{ verified: boolean; message: string }>('/api/settings/telegram/verify', { chatId }),
  telegramBot: () =>
    api.get<{ configured: boolean; username?: string; startUrl?: string }>('/api/settings/telegram/bot'),
  disconnectTelegram: () =>
    api.delete('/api/settings/telegram'),
}

// ─── Auth API yangilash (refresh token) ──────────────────────────────────────

export const authApi = {
  login: (email: string, password: string) =>
    api.post<{ user: User; accessToken: string; refreshToken: string; expiresIn: number }>(
      '/api/auth/login', { email, password }
    ),
  register: (email: string, password: string, name: string) =>
    api.post<{ user: User; accessToken: string; refreshToken: string; expiresIn: number }>(
      '/api/auth/register', { email, password, name }
    ),
  refresh: (refreshToken: string) =>
    api.post<{ accessToken: string; expiresIn: number }>('/api/auth/refresh', { refreshToken }),
  logout: (refreshToken?: string) =>
    api.post('/api/auth/logout', { refreshToken }),
  me: () =>
    api.get<{ user: User }>('/api/auth/me'),
  updateProfile: (name: string) =>
    api.put<{ user: User }>('/api/auth/profile', { name }),
  changePassword: (currentPassword: string, newPassword: string) =>
    api.put('/api/auth/password', { currentPassword, newPassword }),
  forgotPassword: (email: string) =>
    api.post('/api/auth/forgot-password', { email }),
  resetPassword: (token: string, newPassword: string) =>
    api.post('/api/auth/reset-password', { token, newPassword }),
  rotateKey: () =>
    api.post<{ api_key: string }>('/api/auth/rotate-key'),
  getAiKey: () =>
    api.get<{ hasKey: boolean; masked: string | null }>('/api/auth/ai-key'),
  saveAiKey: (key: string | null) =>
    api.put('/api/auth/ai-key', { key }),
  acceptTerms: () =>
    api.post('/api/auth/accept-terms'),
  sessions: () =>
    api.get<{ sessions: Array<{ id: string; createdAt: string; ip: string | null; userAgent: string | null }> }>(
      '/api/auth/sessions'
    ),
  revokeSession: (id: string) =>
    api.delete(`/api/auth/sessions/${id}`),
}