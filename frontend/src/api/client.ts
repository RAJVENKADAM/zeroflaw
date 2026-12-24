import axios, { AxiosError } from 'axios'

export interface ScanResponse {
  scanId: string
  status: 'SAFE' | 'VULNERABLE' | 'UNSUPPORTED_LANGUAGE'
  vulnerabilityCount: number
  reportUnlocked: boolean
  findings: FindingDetail[]
  scanDurationMs?: number
  repoFullName?: string
  filesScanned?: number
  vulnerableFilePaths?: string[]
  findingPreviews?: Array<{
    filePath: string
    line: number | null
    sink: string
    exploitExample: string
    secureCodeFix: string
  }>
}

export interface FindingDetail {
  filePath?: string
  line: number
  column: number
  sink: string
  ruleId: string
  severity: string
  whyItIsUnsafe: string
  exploitExample: string
  secureCodeFix: string
}

export interface VulnerabilityReport {
  id: string
  scanId: string
  executiveSummary: string
  findings: FindingDetail[]
  verificationHash: string
  generatedAt: string
  repoFullName?: string
  filesScanned?: number
}

export interface GitHubRepository {
  fullName: string
  defaultBranch: string
  private: boolean
  language: string
  updatedAt: string
}

export interface UserProfile {
  id: string
  fullName: string
  email: string
  role: 'DEVELOPER' | 'ADMIN'
  countryCode: string
}

export interface AuthResponse {
  token: string
  user: UserProfile
  activeSubscription?: boolean
}

export interface BillingStatus {
  active: boolean
  status: string
  currency?: string
  planAmount?: number
  monthlyScanQuota: number
  scansUsedThisCycle: number
  remainingScanQuota: number
  remainingDays: number
  expiresAt?: string
}

export interface BillingOrder {
  orderId: string
  amount: number
  currency: string
  monthlyScanQuota: number
  sandbox: boolean
  sandboxToken?: string
  keyId?: string
}

export interface EngineConfig {
  id: string
  engineCode: string
  name: string
  description: string
  isActive: boolean
  version: string
  createdAt: string
}

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:8080/api/v1'
const API_ORIGIN = API_BASE_URL.replace(/\/api\/v1\/?$/, '')

export const client = axios.create({ baseURL: API_BASE_URL })

client.interceptors.request.use((config) => {
  const token = localStorage.getItem('zeroflaw_token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

client.interceptors.response.use(
  (response) => response,
  (error: AxiosError<{ error?: string }>) => {
    const message = error.response?.data?.error
      || error.message
      || 'Unable to complete request'
    return Promise.reject(new Error(message))
  },
)

export const api = {
  auth: {
    register: (payload: { fullName: string; email: string; password: string; countryCode: string }) =>
      client.post<AuthResponse>('/auth/register', payload),
    login: (payload: { email: string; password: string }) =>
      client.post<AuthResponse>('/auth/login', payload),
  },
  scans: {
    validate: (payload: { sourceCode: string; language: string; inputType: 'PASTE' | 'FILE' }) =>
      client.post<ScanResponse>('/scans/validate', payload),
    upload: (file: File, language: string) => {
      const form = new FormData()
      form.append('file', file)
      form.append('language', language)
      return client.post<ScanResponse>('/scans/validate', form, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })
    },
    validateRepo: (payload: { repoUrl: string; branch?: string; useConnectedGithub: boolean }) =>
      client.post<ScanResponse>('/scans/validate-repo', payload),
    unlockRepo: (scanId: string) =>
      client.post<VulnerabilityReport>(`/scans/${scanId}/unlock-repo-report`, {}),
    unlock: (scanId: string, payload: { sourceCode: string; language: string; fileName?: string }) =>
      client.post<VulnerabilityReport>(`/scans/${scanId}/unlock-report`, payload),
    report: (scanId: string) =>
      client.get<VulnerabilityReport>(`/scans/${scanId}/report`),
    pdfUrl: (scanId: string) =>
      `http://localhost:8080/api/v1/scans/${scanId}/pdf`,
  },
  github: {
    connectUrl: () => client.get<{ configured: boolean; status?: string; authorizeUrl?: string }>('/github/connect-url'),
    callback: (payload: { code: string; state: string }) =>
      client.post<{ connected: boolean; githubUsername: string }>('/github/callback', payload),
    connection: () => client.get<{ connected: boolean; githubUsername: string }>('/github/connection'),
    repos: () => client.get<GitHubRepository[]>('/github/repos'),
    disconnect: () => client.delete<{ connected: boolean }>('/github/disconnect'),
  },
  billing: {
    createOrder: () => client.post<BillingOrder>('/billing/create-order', {}),
    verify: (payload: { sandboxToken?: string; orderId?: string; paymentId?: string; signature?: string }) =>
      client.post<BillingStatus>('/billing/verify', payload),
    status: () => client.get<BillingStatus>('/billing/status'),
  },
  developer: {
    history: (page = 0, size = 20) =>
      client.get<{
        items: Array<{
          scanId: string
          status: string
          language: string
          inputType: string
          vulnerabilityCount: number
          scanDurationMs: number
          createdAt: string
          repoFullName?: string
          repoBranch?: string
          filesScanned?: number
          vulnerableFiles?: string[]
          sourceType?: string
          commitHash?: string
          securityScore?: number
          findings?: Array<{
            filePath: string
            lineNumber: number
            language: string
            severity: string
            ruleId: string
            remediationSummary: string
          }>
        }>
        page: number
        size: number
        totalElements: number
        stats: { safe: number; vulnerable: number; safeRatio: number; vulnerableRatio: number }
      }>('/developer/history', { params: { page, size } }),
  },
  admin: {
    engines: () => client.get<EngineConfig[]>('/admin/engines'),
    registerEngine: (payload: { engineCode: string; name: string; description: string; isActive: boolean; version: string }) =>
      client.post<EngineConfig>('/admin/engines', payload),
    toggleEngine: (engineCode: string) =>
      client.patch<EngineConfig>(`/admin/engines/${engineCode}/toggle`),
    metrics: () => client.get<{
      totalActiveSubscribers: number
      totalScansRun: number
      safeScans: number
      vulnerableScans: number
      quotaUtilization: number
    }>('/admin/metrics'),
  },
  cliDevice: {
    approve: (userCode: string) =>
      client.post<{ approved: boolean }>('/cli/device/approve', { userCode }, {
        baseURL: `${API_ORIGIN}/api`,
      }),
  },
  cliScans: {
    reportPdf: (scanId: string) =>
      client.get<Blob>(`/cli/scans/${encodeURIComponent(scanId)}/report.pdf`, {
        baseURL: `${API_ORIGIN}/api`,
        responseType: 'blob',
      }),
  },
}
