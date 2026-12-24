import { useEffect, useMemo, useState } from 'react'
import { Download, ExternalLink, GitBranch, LoaderCircle } from 'lucide-react'
import { api } from '../api/client'

type HistoryItem = {
  scanId: string
  status: string
  vulnerabilityCount: number
  createdAt: string
  repoFullName?: string
  repoBranch?: string
  filesScanned?: number
  vulnerableFiles?: string[]
  sourceType?: string
  securityScore?: number
  findings?: Array<{
    filePath: string
    lineNumber: number
    language: string
    severity: string
    ruleId: string
    remediationSummary: string
  }>
}

export function DashboardPage() {
  const [history, setHistory] = useState<HistoryItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [downloading, setDownloading] = useState<string | null>(null)

  useEffect(() => {
    api.developer.history().then((response) => setHistory(response.data.items))
      .catch((exception) => setError(exception instanceof Error ? exception.message : 'Unable to load scan history'))
      .finally(() => setLoading(false))
  }, [])

  const downloadReport = async (scan: HistoryItem) => {
    if (scan.sourceType !== 'CLI') {
      window.open(api.scans.pdfUrl(scan.scanId), '_blank')
      return
    }
    setDownloading(scan.scanId)
    setError('')
    try {
      const response = await api.cliScans.reportPdf(scan.scanId)
      const objectUrl = URL.createObjectURL(response.data)
      const anchor = document.createElement('a')
      anchor.href = objectUrl
      anchor.download = `ZeroFlaw-CLI-Audit-${scan.scanId}.pdf`
      anchor.click()
      URL.revokeObjectURL(objectUrl)
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : 'Unable to download report')
    } finally {
      setDownloading(null)
    }
  }

  const repositories = useMemo(() => {
    const groups = new Map<string, HistoryItem[]>()
    for (const scan of history) {
      if (!scan.repoFullName) continue
      const current = groups.get(scan.repoFullName) ?? []
      current.push(scan)
      groups.set(scan.repoFullName, current)
    }
    return [...groups.entries()].map(([fullName, scans]) => ({
      fullName,
      scans: scans.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)),
    }))
  }, [history])

  if (loading) return <div className="flex min-h-64 items-center justify-center"><LoaderCircle className="animate-spin text-amux" /></div>

  return (
    <div className="mx-auto max-w-7xl px-5 py-10">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-mono text-xs uppercase tracking-[0.2em] text-amux">Developer dashboard</p>
          <h1 className="mt-2 text-3xl font-black">Repository scans</h1>
          <p className="mt-2 text-sm text-zinc-400">Scan history grouped by GitHub repository.</p>
        </div>
        <a href="/#install" className="inline-flex items-center gap-2 rounded-md border border-hairline px-4 py-2 text-sm text-zinc-300 hover:border-zinc-500">
          <GitBranch size={15} /> CLI commands
        </a>
      </div>

      {error && <p role="alert" className="mt-6 rounded-md border border-crimson/30 bg-crimson/5 p-4 text-sm text-crimson">{error}</p>}

      {!error && repositories.length === 0 && (
        <div className="mt-8 rounded-xl border border-dashed border-hairline bg-charcoal/40 px-6 py-16 text-center">
          <GitBranch className="mx-auto text-zinc-500" size={24} />
          <h2 className="mt-4 text-lg font-bold">No repository scans yet</h2>
          <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-zinc-400">Connect ZeroFlaw from a Git repository and run a scan to start building repository history.</p>
          <a href="/#install" className="mt-5 inline-flex items-center gap-2 text-sm font-semibold text-amux hover:text-blue-400">View CLI commands <ExternalLink size={14} /></a>
        </div>
      )}

      <div className="mt-7 space-y-5">
        {repositories.map(({ fullName, scans }) => {
          const latest = scans[0]
          const score = latest.securityScore ?? Math.max(0, 100 - latest.vulnerabilityCount * 10)
          return (
            <section key={fullName} className="overflow-hidden rounded-xl border border-hairline bg-charcoal">
              <div className="flex flex-wrap items-center gap-4 border-b border-hairline px-5 py-4">
                <GitBranch size={18} className="text-zinc-400" />
                <div className="min-w-0 flex-1">
                  <h2 className="truncate font-bold">{fullName}</h2>
                  <p className="mt-1 font-mono text-xs text-zinc-500">{latest.repoBranch || 'branch unavailable'} · {latest.filesScanned ?? '—'} files scanned</p>
                </div>
                <div className="text-right">
                  <p className="text-[10px] uppercase tracking-wider text-zinc-500">Latest score</p>
                  <p className={`mt-1 font-mono text-2xl font-bold ${score >= 80 ? 'text-emerald' : score >= 50 ? 'text-amber-400' : 'text-crimson'}`}>{score}<span className="text-xs text-zinc-500"> / 100</span></p>
                </div>
              </div>
              <div className="grid gap-5 p-5 lg:grid-cols-[1fr_1.2fr]">
                <div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-zinc-300">Vulnerability trend</span>
                    <span className="text-zinc-500">Recent scans</span>
                  </div>
                  <div className="mt-4 flex h-20 items-end gap-2">
                    {scans.slice(0, 8).reverse().map((scan) => {
                      const height = Math.max(8, Math.min(100, scan.vulnerabilityCount * 12 + 8))
                      return <div key={scan.scanId} title={`${scan.vulnerabilityCount} finding(s) · ${new Date(scan.createdAt).toLocaleDateString()}`} className={`min-w-2 flex-1 rounded-t ${scan.vulnerabilityCount ? 'bg-crimson/70' : 'bg-emerald/70'}`} style={{ height: `${height}%` }} />
                    })}
                  </div>
                  <p className="mt-3 text-xs text-zinc-500">{scans.length} scan{scans.length === 1 ? '' : 's'} recorded</p>
                </div>
                <div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-zinc-300">Recent scan reports</span>
                    <span className="text-zinc-500">File and line detail in report</span>
                  </div>
                  <div className="mt-3 divide-y divide-hairline">
                    {scans.slice(0, 4).map((scan) => (
                      <div key={scan.scanId} className="flex flex-wrap items-center gap-3 py-3">
                        <span className={scan.status === 'SAFE' ? 'status-safe' : 'status-vulnerable'}>{scan.status}</span>
                        <span className="font-mono text-xs text-zinc-500">{new Date(scan.createdAt).toLocaleString()}</span>
                        <span className="ml-auto font-mono text-xs">{scan.vulnerabilityCount} issue{scan.vulnerabilityCount === 1 ? '' : 's'}</span>
                        {scan.sourceType !== 'CLI' && (
                          <button className="table-action" onClick={() => window.location.assign(`/report/${scan.scanId}`)}><ExternalLink size={13} /> View</button>
                        )}
                        <button className="table-action" disabled={downloading === scan.scanId} onClick={() => void downloadReport(scan)}>
                          <Download size={13} /> {downloading === scan.scanId ? 'Preparing…' : scan.sourceType === 'CLI' ? 'Professional report' : 'PDF'}
                        </button>
                      </div>
                    ))}
                  </div>
                  {latest.findings && latest.findings.length > 0 && (
                    <div className="mt-4 border-t border-hairline pt-4">
                      <p className="text-xs font-semibold text-zinc-300">Synced issue coordinates</p>
                      <ul className="mt-2 space-y-2">
                        {latest.findings.map((finding, index) => (
                          <li key={`${finding.filePath}:${finding.lineNumber}:${index}`} className="flex flex-wrap gap-x-2 font-mono text-[11px]">
                            <span className="text-crimson">{finding.severity}</span>
                            <span className="min-w-0 flex-1 truncate text-zinc-300">{finding.filePath}:{finding.lineNumber}</span>
                            <span className="text-zinc-500">{finding.ruleId}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </div>
            </section>
          )
        })}
      </div>
    </div>
  )
}
