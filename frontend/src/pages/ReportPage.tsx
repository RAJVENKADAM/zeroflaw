import { useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { Copy, Download, LoaderCircle } from 'lucide-react'
import { api, type FindingDetail, type VulnerabilityReport } from '../api/client'

export function ReportPage() {
  const { scanId } = useParams()
  const navigate = useNavigate()
  const [report, setReport] = useState<VulnerabilityReport | null>(null)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState<number | null>(null)

  useEffect(() => {
    if (!scanId) return
    api.scans.report(scanId).then((response) => setReport(response.data)).catch((exception) => setError(exception.message))
  }, [scanId])

  const copyFix = async (text: string, index: number) => {
    await navigator.clipboard.writeText(text)
    setCopied(index)
    setTimeout(() => setCopied(null), 1500)
  }

  const findingsByFile = report?.findings.reduce<Record<string, FindingDetail[]>>((groups, finding) => {
    const filePath = finding.filePath || 'snippet'
    groups[filePath] ??= []
    groups[filePath].push(finding)
    return groups
  }, {}) ?? {}

  if (error) return <div className="p-8 text-crimson">{error}</div>
  if (!report) return <div className="flex h-64 items-center justify-center"><LoaderCircle className="animate-spin text-amux" /></div>

  return (
    <div className="p-6">
      <div className="rounded-md border border-hairline bg-charcoal p-5">
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-mono text-xs text-zinc-400">SCAN {report.scanId}</span>
          <span className="rounded-full bg-crimson px-2 py-1 text-[10px] font-black">CRITICAL</span>
          <span className="ml-auto max-w-[50%] truncate rounded-full border border-hairline px-3 py-1 font-mono text-[10px] text-zinc-400">SHA-256 {report.verificationHash}</span>
          <button className="secondary-button" onClick={() => window.open(api.scans.pdfUrl(report.scanId), '_blank')}><Download size={14} /> Download Signed PDF</button>
        </div>
      </div>
      <section className="mt-5 rounded-md border border-hairline bg-charcoal p-6">
        <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-amux">Executive Summary</p>
        <p className="mt-3 max-w-4xl text-sm leading-7 text-zinc-300">{report.executiveSummary}</p>
        {report.repoFullName && <div className="mt-4 flex flex-wrap gap-2">
          <span className="metric-chip">Files Scanned: {report.filesScanned ?? 0}</span>
          <span className="metric-chip">{report.repoFullName}</span>
        </div>}
      </section>
      <div className="mt-5 space-y-5">
        {Object.entries(findingsByFile).map(([filePath, findings]) => (
          <section key={filePath} className="space-y-4">
            {(report.repoFullName || filePath !== 'snippet') && <h2 className="break-all border-b border-hairline pb-2 font-mono text-sm text-amux">{filePath}</h2>}
            {findings.map((finding, index) => (
          <article key={`${finding.ruleId}-${index}`} className="rounded-md border border-hairline bg-charcoal p-6">
            <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-amux">{String(index + 1).padStart(2, '0')} / Flaw</p>
            <div className="mt-3 flex flex-wrap gap-2">
              <span className="metric-chip">Line {finding.line}</span>
              <span className="metric-chip">Column {finding.column}</span>
              <span className="metric-chip">Sink {finding.sink}</span>
              <span className="metric-chip">{finding.ruleId}</span>
            </div>
            <h2 className="mt-5 text-lg font-bold">Why It Is Unsafe</h2>
            <p className="mt-2 text-sm leading-6 text-zinc-300">{finding.whyItIsUnsafe}</p>
            <h3 className="mt-6 text-sm font-bold text-zinc-300">Exploit Vector</h3>
            <pre className="mt-2 overflow-x-auto border border-hairline bg-obsidian p-4 font-mono text-xs text-crimson">{finding.exploitExample}</pre>
            <h3 className="mt-6 text-sm font-bold text-emerald">Verified Parameterized Fix</h3>
            <div className="mt-2 border-l-2 border-emerald bg-obsidian p-4">
              <div className="mb-3 flex justify-end">
                <button className="copy-button" onClick={() => copyFix(finding.secureCodeFix, index)}><Copy size={13} /> {copied === index ? 'Copied' : 'Copy Fix'}</button>
              </div>
              <pre className="overflow-x-auto font-mono text-xs text-zinc-200">{finding.secureCodeFix}</pre>
            </div>
            <button className="primary-button mt-5" onClick={() => navigate('/')}>Re-Verify Patched Code</button>
          </article>
            ))}
          </section>
        ))}
      </div>
    </div>
  )
}
