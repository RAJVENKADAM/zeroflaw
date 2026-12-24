import { useState } from 'react'
import { Navigate, useLocation, useSearchParams } from 'react-router-dom'
import { CheckCircle2, LoaderCircle, ShieldCheck } from 'lucide-react'
import { api } from '../api/client'
import { useAuth } from '../auth/AuthContext'

export function CliApprovalPage() {
  const { user } = useAuth()
  const location = useLocation()
  const [params] = useSearchParams()
  const [busy, setBusy] = useState(false)
  const [approved, setApproved] = useState(false)
  const [error, setError] = useState('')
  const userCode = (params.get('user_code') ?? '').trim().toUpperCase()
  const returnTo = `${location.pathname}${location.search}`

  if (!user) return <Navigate to={`/login?returnTo=${encodeURIComponent(returnTo)}`} replace />
  if (user.role !== 'DEVELOPER') return <div className="mx-auto max-w-lg px-5 py-20 text-center text-crimson">A developer account is required to approve a CLI connection.</div>

  const approve = async () => {
    setBusy(true)
    setError('')
    try {
      await api.cliDevice.approve(userCode)
      setApproved(true)
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : 'Unable to approve CLI connection')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto flex min-h-[calc(100vh-150px)] max-w-lg items-center px-5 py-12">
      <section className="w-full rounded-xl border border-hairline bg-charcoal p-7">
        <div className="mb-5 inline-flex rounded-md border border-hairline bg-obsidian p-3 text-emerald">
          {approved ? <CheckCircle2 size={21} /> : <ShieldCheck size={21} />}
        </div>
        <p className="font-mono text-xs uppercase tracking-[0.2em] text-amux">CLI device authorization</p>
        <h1 className="mt-2 text-2xl font-bold">{approved ? 'Device connected' : 'Approve ZeroFlaw CLI'}</h1>
        {approved ? (
          <p className="mt-3 text-sm leading-6 text-zinc-400">Return to your terminal. Your access token is issued directly to the waiting CLI.</p>
        ) : (
          <>
            <p className="mt-3 text-sm leading-6 text-zinc-400">Confirm that this code matches the one shown in your terminal.</p>
            <p className="mt-5 rounded-md border border-hairline bg-obsidian px-4 py-4 text-center font-mono text-2xl font-bold tracking-[0.2em]">{userCode || 'Missing code'}</p>
            {error && <p role="alert" className="mt-4 text-sm text-crimson">{error}</p>}
            <button disabled={busy || userCode.length !== 8} onClick={() => void approve()} className="mt-5 h-11 w-full rounded-md bg-amux text-sm font-bold hover:bg-blue-600 disabled:opacity-60">
              {busy ? <LoaderCircle className="mx-auto animate-spin" size={17} /> : 'Approve this device'}
            </button>
          </>
        )}
      </section>
    </div>
  )
}
