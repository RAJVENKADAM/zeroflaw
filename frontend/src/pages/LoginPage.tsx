import { useState } from 'react'
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router-dom'
import { LockKeyhole } from 'lucide-react'
import { api } from '../api/client'
import { useAuth } from '../auth/AuthContext'

export function LoginPage() {
  const { user, setAuth } = useAuth()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const requestedReturnTo = searchParams.get('returnTo')
  const destination = requestedReturnTo?.startsWith('/') && !requestedReturnTo.startsWith('//')
    ? requestedReturnTo : '/dashboard'

  if (user) return <Navigate to={destination} replace />

  const submit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const response = await api.auth.login({ email, password })
      setAuth(response.data)
      navigate(destination, { replace: true })
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : 'Sign-in failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto flex min-h-[calc(100vh-150px)] max-w-md items-center px-5 py-12">
      <form className="w-full rounded-xl border border-hairline bg-charcoal p-7" onSubmit={(event) => void submit(event)}>
        <div className="mb-5 inline-flex rounded-md border border-hairline bg-obsidian p-3 text-amux"><LockKeyhole size={20} /></div>
        <h1 className="text-2xl font-bold">Sign in to ZeroFlaw</h1>
        <p className="mt-2 text-sm text-zinc-400">Open your repository scan dashboard.</p>
        <label className="mt-6 block text-xs text-zinc-400" htmlFor="email">Email</label>
        <input id="email" autoComplete="email" required type="email" value={email} onChange={(event) => setEmail(event.target.value)} className="mt-2 h-11 w-full rounded-md border border-hairline bg-obsidian px-3 text-sm outline-none focus:border-amux" />
        <label className="mt-4 block text-xs text-zinc-400" htmlFor="password">Password</label>
        <input id="password" autoComplete="current-password" required type="password" value={password} onChange={(event) => setPassword(event.target.value)} className="mt-2 h-11 w-full rounded-md border border-hairline bg-obsidian px-3 text-sm outline-none focus:border-amux" />
        {error && <p role="alert" className="mt-4 text-sm text-crimson">{error}</p>}
        <button disabled={busy} className="mt-5 h-11 w-full rounded-md bg-amux text-sm font-bold hover:bg-blue-600 disabled:opacity-60">
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
        <p className="mt-5 text-center text-xs text-zinc-500"><Link className="text-zinc-300 hover:text-white" to="/">Back to product guide</Link></p>
      </form>
    </div>
  )
}
