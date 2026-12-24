import { useEffect, useRef, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { LoaderCircle } from 'lucide-react'
import { api } from '../api/client'

export function GitHubCallbackPage() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const started = useRef(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (started.current) return
    started.current = true
    const code = params.get('code')
    const state = params.get('state')
    if (!code || !state) {
      setError(params.get('error_description') ?? 'GitHub authorization was not completed')
      return
    }
    api.github.callback({ code, state })
      .then(() => navigate('/', { replace: true }))
      .catch((exception) => setError(exception instanceof Error ? exception.message : 'GitHub connection failed'))
  }, [navigate, params])

  if (error) return <div className="p-8 text-crimson">{error}</div>
  return <div className="flex h-64 items-center justify-center gap-3 text-zinc-300">
    <LoaderCircle className="animate-spin text-amux" /> Completing GitHub connection…
  </div>
}
