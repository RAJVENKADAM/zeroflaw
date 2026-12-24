import { createContext, useContext, useMemo, useState, type ReactNode } from 'react'
import type { AuthResponse, UserProfile } from '../api/client'

interface AuthContextValue {
  user: UserProfile | null
  token: string | null
  setAuth: (response: AuthResponse) => void
  logout: () => void
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('zeroflaw_token'))
  const [user, setUser] = useState<UserProfile | null>(() => {
    const saved = localStorage.getItem('zeroflaw_user')
    return saved ? JSON.parse(saved) as UserProfile : null
  })

  const value = useMemo<AuthContextValue>(() => ({
    user,
    token,
    setAuth: (response) => {
      localStorage.setItem('zeroflaw_token', response.token)
      localStorage.setItem('zeroflaw_user', JSON.stringify(response.user))
      setToken(response.token)
      setUser(response.user)
    },
    logout: () => {
      localStorage.removeItem('zeroflaw_token')
      localStorage.removeItem('zeroflaw_user')
      setToken(null)
      setUser(null)
    },
  }), [token, user])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) throw new Error('useAuth must be used inside AuthProvider')
  return context
}
