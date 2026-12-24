import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'

export function AppShell() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()

  return (
    <div className="min-h-screen bg-obsidian text-white">
      <header className="sticky top-0 z-40 border-b border-hairline bg-obsidian/90 backdrop-blur">
        <nav className="mx-auto flex h-[68px] max-w-7xl items-center gap-8 px-5">
          <Link className="text-xl font-black tracking-tight" to="/">ZeroFlaw<span className="ml-2 text-amux">.</span></Link>
          <div className="ml-auto flex items-center gap-5 text-sm text-zinc-400">
            <a className="hidden hover:text-white sm:block" href="/#how-it-works">How it works</a>
            <a className="hidden hover:text-white sm:block" href="/#privacy">Privacy</a>
            {user ? (
              <>
                <NavLink className="hover:text-white" to={user.role === 'ADMIN' ? '/admin' : '/dashboard'}>Dashboard</NavLink>
                <button className="text-zinc-400 hover:text-white" onClick={() => { logout(); navigate('/') }}>Sign out</button>
              </>
            ) : <Link className="rounded-md bg-amux px-4 py-2 font-semibold text-white hover:bg-blue-600" to="/login">Sign in</Link>}
          </div>
        </nav>
      </header>
      <main><Outlet /></main>
      <footer className="border-t border-hairline px-5 py-8 text-center text-xs text-zinc-500">
        ZeroFlaw · Local-first security tooling for developers.
      </footer>
    </div>
  )
}
