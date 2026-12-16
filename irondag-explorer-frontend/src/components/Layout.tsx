import { useEffect, useRef, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { ErrorBoundary } from './ErrorBoundary'
import { SearchBar } from './SearchBar'
import { StatusDot } from './StatusDot'
import { linkState, useChainHead } from '@/lib/queries'

const NAV = [
  { to: '/',       label: 'Overview' },
  { to: '/blocks', label: 'Blocks' },
  { to: '/dag',    label: 'DAG' },
  { to: '/status', label: 'Status' },
  { to: '/dev',    label: 'Dev Tools' },
]

function navClass({ isActive }: { isActive: boolean }) {
  return `relative h-12 inline-flex items-center px-2.5 lg:px-3 text-sm whitespace-nowrap transition-colors ${
    isActive
      ? 'text-white after:absolute after:inset-x-2.5 lg:after:inset-x-3 after:bottom-0 after:h-[2px] after:rounded-full after:bg-brand-orange'
      : 'text-brand-muted hover:text-gray-100'
  }`
}

export function Layout() {
  const searchRef = useRef<HTMLInputElement>(null)
  const mobileSearchRef = useRef<HTMLInputElement>(null)
  const [menuOpen, setMenuOpen] = useState(false)
  const location = useLocation()
  const head = useChainHead()
  const link = linkState(head)
  const fullBleed = location.pathname === '/dag'

  useEffect(() => setMenuOpen(false), [location.pathname])

  // "/" or Ctrl/Cmd+K focuses search, unless the user is typing somewhere already.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const t = e.target as HTMLElement | null
      const typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)
      if ((e.key === '/' && !typing) || (e.key.toLowerCase() === 'k' && (e.ctrlKey || e.metaKey))) {
        e.preventDefault()
        const mobile = window.innerWidth < 768
        if (mobile) setMenuOpen(true)
        requestAnimationFrame(() => (mobile ? mobileSearchRef : searchRef).current?.focus())
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  return (
    <div className="min-h-screen flex flex-col">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[60] btn-primary">
        Skip to content
      </a>
      <header className="sticky top-0 z-50 border-b border-brand-border bg-brand-dark/80 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 h-12 flex items-center gap-5">
          <NavLink to="/" className="flex items-center gap-2 shrink-0" aria-label="IronDAG Explorer home">
            <img src="/irondag-logo.png" alt="" width={22} height={22} className="h-[22px] w-[22px]"
                 onError={e => (e.currentTarget.style.display = 'none')} />
            <span className="font-semibold text-white tracking-tight">
              Iron<span className="text-brand-orange">DAG</span>
            </span>
            <span className="hidden sm:inline font-mono text-[10px] uppercase tracking-[0.14em] text-brand-muted border border-brand-border rounded px-1.5 py-0.5">
              Testnet
            </span>
          </NavLink>

          <nav aria-label="Main" className="hidden md:flex items-center">
            {NAV.map(({ to, label }) => (
              <NavLink key={to} to={to} end={to === '/'} className={navClass}>{label}</NavLink>
            ))}
          </nav>

          <div className="ml-auto hidden md:block w-full max-w-xs">
            <SearchBar ref={searchRef} compact shortcut />
          </div>

          <div className="ml-auto md:ml-0 flex items-center gap-3">
            <StatusDot state={link} label={head.data != null ? `#${head.data.toLocaleString()}` : undefined} />
            <button
              type="button"
              className="md:hidden h-8 w-8 grid place-items-center rounded-lg border border-brand-border text-gray-300"
              aria-expanded={menuOpen}
              aria-controls="mobile-menu"
              aria-label={menuOpen ? 'Close menu' : 'Open menu'}
              onClick={() => setMenuOpen(o => !o)}
            >
              <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round">
                {menuOpen ? <path d="M4 4l8 8M12 4l-8 8" /> : <path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11" />}
              </svg>
            </button>
          </div>
        </div>

        {menuOpen && (
          <div id="mobile-menu" className="md:hidden border-t border-brand-border px-4 pb-4 pt-3 space-y-3 animate-sheet">
            <SearchBar ref={mobileSearchRef} compact />
            <nav aria-label="Main" className="grid grid-cols-2 gap-1">
              {NAV.map(({ to, label }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={to === '/'}
                  className={({ isActive }) =>
                    `h-10 px-3 inline-flex items-center rounded-lg text-sm ${isActive ? 'bg-white/[0.06] text-white' : 'text-gray-300'}`
                  }
                >
                  {label}
                </NavLink>
              ))}
            </nav>
          </div>
        )}
      </header>

      <main id="main" className={`flex-1 w-full mx-auto ${fullBleed ? 'max-w-[1600px] px-3 sm:px-4 py-4' : 'max-w-7xl px-4 py-6 sm:py-8'}`}>
        <ErrorBoundary key={location.pathname}><Outlet /></ErrorBoundary>
      </main>

      <footer className="border-t border-brand-border">
        <div className="max-w-7xl mx-auto px-4 py-4 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-brand-muted">
          <StatusDot
            state={link}
            label={link === 'live' ? `Testnet live${head.data != null ? ` · block ${head.data.toLocaleString()}` : ''}` : link === 'down' ? 'Node unreachable' : 'Connecting'}
          />
          <span className="font-mono">Chain ID 11569</span>
          <span>Post-quantum signatures only</span>
          <span className="ml-auto flex gap-4">
            <a href="https://irondag.io" className="hover:text-white">irondag.io</a>
            <a href="https://github.com/RunTimeAdmin/IronDAG" className="hover:text-white">Source</a>
            <a href="https://irondag.io/privacy.html" className="hover:text-white">Privacy</a>
            <a href="https://irondag.io/contact.html" className="hover:text-white">Contact</a>
          </span>
        </div>
      </footer>
    </div>
  )
}
