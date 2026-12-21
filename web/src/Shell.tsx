import { useEffect, useState } from 'react'
import { api } from './api'
import type { Session } from './api'
import Account from './Account'
import DashboardView from './DashboardView'
import { useDashboards, useNotice } from './dashboards'
import type { Theme } from './dashboards'
import { sync } from './sync'
import { useConfigEvents } from './useConfigEvents'
import { useTheme } from './useTheme'

type View = 'dashboard' | 'ioc' | 'account'
const THEMES: [Theme, string][] = [['light', 'Light'], ['dark', 'Dark'], ['auto', 'Auto']]

/** Shell is the signed-in frame (design §8.1): top bar, the two main views, theme switcher and account menu. */
export default function Shell({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  const [view, setView] = useState<View>('dashboard'), [menu, setMenu] = useState(false)
  const query = useDashboards(sync)
  const [notice, dismiss] = useNotice()
  useTheme(query.data?.theme ?? 'auto')
  useConfigEvents()
  useEffect(() => () => { sync.reset() }, [])
  async function signOut() {
    setMenu(false)
    onSession(await api<Session>('signout', 'POST', {}))
  }
  return <div className="shell">
    <header className="topbar">
      <h1 className="brand">ThreatTracker</h1>
      <nav aria-label="Main views" className="views">
        <button aria-current={view === 'dashboard' ? 'page' : undefined} className="nav" onClick={() => setView('dashboard')}>Dashboard</button>
        <button aria-current={view === 'ioc' ? 'page' : undefined} className="nav" onClick={() => setView('ioc')}>IOC Tracker</button>
      </nav>
      <div className="spacer" />
      <label className="theme">Theme <select aria-label="Theme" value={query.data?.theme ?? 'auto'} disabled={!query.data} onChange={e => sync.setTheme(e.target.value as Theme)}>
        {THEMES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></label>
      <div className="account-menu">
        <button aria-expanded={menu} aria-haspopup="menu" onClick={() => setMenu(!menu)}>Account menu: {session.username}</button>
        {menu && <div role="menu" className="menu">
          <button role="menuitem" onClick={() => { setView('account'); setMenu(false) }}>Account settings</button>
          <button role="menuitem" onClick={() => void signOut()}>Sign out</button>
        </div>}
      </div>
    </header>
    {notice && <p role="status" className="notice">{notice} <button onClick={dismiss}>Dismiss</button></p>}
    <main className="content">
      {view === 'dashboard' && (query.isError ? <p role="alert">The dashboards could not be loaded: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p> : !query.data ? <p>Loading…</p> : <DashboardView data={query.data} />)}
      {view === 'ioc' && <section><h2>IOC Tracker</h2><p>Submitting and tracking indicators arrives in a later release.</p></section>}
      {view === 'account' && <Account session={session} onSession={onSession} />}
    </main>
  </div>
}
