import { useEffect, useState } from 'react'
import { api } from './api'
import type { Session } from './api'
import DashboardView from './DashboardView'
import LockedBanner from './LockedBanner'
import { useDashboards, useNotice } from './dashboards'
import type { Theme } from './dashboards'
import { sync } from './sync'
import IntegrationsPage from './integrations/IntegrationsPage'
import IocView from './ioc/IocView'
import { openIoc, useIocRoute } from './ioc/route'
import ItemDrawer from './item/ItemDrawer'
import ItemList from './item/ItemList'
import ItemPage from './item/ItemPage'
import { goHome, parseRoute, useItemRoute } from './item/route'
import SettingsPage from './settings/SettingsPage'
import { goSettings, useSettingsRoute } from './settings/route'
import { useConfigEvents } from './useConfigEvents'
import { useTheme } from './useTheme'

type View = 'dashboard' | 'items' | 'integrations'
const THEMES: [Theme, string][] = [['light', 'Light'], ['dark', 'Dark'], ['auto', 'Auto']]

/** Shell is the signed-in frame (design §8.1): top bar, the two main views, theme switcher and account menu. */
export default function Shell({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  const route = useItemRoute()
  const settings = useSettingsRoute()
  const inSettings = settings.kind !== 'none'
  // The IOC Tracker has its own URL, so it is chosen by the URL, not by `view`.
  const ioc = useIocRoute()
  const inIoc = ioc.kind !== 'none'
  const [view, setView] = useState<View>(() => (parseRoute(`${location.pathname}|p`).kind === 'list' ? 'items' : 'dashboard')), [menu, setMenu] = useState(false)
  const query = useDashboards(sync)
  const [notice, dismiss] = useNotice()
  useTheme(query.data?.theme ?? 'auto')
  useConfigEvents()
  useEffect(() => () => { sync.reset() }, [])
  // Choosing a view from a full item page leaves the page (the URL goes home).
  function go(v: typeof view) { if (route.kind === 'page' || inSettings || inIoc) goHome(); setView(v) }
  const current = (v: View) => (!inSettings && !inIoc && view === v ? 'page' : undefined)
  async function signOut() {
    setMenu(false)
    onSession(await api<Session>('signout', 'POST', {}))
  }
  return <div className="shell">
    <header className="topbar">
      <h1 className="brand">ThreatTracker</h1>
      <nav aria-label="Main views" className="views">
        <button aria-current={current('dashboard')} className="nav" onClick={() => go('dashboard')}>Dashboard</button>
        <button aria-current={current('items')} className="nav" onClick={() => go('items')}>Items</button>
        <button aria-current={inIoc ? 'page' : undefined} className="nav" onClick={() => openIoc()}>IOC Tracker</button>
        <button aria-current={current('integrations')} className="nav" onClick={() => go('integrations')}>Integrations</button>
        <button aria-current={inSettings ? 'page' : undefined} className="nav" onClick={() => goSettings('sources')}>Settings</button>
      </nav>
      <div className="spacer" />
      <label className="theme">Theme <select aria-label="Theme" value={query.data?.theme ?? 'auto'} disabled={!query.data} onChange={e => sync.setTheme(e.target.value as Theme)}>
        {THEMES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></label>
      <div className="account-menu">
        <button aria-expanded={menu} aria-haspopup="menu" onClick={() => setMenu(!menu)}>Account menu: {session.username}</button>
        {menu && <div role="menu" className="menu">
          <button role="menuitem" onClick={() => { goSettings('account'); setMenu(false) }}>Account settings</button>
          <button role="menuitem" onClick={() => void signOut()}>Sign out</button>
        </div>}
      </div>
    </header>
    <LockedBanner />
    {notice && <p role="status" className="notice">{notice} <button onClick={dismiss}>Dismiss</button></p>}
    <main className="content">
      {inSettings ? <SettingsPage session={session} onSession={onSession} /> : route.kind === 'page' ? <ItemPage id={route.id} /> : <>
      {inIoc ? <IocView route={ioc} /> : <>
      {view === 'items' && <ItemList />}
      {view === 'dashboard' && (query.isError ? <p role="alert">The dashboards could not be loaded: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p> : !query.data ? <p>Loading…</p> : <DashboardView data={query.data} />)}
      {view === 'integrations' && <IntegrationsPage />}
      </>}
      </>}
    </main>
    {route.kind === 'drawer' && <ItemDrawer id={route.id} />}
  </div>
}
