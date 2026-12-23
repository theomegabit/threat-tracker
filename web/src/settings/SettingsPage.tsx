import { useEffect } from 'react'
import type { Session } from '../api'
import Account from '../Account'
import IntegrationsPage from '../integrations/IntegrationsPage'
import { sync } from '../sync'
import AuditPage from './AuditPage'
import ConfigPage from './ConfigPage'
import Placeholder from './Placeholder'
import SecretsPage from './SecretsPage'
import SectionForm from './SectionForm'
import SourcesPage from './SourcesPage'
import { goSettings, SETTINGS_PAGES, settingsHref, useSettingsRoute } from './route'
import './settings.css'

/** SettingsPage is the settings area (design §8.5): a list of pages and the page the URL names. */
export default function SettingsPage({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  const route = useSettingsRoute()
  const id = route.kind === 'page' ? route.id : ''
  // /settings alone is the first page: make the URL say so.
  useEffect(() => { if (location.pathname === '/settings' || location.pathname === '/settings/') history.replaceState({}, '', settingsHref(SETTINGS_PAGES[0].id)) }, [])
  return <div className="settings">
    <nav aria-label="Settings" className="settings-nav">
      <h2>Settings</h2>
      <ul>{SETTINGS_PAGES.map(p => <li key={p.id}>
        <a href={settingsHref(p.id)} aria-current={p.id === id ? 'page' : undefined} onClick={e => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return; e.preventDefault(); goSettings(p.id) }}>{p.label}</a>
      </li>)}</ul>
    </nav>
    <div className="settings-body" data-settings-page={id || 'unknown'}>
      {route.kind === 'unknown' && <section className="settings-block"><h2>No such settings page</h2><p>Choose a page from the list.</p></section>}
      {id === 'sources' && <SourcesPage />}
      {id === 'integrations' && <IntegrationsPage />}
      {id === 'llm' && <Placeholder title="AI/LLM" path="llm" arrives="LLM" />}
      {id === 'secrets' && <SecretsPage />}
      {id === 'network' && <SectionForm section="network" title="Network" intro="Where the worker may connect. Private, loopback, link-local and metadata addresses are always blocked and cannot be allowed here." restartNote="A change applies without a restart: the egress proxy picks it up within about 10 seconds (about 2 seconds when it tightens the rules)." />}
      {id === 'data' && <>
        <SectionForm section="retention" title="Data retention" intro="How long collected data and the audit log are kept." />
        <SectionForm section="grouping" title="Grouping" intro="How items are grouped in the lists." />
      </>}
      {id === 'account' && <Account session={session} onSession={onSession} />}
      {id === 'appearance' && <SectionForm section="appearance" title="Appearance" intro="The colour theme. The theme switch in the top bar changes the same setting." onSaved={() => void sync.reload()} />}
      {id === 'watchlist' && <SectionForm section="watchlist" title="Watchlist" intro="Items that mention these are flagged." />}
      {id === 'ioc-tracker' && <Placeholder title="IOC Tracker" path="ioc_tracker" arrives="IOC Tracker" />}
      {id === 'audit' && <AuditPage />}
      {id === 'config' && <ConfigPage />}
    </div>
  </div>
}
