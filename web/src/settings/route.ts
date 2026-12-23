import { useSyncExternalStore } from 'react'

/**
 * The settings URL contract: /settings/{page} is one page of the settings area
 * (design §8.5), like /items/{id} is one item. /settings alone is the first page.
 */
export interface SettingsPageDef { id: string; label: string; paths: string[] }
export const SETTINGS_PAGES: SettingsPageDef[] = [
  { id: 'sources', label: 'Sources', paths: ['sources'] },
  { id: 'integrations', label: 'Integrations', paths: ['integrations'] },
  { id: 'llm', label: 'AI/LLM', paths: ['llm'] },
  { id: 'secrets', label: 'Secrets', paths: ['secrets'] },
  { id: 'network', label: 'Network', paths: ['network'] },
  { id: 'data', label: 'Data', paths: ['retention', 'grouping'] },
  { id: 'account', label: 'Account', paths: ['auth'] },
  { id: 'appearance', label: 'Appearance', paths: ['appearance'] },
  { id: 'watchlist', label: 'Watchlist', paths: ['watchlist'] },
  { id: 'ioc-tracker', label: 'IOC Tracker', paths: ['ioc_tracker'] },
  { id: 'audit', label: 'Audit log', paths: [] },
  { id: 'config', label: 'Config file', paths: [] },
]

export type SettingsRoute = { kind: 'none' } | { kind: 'page'; id: string } | { kind: 'unknown' }

export function parseSettingsPath(path: string): SettingsRoute {
  if (path === '/settings' || path === '/settings/') return { kind: 'page', id: SETTINGS_PAGES[0].id }
  const m = /^\/settings\/([a-z-]+)\/?$/.exec(path)
  if (!m) return path.startsWith('/settings/') ? { kind: 'unknown' } : { kind: 'none' }
  return SETTINGS_PAGES.some(p => p.id === m[1]) ? { kind: 'page', id: m[1] } : { kind: 'unknown' }
}

const EVENT = 'tt-nav'
function subscribe(cb: () => void) {
  window.addEventListener('popstate', cb)
  window.addEventListener(EVENT, cb)
  return () => { window.removeEventListener('popstate', cb); window.removeEventListener(EVENT, cb) }
}
export function useSettingsRoute(): SettingsRoute {
  const path = useSyncExternalStore(subscribe, () => location.pathname, () => '/')
  return parseSettingsPath(path)
}
export function settingsHref(id: string) { return `/settings/${id}` }
/** goSettings opens one settings page. */
export function goSettings(id: string) { history.pushState({}, '', settingsHref(id)); window.dispatchEvent(new Event(EVENT)) }
