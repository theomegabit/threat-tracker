import { useSyncExternalStore } from 'react'

/**
 * The IOC Tracker URL contract (design §8.6): /ioc-tracker is the list and
 * /ioc-tracker/{id} one tracked indicator. The URL carries the id only, never a
 * value. Under an item drawer the tracker page that opened it stays on screen
 * (history state ttFrom).
 */
export type IocRoute = { kind: 'none' } | { kind: 'list' } | { kind: 'detail'; id: number }

const EVENT = 'tt-nav'
function subscribe(cb: () => void) {
  window.addEventListener('popstate', cb)
  window.addEventListener(EVENT, cb)
  return () => { window.removeEventListener('popstate', cb); window.removeEventListener(EVENT, cb) }
}
function path(): string {
  const state = history.state as { ttDrawer?: boolean; ttFrom?: string } | null
  return state?.ttDrawer && location.pathname.startsWith('/items/') ? state.ttFrom ?? location.pathname : location.pathname
}
export function parseIocPath(p: string): IocRoute {
  if (p !== '/ioc-tracker' && !p.startsWith('/ioc-tracker/')) return { kind: 'none' }
  const m = /^\/ioc-tracker\/([1-9][0-9]{0,17})$/.exec(p)
  return m ? { kind: 'detail', id: Number(m[1]) } : { kind: 'list' }
}
export function useIocRoute(): IocRoute {
  return parseIocPath(useSyncExternalStore(subscribe, path, () => '/'))
}
export function iocHref(id: number) { return `/ioc-tracker/${id}` }
/** openIoc shows the list (no id) or one tracked indicator. */
export function openIoc(id?: number) { history.pushState({}, '', id === undefined ? '/ioc-tracker' : iocHref(id)); window.dispatchEvent(new Event(EVENT)) }
/** inApp runs `go` for a plain click on an in-app link; a modified click keeps the browser's own behaviour. */
export function inApp(e: React.MouseEvent, go: () => void) {
  if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
  e.preventDefault()
  go()
}
