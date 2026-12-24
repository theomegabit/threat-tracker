import { useSyncExternalStore } from 'react'

/**
 * The item URL contract (shared with the widgets): /items/{id} is the item.
 * Opened from a click inside the app it is a drawer over the current view
 * (history state ttDrawer); opened cold (typed, shared, reloaded without
 * state) it is a full page. /items alone is the item list.
 */
export type ItemRoute = { kind: 'none' } | { kind: 'list' } | { kind: 'page'; id: number } | { kind: 'drawer'; id: number }

const EVENT = 'tt-nav'
function key(): string { return `${location.pathname}|${(history.state as { ttDrawer?: boolean } | null)?.ttDrawer ? 'd' : 'p'}` }
function subscribe(cb: () => void) {
  window.addEventListener('popstate', cb)
  window.addEventListener(EVENT, cb)
  return () => { window.removeEventListener('popstate', cb); window.removeEventListener(EVENT, cb) }
}
export function parseRoute(k: string): ItemRoute {
  const [path, mode] = k.split('|')
  if (path === '/items') return { kind: 'list' }
  const m = /^\/items\/([1-9][0-9]{0,17})$/.exec(path)
  if (!m) return { kind: 'none' }
  return { kind: mode === 'd' ? 'drawer' : 'page', id: Number(m[1]) }
}
export function useItemRoute(): ItemRoute {
  const k = useSyncExternalStore(subscribe, key, () => '/|p')
  return parseRoute(k)
}
function changed() { window.dispatchEvent(new Event(EVENT)) }
/** openItem shows the item in a drawer over whatever is on screen. Back closes it. */
export function openItem(id: number) {
  // ttFrom is the page under the drawer, kept when one item opens another.
  const state = history.state as { ttDrawer?: boolean; ttFrom?: string } | null
  history.pushState({ ttDrawer: true, ttFrom: state?.ttDrawer ? state.ttFrom : location.pathname }, '', `/items/${id}`)
  changed()
}
/** openItemPage shows the item as a full page. */
export function openItemPage(id: number) { history.pushState({}, '', `/items/${id}`); changed() }
/** expandDrawer turns the open drawer into the full page of the same item, in place. */
export function expandDrawer(id: number) { history.replaceState({}, '', `/items/${id}`); changed() }
/** closeItem leaves the drawer (back) or, with no history of ours, goes to the dashboard. */
export function closeItem() {
  if ((history.state as { ttDrawer?: boolean } | null)?.ttDrawer) { history.back(); return }
  history.pushState({}, '', '/'); changed()
}
export function goHome() { history.pushState({}, '', '/'); changed() }
