import { QueryClient, useQuery } from '@tanstack/react-query'
import { useSyncExternalStore } from 'react'
import { api, ApiError } from './api'
import type { WidgetType } from './widgets'

export type Theme = 'light' | 'dark' | 'auto'
export interface GridPos { x: number; y: number; w: number; h: number }
export interface Widget {
  id: string
  type: WidgetType
  title: string
  filters: Record<string, unknown>
  layout: { lg?: GridPos; md?: GridPos; sm?: GridPos }
}
export interface Dashboard { id: string; name: string; widgets: Widget[] }
export interface DashboardsData { dashboards: Dashboard[]; theme: Theme; hash: string }

interface ServerWidget extends Omit<Widget, 'filters' | 'layout'> { filters: Record<string, unknown> | null; layout: { lg?: GridPos | null; md?: GridPos | null; sm?: GridPos | null } | null }
interface ServerData { dashboards: (Omit<Dashboard, 'widgets'> & { widgets: ServerWidget[] | null })[] | null; appearance: { theme: Theme }; hash: string }

export const QUERY_KEY = ['dashboards'] as const
/** Layout gestures are written this long after the last one ends; discrete edits go at once. */
export const LAYOUT_DEBOUNCE_MS = 1000

function normalize(raw: ServerData): DashboardsData {
  const pos = (p: GridPos | null | undefined) => (p ? { x: p.x, y: p.y, w: p.w, h: p.h } : undefined)
  return {
    hash: raw.hash,
    theme: raw.appearance.theme || 'auto',
    dashboards: (raw.dashboards ?? []).map(d => ({
      id: d.id, name: d.name,
      widgets: (d.widgets ?? []).map(w => ({ id: w.id, type: w.type, title: w.title ?? '', filters: w.filters ?? {}, layout: { lg: pos(w.layout?.lg), md: pos(w.layout?.md), sm: pos(w.layout?.sm) } })),
    })),
  }
}

/** canon is a stable text form of dashboards, for comparing what the server holds with what the page holds. */
export function canon(value: unknown): string {
  return JSON.stringify(value, (_k, v: unknown) => {
    if (v === null || v === undefined) return undefined
    if (typeof v === 'object' && !Array.isArray(v)) return Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : 1)).filter(([, x]) => x !== null && x !== undefined && !(typeof x === 'object' && !Array.isArray(x) && Object.keys(x as object).length === 0)))
    return v
  })
}

function wire(d: Dashboard[]) {
  return d.map(t => ({ id: t.id, name: t.name, widgets: t.widgets.map(w => ({ id: w.id, type: w.type, title: w.title, filters: w.filters, layout: { ...(w.layout.lg ? { lg: w.layout.lg } : {}), ...(w.layout.md ? { md: w.layout.md } : {}), ...(w.layout.sm ? { sm: w.layout.sm } : {}) } })) }))
}

let noticeText = ''
const noticeListeners = new Set<() => void>()
function setNotice(text: string) { noticeText = text; noticeListeners.forEach(l => l()) }
/** useNotice is the latest message about a save or a reload ('' when there is none). */
export function useNotice(): [string, () => void] {
  const text = useSyncExternalStore(l => { noticeListeners.add(l); return () => { noticeListeners.delete(l) } }, () => noticeText)
  return [text, () => setNotice('')]
}

/**
 * Sync keeps the page and the config file in step (design §9.2). Edits show at
 * once (the query cache is the working copy) and are written later: layout
 * gestures 1 s after the last one, everything else immediately. Writes go one
 * at a time, each carrying the hash of the file as last read; a refused write
 * (409) reloads, and when only other parts of the file changed it is sent
 * again, otherwise the file wins and a notice says so.
 */
export class Sync {
  private pendingDashboards: Dashboard[] | null = null
  private pendingTheme: Theme | null = null
  private timer: ReturnType<typeof setTimeout> | undefined
  private dueAt = 0
  private busy = false
  private reloadWanted = false
  private serverDashboards = ''
  private serverTheme: Theme = 'auto'
  readonly client: QueryClient

  constructor(client: QueryClient) { this.client = client }

  private data(): DashboardsData | undefined { return this.client.getQueryData<DashboardsData>(QUERY_KEY) }

  /** load reads the file's dashboards and theme (it changes nothing here). */
  private async load(): Promise<DashboardsData> { return normalize(await api<ServerData>('dashboards')) }

  /** initial is the first read after sign-in. */
  async initial(): Promise<DashboardsData> { const d = await this.load(); this.adopt(d); return d }

  /** adopt makes d what the page shows and what later saves are measured against. */
  private adopt(d: DashboardsData) {
    this.serverDashboards = canon(d.dashboards)
    this.serverTheme = d.theme
    this.pendingDashboards = null
    this.pendingTheme = null
    this.client.setQueryData<DashboardsData>(QUERY_KEY, d)
  }

  /** edit applies change to the working copy and schedules the write. */
  edit(change: (d: Dashboard[]) => Dashboard[], delayMs = 0) {
    const cur = this.data()
    if (!cur) return
    const next = change(cur.dashboards)
    this.client.setQueryData<DashboardsData>(QUERY_KEY, { ...cur, dashboards: next })
    this.pendingDashboards = next
    this.schedule(delayMs)
  }

  setTheme(theme: Theme) {
    const cur = this.data()
    if (!cur || cur.theme === theme) return
    this.client.setQueryData<DashboardsData>(QUERY_KEY, { ...cur, theme })
    this.pendingTheme = theme
    this.schedule(0)
  }

  /** reset forgets everything (sign-out). */
  reset() { clearTimeout(this.timer); this.timer = undefined; this.pendingDashboards = null; this.pendingTheme = null; setNotice(''); this.client.clear() }

  private schedule(delayMs: number) {
    const at = Date.now() + delayMs
    // A later, longer wait never delays something already due sooner.
    this.dueAt = this.timer === undefined ? at : Math.min(this.dueAt, at)
    clearTimeout(this.timer)
    this.timer = setTimeout(() => { this.timer = undefined; void this.flush() }, Math.max(0, this.dueAt - Date.now()))
  }

  private async flush() {
    if (this.busy) return
    this.busy = true
    try {
      while (this.pendingTheme !== null || this.pendingDashboards !== null) {
        if (this.timer !== undefined) break
        if (this.pendingTheme !== null) { const t = this.pendingTheme; this.pendingTheme = null; await this.save('appearance', { theme: t }) }
        else if (this.pendingDashboards !== null) {
          const d = this.pendingDashboards
          this.pendingDashboards = null
          // A gesture that changed nothing (a click on a handle) is not a save.
          if (canon(d) !== this.serverDashboards) await this.save('dashboards', { dashboards: wire(d) })
        }
      }
    } finally {
      this.busy = false
      if (this.reloadWanted) { this.reloadWanted = false; await this.reload() }
    }
  }

  private async save(kind: 'dashboards' | 'appearance', body: Record<string, unknown>) {
    for (let attempt = 0; attempt < 3; attempt++) {
      const cur = this.data()
      if (!cur) return
      try {
        const r = await api<{ hash: string }>(kind, 'PUT', { base: cur.hash, ...body })
        const now = this.data()
        if (now) this.client.setQueryData<DashboardsData>(QUERY_KEY, { ...now, hash: r.hash })
        if (kind === 'dashboards') this.serverDashboards = canon(JSON.parse(JSON.stringify(body.dashboards)))
        else this.serverTheme = body.theme as Theme
        return
      } catch (e) {
        if (!(e instanceof ApiError)) { setNotice('Could not save: the server did not answer.'); return }
        if (e.status === 409) {
          const remote = await this.fetchRemote()
          if (!remote) return
          if (kind === 'dashboards' ? canon(remote.dashboards) === this.serverDashboards : remote.theme === this.serverTheme) {
            // Only other parts of the file changed: take the new hash and send the change again.
            const now = this.data()
            if (now) this.client.setQueryData<DashboardsData>(QUERY_KEY, { ...now, hash: remote.hash })
            continue
          }
          this.adopt(remote)
          setNotice('The configuration file was changed elsewhere. Your last change was not saved; the page now shows the file.')
          return
        }
        const issues = Array.isArray(e.body.issues) ? (e.body.issues as { path: string; message: string }[]).map(i => `${i.path}: ${i.message}`).join('; ') : ''
        setNotice(`Could not save: ${issues || e.message}. The page now shows the file.`)
        const remote = await this.fetchRemote()
        if (remote) this.adopt(remote)
        return
      }
    }
    setNotice('The configuration file keeps changing; your last change was not saved.')
  }

  private async fetchRemote(): Promise<DashboardsData | null> {
    try { return await this.load() } catch { setNotice('Could not read the configuration file.'); return null }
  }

  /** reload re-reads the file after a change notice. Unsaved local edits survive unless the file's dashboards or theme changed. */
  async reload() {
    if (this.busy) { this.reloadWanted = true; return }
    const cur = this.data()
    const remote = await this.fetchRemote()
    if (!remote || (cur && remote.hash === cur.hash)) return
    const dirty = this.pendingDashboards !== null || this.pendingTheme !== null
    const sameAsBase = canon(remote.dashboards) === this.serverDashboards && remote.theme === this.serverTheme
    if (dirty && cur && sameAsBase) { this.client.setQueryData<DashboardsData>(QUERY_KEY, { ...cur, hash: remote.hash }); return }
    if (dirty) setNotice('The configuration file was changed elsewhere. Your last change was not saved; the page now shows the file.')
    else if (cur && (canon(cur.dashboards) !== canon(remote.dashboards) || cur.theme !== remote.theme)) setNotice('Updated from the configuration file.')
    this.adopt(remote)
  }
}

export function useDashboards(sync: Sync) {
  return useQuery({ queryKey: QUERY_KEY, queryFn: () => sync.initial(), staleTime: Infinity, gcTime: Infinity, retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false })
}
