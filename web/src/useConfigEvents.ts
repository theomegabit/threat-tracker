import { useEffect } from 'react'
import { QUERY_KEY } from './dashboards'
import { QUERY_KEY as INTEGRATIONS_KEY } from './integrations/types'
import { IOC_KEY } from './ioc/data'
import { SETTINGS_KEY } from './settings/types'
import type { DashboardsData } from './dashboards'
import { queryClient, sync } from './sync'

const WIDGET_KEY = ['widget']

/**
 * useConfigEvents listens to the server's change stream. A notice that the
 * config file changed (hash only; never content) makes the page read it again,
 * unless the hash is the one it already holds, which is its own save coming
 * back. "hello" (first connect and every reconnect; it carries the file's hash, so a reconnect that missed nothing reads nothing) and "resync" cover notices
 * that may have been missed.
 */
export function useConfigEvents() {
  useEffect(() => {
    const source = new EventSource('/api/events')
    const known = () => queryClient.getQueryData<DashboardsData>(QUERY_KEY)?.hash
    source.addEventListener('hello', e => {
      let hash: string | undefined
      try { hash = (JSON.parse((e as MessageEvent<string>).data) as { hash?: string }).hash } catch { /* an old server: read the file */ }
      if (!hash || hash !== known()) void sync.reload()
      void queryClient.invalidateQueries({ queryKey: INTEGRATIONS_KEY })
      void queryClient.invalidateQueries({ queryKey: SETTINGS_KEY })
    })
    source.addEventListener('change', e => {
      let notice: { kind?: string; hash?: string } = {}
      try { notice = JSON.parse((e as MessageEvent<string>).data) as typeof notice } catch { return }
      if (notice.kind === 'resync' || (notice.kind === 'config' && notice.hash !== known())) void sync.reload()
      // The integrations page shows the file too (a hand edit appears without a refresh).
      if (notice.kind === 'resync' || notice.kind === 'config') void queryClient.invalidateQueries({ queryKey: INTEGRATIONS_KEY })
      // The settings pages show the file too: a hand edit shows on an open page.
      if (notice.kind === 'resync' || notice.kind === 'config') void queryClient.invalidateQueries({ queryKey: SETTINGS_KEY })
      if (notice.kind === 'resync') void queryClient.invalidateQueries({ queryKey: WIDGET_KEY })
      // The IOC Tracker shows the file's ioc_tracker settings too.
      if (notice.kind === 'resync' || notice.kind === 'config') void queryClient.invalidateQueries({ queryKey: IOC_KEY })
    })
    // Stored data changed (new items, enrichment): the widgets read again. The event carries no data.
    source.addEventListener('items', () => {
      void queryClient.invalidateQueries({ queryKey: WIDGET_KEY })
      void queryClient.invalidateQueries({ queryKey: IOC_KEY })
    })
    source.addEventListener('end', () => source.close())
    return () => source.close()
  }, [])
}
