import type { Dashboard, Widget } from './dashboards'
import { slug, uniqueId, withAllSizes } from './layout'
import type { WidgetType } from './widgets'

// The seven preset tabs of design §8.3, offered at first sign-in. Positions are
// for the 12-column desktop grid; the tablet and phone ones are derived.
type Spec = [type: WidgetType, title: string, filters: Record<string, unknown>, x: number, y: number, w: number, h: number]

const TABS: [name: string, widgets: Spec[]][] = [
  ['Overview', [
    ['emerging', '', { window: '24h', grouping: 'cve+title' }, 0, 0, 6, 8],
    ['count', 'New in 24 h', { window: '24h' }, 6, 0, 2, 2],
    ['count', 'New in 7 d', { window: '7d' }, 8, 0, 2, 2],
    ['count', 'New in 30 d', { window: '30d' }, 10, 0, 2, 2],
    ['timeline', '', { window: '30d', bucket: 'day', stack_by: 'severity' }, 6, 2, 6, 4],
    ['kev', '', { window: '7d' }, 6, 6, 6, 4],
    ['top-list', '', { rank_by: 'source_count', limit: 10, window: '7d', kev_only: false }, 0, 8, 12, 5],
  ]],
  ['Vulnerabilities', [
    ['cve-tracker', '', {}, 0, 0, 6, 7],
    ['top-list', 'Top by CVSS', { rank_by: 'cvss', limit: 10, window: '7d' }, 6, 0, 6, 7],
    ['top-list', 'Top by EPSS', { rank_by: 'epss', limit: 10, window: '7d' }, 0, 7, 6, 6],
    ['severity', '', { window: '7d' }, 6, 7, 3, 6],
    ['kev', '', { window: '7d' }, 9, 7, 3, 6],
  ]],
  ['Actors & campaigns', [
    ['actors', '', { window: '30d' }, 0, 0, 6, 7],
    ['emerging', 'Emerging, by actor', { window: '7d', grouping: 'actor' }, 6, 0, 6, 7],
    ['techniques', '', { window: '30d' }, 0, 7, 12, 6],
  ]],
  ['IOCs', [
    ['ioc-summary', '', { window: '7d' }, 0, 0, 6, 6],
    ['ioc-summary', 'Newest IOCs', { window: '24h' }, 6, 0, 6, 6],
    ['top-list', 'Items with the most IOCs', { rank_by: 'ioc_count', limit: 10, window: '7d' }, 0, 6, 12, 6],
  ]],
  ['Social chatter', [
    ['social', '', { window: '24h' }, 0, 0, 6, 9],
    ['most-discussed', '', { window: '7d', limit: 10 }, 6, 0, 6, 9],
  ]],
  ['Watchlist', [
    ['watchlist', '', { window: '7d' }, 0, 0, 8, 8],
    ['count', 'Watchlist hits, 24 h', { window: '24h', watchlist_only: true }, 8, 0, 4, 3],
    ['count', 'Watchlist hits, 7 d', { window: '7d', watchlist_only: true }, 8, 3, 4, 3],
  ]],
  ['Ops', [
    ['source-health', '', {}, 0, 0, 8, 7],
    ['timeline', 'Items per day', { window: '7d', bucket: 'day', stack_by: 'source' }, 8, 0, 4, 7],
    ['llm-usage', '', {}, 0, 7, 12, 3],
  ]],
]

export const PRESET_COUNT = TABS.length

/** presetTabs builds the seven tabs, with ids that do not clash with the ones in taken. */
export function presetTabs(taken: string[]): Dashboard[] {
  const ids = [...taken]
  return TABS.map(([name, specs]) => {
    const id = uniqueId(slug(name), ids)
    ids.push(id)
    const widgets: Widget[] = specs.map(([type, title, filters, x, y, w, h], i) => ({ id: `w${i + 1}`, type, title, filters, layout: { lg: { x, y, w, h } } }))
    return { id, name, widgets: withAllSizes(widgets) }
  })
}
