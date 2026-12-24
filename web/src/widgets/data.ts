import { useQuery } from '@tanstack/react-query'
import { api } from '../api'
import type { WidgetType } from './catalog'

/** The shared filters of a widget (design §8.2), as the config file holds them under `filters`. */
export type Filters = Record<string, unknown>

export const WINDOWS = ['1h', '6h', '12h', '24h', '3d', '7d', '14d', '30d'] as const
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'none'] as const
export const RANKINGS: [value: string, label: string, enabled: boolean][] = [
  ['newest', 'Newest', true], ['cvss', 'Highest CVSS', true], ['epss', 'Highest EPSS', true], ['source_count', 'Most sources', true],
  ['ioc_count', 'Most IOCs', true], ['discussed', 'Most discussed', true],
]

function strings(v: unknown): string[] { return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim() !== '') : typeof v === 'string' && v.trim() !== '' ? [v] : [] }

/** query turns a widget's filters into the API's query string. The keys the API does not know are left out. */
export function query(filters: Filters, extra: Record<string, string> = {}): string {
  const p = new URLSearchParams()
  for (const key of ['window', 'rank_by', 'bucket', 'stack_by']) if (typeof filters[key] === 'string' && filters[key] !== '') p.set(key, filters[key] as string)
  if (typeof filters.grouping === 'string' && filters.grouping !== '') p.set('mode', filters.grouping)
  if (typeof filters.limit === 'number') p.set('limit', String(filters.limit))
  for (const key of ['sources', 'severity', 'keywords', 'cves']) for (const v of strings(filters[key])) p.append(key, v)
  if (filters.kev_only === true) p.set('kev_only', 'true')
  if (filters.watchlist_only === true) p.set('watchlist_only', 'true')
  for (const [k, v] of Object.entries(extra)) p.set(k, v)
  return p.toString()
}

/** The endpoint of a widget type (one per kind; "items" is the list behind Count and the timeline bars). */
export type Endpoint = Exclude<WidgetType, 'ioc-hits'> | 'items'

/** useWidget reads one widget endpoint. It reads again when the server says stored data changed (see useConfigEvents); these reads are passive, so an unattended dashboard still reaches the idle sign-out. */
export function useWidget<T>(endpoint: Endpoint, qs: string, enabled = true) {
  return useQuery({ queryKey: ['widget', endpoint, qs], queryFn: () => api<T>(`widgets/${endpoint}?${qs}`, 'GET', undefined, true), enabled, retry: false, refetchOnWindowFocus: false, staleTime: 15_000 })
}

export interface Item { id: number; title: string; source: string; fetched_at: string; cvss: number | null; epss: number | null; kev: boolean; source_count?: number; ioc_count?: number; discussions?: number; platforms?: number; reasons?: string[] }
export interface SocialPost { platform: string; query: string; title: string | null; author: string | null; url: string; score: number | null; posted_at: string | null }
export interface ItemList { items: Item[]; total: number }
export interface Group { key: string; count: number; source_count: number; newest_at: string; cves: string[]; actors: string[]; items: { id: number; title: string; source: string; fetched_at: string; watchlist: boolean }[] }

/** fmtTime writes a time as "2026-12-06 14:05 UTC": the same everywhere, whatever the browser's zone. */
export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return 'never'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? 'unknown' : `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 16)} UTC`
}
export const num = (v: number | null | undefined, digits = 1) => (v === null || v === undefined ? '–' : v.toFixed(digits))
