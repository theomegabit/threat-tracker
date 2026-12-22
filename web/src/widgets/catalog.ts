// The widget catalog (design §8.2): the `type` values of the config schema, a
// label, a one-line description and the size a new widget gets on a 12-column
// grid. EMPTY says which types have no data yet: they show a message and make
// no request.
export const WIDGET_TYPES = ['emerging', 'top-list', 'count', 'timeline', 'severity', 'kev', 'watchlist', 'cve-tracker', 'actors', 'techniques', 'ioc-summary', 'social', 'most-discussed', 'source-health', 'ioc-hits'] as const
export type WidgetType = (typeof WIDGET_TYPES)[number]

export interface WidgetInfo { label: string; shows: string; w: number; h: number }

export const CATALOG: Record<WidgetType, WidgetInfo> = {
  emerging: { label: 'Emerging threats', shows: 'Newest items or groups, live', w: 6, h: 8 },
  'top-list': { label: 'Top list', shows: 'Top N by newest, most discussed, CVSS, EPSS or source count', w: 4, h: 6 },
  count: { label: 'Count', shows: 'New threats in the last N hours, days or weeks, with change against the previous period', w: 2, h: 2 },
  timeline: { label: 'Timeline', shows: 'Items per hour or day, stacked by severity or source', w: 6, h: 5 },
  severity: { label: 'Severity breakdown', shows: 'Count by CVSS band', w: 4, h: 5 },
  kev: { label: 'KEV added', shows: 'KEV entries added today or this week', w: 4, h: 5 },
  watchlist: { label: 'Watchlist', shows: 'Hits on your watchlist', w: 4, h: 6 },
  'cve-tracker': { label: 'CVE tracker', shows: 'Pinned CVEs with CVSS, EPSS trend, KEV and mentions', w: 6, h: 6 },
  actors: { label: 'Threat actor activity', shows: 'Mentions by actor over time', w: 6, h: 6 },
  techniques: { label: 'ATT&CK techniques', shows: 'Most-mentioned techniques', w: 6, h: 6 },
  'ioc-summary': { label: 'IOC summary', shows: 'IOC counts by type, newest IOCs', w: 4, h: 5 },
  social: { label: 'Social feed', shows: 'Posts from enabled X, Bluesky or Mastodon queries', w: 6, h: 7 },
  'most-discussed': { label: 'Most discussed', shows: 'Items ranked by discussion count', w: 4, h: 6 },
  'source-health': { label: 'Source health', shows: 'Last success, errors, next poll, items per day', w: 6, h: 5 },
  'ioc-hits': { label: 'Tracked IOC hits', shows: 'Tracked IOCs that appeared in new feed items, or whose lookup results changed', w: 4, h: 5 },
}

/** Widgets whose data arrives with a later card: a clear message, no data request, no made-up numbers. */
export const EMPTY: Partial<Record<WidgetType, string>> = {
  social: 'Needs the social integration (X, Bluesky or Mastodon queries). None is connected yet, so there are no posts to show.',
  'most-discussed': 'Needs the discussions integration. Discussion counts are not collected yet, so nothing can be ranked.',
  'ioc-hits': 'Needs the IOC Tracker. Track indicators there and the ones that appear in new feed items will show here.',
}
