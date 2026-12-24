// Checks of the widget catalog (design §8.2) that have a negative twin:
// widgets.spec.ts runs them against the real build and widgets-neg.spec.ts
// against a deliberately broken one, where each must throw. Every expected
// number is read from the database with SQL written separately from the API's
// (the fixture's design is asserted too, so a drifting fixture cannot hide a
// wrong answer). Nothing here prints a token or a request body.
import { expect } from '@playwright/test'
import type { Locator, Page } from '@playwright/test'
import { call, csrfToken, fileDashboards, sleep, sql, until } from './ui-helpers'

export interface WidgetSpec { id: string; type: string; title?: string; filters?: Record<string, unknown> }

export const num = (query: string) => Number(sql(query))
const lines = (query: string) => sql(query).split('\n').filter(Boolean)

/** The e2e user's hidden marks: the widgets leave those items out. */
export const VISIBLE = `NOT EXISTS (SELECT 1 FROM tt.item_marks m JOIN tt.users u ON u.id = m.user_id WHERE u.username = 'e2e' AND m.item_id = i.id AND m.hidden)`
export const ago = (interval: string) => `i.fetched_at >= now() - interval '${interval}'`
/** Items in the window with their highest CVSS, written as a join over a grouped subquery (the API uses a lateral one). */
export const WITH_CVSS = `tt.items i LEFT JOIN (SELECT ic.item_id, max(coalesce(c.cvss_v4, c.cvss_v3)) AS top, bool_or(c.kev) AS kev FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id GROUP BY ic.item_id) k ON k.item_id = i.id`

/** show replaces the dashboards with one tab "W" that holds exactly these widgets, and opens it. */
export async function show(page: Page, widgets: WidgetSpec[], { reload = true } = {}) {
  const got = await call(page, 'dashboards')
  const items = widgets.map((w, n) => ({ id: w.id, type: w.type, title: w.title ?? '', filters: w.filters ?? {}, layout: { lg: { x: (n % 2) * 6, y: Math.floor(n / 2) * 8, w: 6, h: 8 }, md: { x: 0, y: n * 8, w: 8, h: 8 }, sm: { x: 0, y: n * 8, w: 4, h: 8 } } }))
  const r = await call(page, 'dashboards', 'PUT', { base: got.body.hash, dashboards: [{ id: 'w', name: 'W', widgets: items }] }, await csrfToken(page))
  expect(r.status).toBe(200)
  if (reload) await page.goto('/')
  await expect(page.getByRole('navigation', { name: 'Main views' })).toBeVisible()
  await page.getByRole('tab', { name: 'W', exact: true }).click()
  for (const w of widgets) await expect(page.locator(`.widget[data-widget="${w.id}"]`)).toBeVisible()
}
export const widget = (page: Page, id: string): Locator => page.locator(`.widget[data-widget="${id}"]`)
/** attr reads a number from a data attribute inside a widget, waiting for it to render. */
export async function attr(page: Page, id: string, selector: string, name: string): Promise<number> {
  const el = widget(page, id).locator(selector).first()
  await expect(el).toBeVisible({ timeout: 15_000 })
  return Number(await el.getAttribute(name))
}
export const count = (page: Page, id: string) => attr(page, id, '[data-count].big', 'data-count')
export const previous = (page: Page, id: string) => attr(page, id, '[data-previous]', 'data-previous')

// ── Count ─────────────────────────────────────────────────────────────────

/** Count shows the items of the window and, next to them, the period before it. */
export async function checkCount(page: Page) {
  await show(page, [{ id: 'c24', type: 'count', filters: { window: '24h' } }, { id: 'c7', type: 'count', filters: { window: '7d' } }])
  const cur24 = num(`SELECT count(*) FROM tt.items i WHERE ${ago('24 hours')} AND ${VISIBLE}`)
  const prev24 = num(`SELECT count(*) FROM tt.items i WHERE i.fetched_at >= now() - interval '48 hours' AND i.fetched_at < now() - interval '24 hours' AND ${VISIBLE}`)
  const cur7 = num(`SELECT count(*) FROM tt.items i WHERE ${ago('7 days')} AND ${VISIBLE}`)
  const prev7 = num(`SELECT count(*) FROM tt.items i WHERE i.fetched_at >= now() - interval '14 days' AND i.fetched_at < now() - interval '7 days' AND ${VISIBLE}`)
  expect([cur24, prev24, cur7, prev7]).toEqual([8, 4, 16, 1]) // the fixture's design
  expect([await count(page, 'c24'), await previous(page, 'c24')]).toEqual([cur24, prev24])
  expect([await count(page, 'c7'), await previous(page, 'c7')]).toEqual([cur7, prev7])
}

/** Count expands into the items it counted, each linked to /items/{id}. */
export async function checkCountExpands(page: Page) {
  await show(page, [{ id: 'c24', type: 'count', filters: { window: '24h' } }])
  const expected = lines(`SELECT i.id FROM tt.items i WHERE ${ago('24 hours')} AND ${VISIBLE} ORDER BY i.id`).map(Number)
  await widget(page, 'c24').getByRole('button', { name: 'Show items' }).click()
  const links = widget(page, 'c24').locator('li[data-item] a')
  await expect(links).toHaveCount(expected.length)
  const hrefs = (await links.evaluateAll(a => a.map(x => x.getAttribute('href') ?? ''))).sort()
  expect(hrefs).toEqual(expected.map(id => `/items/${id}`).sort())
}

// ── Filters ───────────────────────────────────────────────────────────────

/** The sources filter keeps the items the named sources carried. */
export async function checkFilterSources(page: Page) {
  await show(page, [{ id: 'cs', type: 'count', filters: { window: '7d', sources: ['fx-b'] } }, { id: 'cs2', type: 'count', filters: { window: '7d', sources: ['fx-a', 'fx-c'] } }])
  const one = num(`SELECT count(*) FROM tt.items i WHERE ${ago('7 days')} AND ${VISIBLE} AND (i.source_id = 'fx-b' OR EXISTS (SELECT 1 FROM tt.item_sources s WHERE s.item_id = i.id AND s.source_id = 'fx-b'))`)
  const two = num(`SELECT count(*) FROM tt.items i WHERE ${ago('7 days')} AND ${VISIBLE} AND (i.source_id IN ('fx-a', 'fx-c') OR EXISTS (SELECT 1 FROM tt.item_sources s WHERE s.item_id = i.id AND s.source_id IN ('fx-a', 'fx-c')))`)
  expect(one).toBeLessThan(16) // the filter must matter
  expect([await count(page, 'cs'), await count(page, 'cs2')]).toEqual([one, two])
}

/** The severity filter keeps the items in the chosen CVSS bands. */
export async function checkFilterSeverity(page: Page) {
  await show(page, [{ id: 'sv', type: 'count', filters: { window: '7d', severity: ['critical', 'high'] } }, { id: 'sn', type: 'count', filters: { window: '7d', severity: ['none'] } }])
  const hi = num(`SELECT count(*) FROM ${WITH_CVSS} WHERE ${ago('7 days')} AND ${VISIBLE} AND k.top >= 7`)
  const none = num(`SELECT count(*) FROM ${WITH_CVSS} WHERE ${ago('7 days')} AND ${VISIBLE} AND coalesce(k.top, 0) <= 0`)
  expect([hi, none]).toEqual([5, 8])
  expect([await count(page, 'sv'), await count(page, 'sn')]).toEqual([hi, none])
}

/** The keywords filter keeps the items whose title has any of the words; kev_only keeps items that mention a KEV CVE. */
export async function checkFilterKeywordsKev(page: Page) {
  await show(page, [{ id: 'kw', type: 'count', filters: { window: '7d', keywords: ['ransomware', 'router'] } }, { id: 'kv', type: 'count', filters: { window: '7d', kev_only: true } }])
  const kw = num(`SELECT count(*) FROM tt.items i WHERE ${ago('7 days')} AND ${VISIBLE} AND (i.title ILIKE '%ransomware%' OR i.title ILIKE '%router%')`)
  const kev = num(`SELECT count(*) FROM ${WITH_CVSS} WHERE ${ago('7 days')} AND ${VISIBLE} AND k.kev`)
  expect([kw, kev]).toEqual([5, 3])
  expect([await count(page, 'kw'), await count(page, 'kv')]).toEqual([kw, kev])
}

/** KEV only is a filter of its own: it is honoured, not ignored. */
export async function checkFilterKev(page: Page) {
  await show(page, [{ id: 'kv', type: 'count', filters: { window: '7d', kev_only: true } }])
  const kev = num(`SELECT count(*) FROM ${WITH_CVSS} WHERE ${ago('7 days')} AND ${VISIBLE} AND k.kev`)
  expect(kev).toBe(3)
  expect(await count(page, 'kv')).toBe(kev)
}

/** The time window filter, and the filters edited in the widget's own panel (saved to the config file). */
export async function checkFilterWindowAndEditor(page: Page) {
  await show(page, [{ id: 'cw', type: 'count', filters: { window: '24h' } }])
  const in48 = num(`SELECT count(*) FROM tt.items i WHERE ${ago('48 hours')} AND ${VISIBLE}`)
  await widget(page, 'cw').getByRole('button', { name: /^Filters for/ }).click()
  await widget(page, 'cw').getByLabel('Time window').selectOption('3d')
  await widget(page, 'cw').getByLabel(/^Sources/).fill('fx-a')
  await widget(page, 'cw').getByRole('button', { name: 'Save filters' }).click()
  const expected = num(`SELECT count(*) FROM tt.items i WHERE ${ago('3 days')} AND ${VISIBLE} AND (i.source_id = 'fx-a' OR EXISTS (SELECT 1 FROM tt.item_sources s WHERE s.item_id = i.id AND s.source_id = 'fx-a'))`)
  expect(in48).toBeGreaterThan(8)
  await until('count follows the edited filters', async () => (await count(page, 'cw')) === expected)
  await until('the filters are in the config file', () => {
    const f = fileDashboards().flatMap(t => t.widgets).find(w => w.id === 'cw')?.filters ?? {}
    return f.window === '3d' && JSON.stringify(f.sources) === '["fx-a"]'
  })
}

/** Grouping per widget: the same window grouped three ways. */
export async function checkGroupingOverride(page: Page) {
  await show(page, [
    { id: 'ge', type: 'emerging', filters: { window: '24h', grouping: 'cve+title' } },
    { id: 'ga', type: 'emerging', filters: { window: '24h', grouping: 'actor' } },
    { id: 'gn', type: 'emerging', filters: { window: '24h', grouping: 'none' } },
  ])
  const visible = num(`SELECT count(*) FROM tt.items i WHERE ${ago('24 hours')} AND ${VISIBLE}`)
  const sizes = async (id: string) => (await widget(page, id).locator('li[data-group]').evaluateAll(l => l.map(x => Number(x.getAttribute('data-count'))))).sort((a, b) => b - a)
  await expect(widget(page, 'gn').locator('li[data-group]')).toHaveCount(visible)
  await expect(widget(page, 'ge').locator('ul[data-mode]')).toHaveAttribute('data-mode', 'cve+title')
  await expect(widget(page, 'ga').locator('ul[data-mode]')).toHaveAttribute('data-mode', 'actor')
  // cve+title joins the two items that share CVE-2031-1002; actor joins the two that share APT-FX1.
  const group = (id: string, title: string) => widget(page, id).locator(`li[data-group]:has(> a:text-is("${title}"))`)
  const router = 'Router firmware flaw under attack', phishing = 'Phishing kit sells on underground forum'
  await expect(group('ge', router)).toHaveAttribute('data-count', '2')
  await expect(group('ga', phishing)).toHaveAttribute('data-count', '2')
  expect(await sizes('ge')).toEqual([2, 1, 1, 1, 1, 1, 1])
  expect(await sizes('ga')).toEqual([2, 1, 1, 1, 1, 1, 1])
  expect(await sizes('gn')).toEqual([1, 1, 1, 1, 1, 1, 1, 1])
  // The router items are not joined in actor mode, the phishing items not in cve+title mode.
  await expect(group('ga', router)).toHaveAttribute('data-count', '1')
  await expect(group('ge', phishing)).toHaveAttribute('data-count', '1')
}

// ── Timeline ──────────────────────────────────────────────────────────────

/** A bar's total is the SQL count of its hour; clicking it lists exactly the items of that hour. */
export async function checkTimelineBarClick(page: Page) {
  await show(page, [{ id: 'tl', type: 'timeline', filters: { window: '24h', bucket: 'hour', stack_by: 'severity' } }])
  const perHour = new Map(lines(`SELECT to_char(date_trunc('hour', i.fetched_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD"T"HH24:00:00"Z"'), count(*) FROM tt.items i
    WHERE i.fetched_at >= date_trunc('hour', now() - interval '24 hours') AND ${VISIBLE} GROUP BY 1`).map(l => { const [k, n] = l.split('|'); return [k, Number(n)] as const }))
  const bars = widget(page, 'tl').locator('g.bar')
  await expect(bars.first()).toBeVisible({ timeout: 15_000 })
  const got = new Map((await bars.evaluateAll(b => b.map(x => [x.getAttribute('data-start')!, Number(x.getAttribute('data-total'))] as const))).filter(([, n]) => n > 0).map(([s, n]) => [s.replace('.000Z', 'Z'), n] as const))
  expect(Object.fromEntries(got)).toEqual(Object.fromEntries(perHour))
  expect([...got.values()].reduce((a, b) => a + b, 0)).toBe(num(`SELECT count(*) FROM tt.items i WHERE i.fetched_at >= date_trunc('hour', now() - interval '24 hours') AND ${VISIBLE}`))
  // Click the bar of the hour with the most items (the first when tied): the list shows those items only.
  const [start] = [...got.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))[0]
  const ids = lines(`SELECT i.id FROM tt.items i WHERE date_trunc('hour', i.fetched_at AT TIME ZONE 'UTC') = '${start.replace('Z', '').replace('T', ' ')}'::timestamp AND ${VISIBLE} ORDER BY i.id`).map(Number)
  await widget(page, 'tl').locator(`g.bar[data-start^="${start.slice(0, 13)}"] rect.hit`).click()
  const links = widget(page, 'tl').locator('.picked-list li[data-item] a')
  await expect(links).toHaveCount(ids.length)
  expect((await links.evaluateAll(a => a.map(x => x.getAttribute('href') ?? ''))).sort()).toEqual(ids.map(id => `/items/${id}`).sort())
  await widget(page, 'tl').getByRole('button', { name: 'Clear' }).click()
  await expect(widget(page, 'tl').locator('.picked-list')).toHaveCount(0)
}

/** Stacked by source over days: each day's total and its per-source parts match SQL. */
export async function checkTimelineBySource(page: Page) {
  await show(page, [{ id: 'ts', type: 'timeline', filters: { window: '7d', bucket: 'day', stack_by: 'source' } }])
  const expected = new Map(lines(`SELECT to_char(date_trunc('day', i.fetched_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD"T"00:00:00"Z"'), i.source_id, count(*) FROM tt.items i
    WHERE i.fetched_at >= date_trunc('day', now() AT TIME ZONE 'UTC' - interval '7 days') AT TIME ZONE 'UTC' AND ${VISIBLE} GROUP BY 1, 2`).map(l => { const [d, s, n] = l.split('|'); return [`${d} ${s}`, Number(n)] as const }))
  const bars = widget(page, 'ts').locator('g.bar')
  await expect(bars.first()).toBeVisible({ timeout: 15_000 })
  const got = await bars.evaluateAll(b => b.flatMap(g => [...g.querySelectorAll('rect.seg')].map(r => [`${g.getAttribute('data-start')!.replace('.000Z', 'Z')} ${r.getAttribute('data-series')!}`, Number(r.getAttribute('data-count'))] as const)))
  expect(Object.fromEntries(got)).toEqual(Object.fromEntries(expected))
}

// ── Other widgets ─────────────────────────────────────────────────────────

export async function checkSeverity(page: Page) {
  await show(page, [{ id: 'sv', type: 'severity', filters: { window: '7d' } }])
  const bands = ['critical', 'high', 'medium', 'low', 'none']
  const rows = lines(`SELECT CASE WHEN k.top >= 9 THEN 'critical' WHEN k.top >= 7 THEN 'high' WHEN k.top >= 4 THEN 'medium' WHEN k.top > 0 THEN 'low' ELSE 'none' END, count(*)
    FROM ${WITH_CVSS} WHERE ${ago('7 days')} AND ${VISIBLE} GROUP BY 1`).map(l => l.split('|'))
  const expected = Object.fromEntries(bands.map(b => [b, Number(rows.find(r => r[0] === b)?.[1] ?? 0)]))
  expect(expected).toEqual({ critical: 2, high: 3, medium: 2, low: 1, none: 8 })
  for (const b of bands) expect(await attr(page, 'sv', `li[data-band="${b}"]`, 'data-count')).toBe(expected[b])
}

export async function checkTopLists(page: Page) {
  await show(page, [
    { id: 'tc', type: 'top-list', filters: { rank_by: 'cvss', limit: 5, window: '7d' } },
    { id: 'te', type: 'top-list', filters: { rank_by: 'epss', limit: 3, window: '7d' } },
    { id: 'ts', type: 'top-list', filters: { rank_by: 'source_count', limit: 4, window: '7d' } },
    { id: 'tn', type: 'top-list', filters: { rank_by: 'newest', limit: 3, window: '7d' } },
  ])
  const ids = async (id: string) => (await widget(page, id).locator('li[data-item]').evaluateAll(l => l.map(x => Number(x.getAttribute('data-item')))))
  const top = (order: string, from = 'tt.items i', where = '') => lines(`SELECT i.id FROM ${from} WHERE ${ago('7 days')} AND ${VISIBLE} ${where} ORDER BY ${order}`).map(Number)
  await expect(widget(page, 'tc').locator('li[data-item]').first()).toBeVisible({ timeout: 15_000 })
  expect(await ids('tc')).toEqual(top('k.top DESC, i.fetched_at DESC, i.id DESC LIMIT 5', WITH_CVSS, 'AND k.top IS NOT NULL'))
  const epssFrom = `tt.items i JOIN (SELECT ic.item_id, max(c.epss) AS e FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id GROUP BY 1) k ON k.item_id = i.id`
  expect(await ids('te')).toEqual(top('k.e DESC, i.fetched_at DESC, i.id DESC LIMIT 3', epssFrom, 'AND k.e IS NOT NULL'))
  const scFrom = `tt.items i JOIN (SELECT item_id, count(DISTINCT source_id) AS n FROM (SELECT id AS item_id, source_id FROM tt.items UNION SELECT item_id, source_id FROM tt.item_sources) u GROUP BY 1) k ON k.item_id = i.id`
  expect(await ids('ts')).toEqual(top('k.n DESC, i.fetched_at DESC, i.id DESC LIMIT 4', scFrom))
  expect(await ids('tn')).toEqual(top('i.fetched_at DESC, i.id DESC LIMIT 3'))
  // "Most discussed" is offered and answered (the suite stores no discussions, so the list is empty; discussion-e2e proves the ranking).
  await widget(page, 'tc').getByRole('button', { name: /^Filters for/ }).click()
  await expect(widget(page, 'tc').getByRole('option', { name: /Most discussed/ })).toBeEnabled()
  const discussed = await call(page, 'widgets/top-list?rank_by=discussed')
  expect(discussed.status).toBe(200)
  expect((await call(page, 'widgets/top-list?rank_by=nonsense')).status).toBe(400)
}

export async function checkKev(page: Page) {
  await show(page, [{ id: 'kv', type: 'kev', filters: { window: '7d' } }, { id: 'kw', type: 'kev', filters: { window: '30d' } }])
  const week = num(`SELECT count(*) FROM tt.cves WHERE kev AND kev_added_at >= now() - interval '7 days'`)
  const today = num(`SELECT count(*) FROM tt.cves WHERE kev AND kev_added_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`)
  const month = num(`SELECT count(*) FROM tt.cves WHERE kev AND kev_added_at >= now() - interval '30 days'`)
  expect([today, week, month]).toEqual([1, 2, 3])
  expect([await attr(page, 'kv', '[data-kev-today]', 'data-kev-today'), await attr(page, 'kv', '[data-kev-window]', 'data-kev-window'), await attr(page, 'kw', '[data-kev-window]', 'data-kev-window')]).toEqual([today, week, month])
  expect(await widget(page, 'kv').locator('tr[data-cve]').count()).toBe(week)
}

export async function checkWatchlist(page: Page) {
  await show(page, [{ id: 'wl', type: 'watchlist', filters: { window: '7d' } }, { id: 'wc', type: 'count', filters: { window: '24h', watchlist_only: true } }])
  const hits = lines(`SELECT DISTINCT i.id FROM tt.items i JOIN tt.item_watch w ON w.item_id = i.id WHERE ${ago('7 days')} AND ${VISIBLE} ORDER BY 1`).map(Number)
  const hits24 = num(`SELECT count(DISTINCT i.id) FROM tt.items i JOIN tt.item_watch w ON w.item_id = i.id WHERE ${ago('24 hours')} AND ${VISIBLE}`)
  expect([hits.length, hits24]).toEqual([3, 2])
  expect(await attr(page, 'wl', '[data-total]', 'data-total')).toBe(hits.length)
  expect((await widget(page, 'wl').locator('li[data-item]').evaluateAll(l => l.map(x => Number(x.getAttribute('data-item'))))).sort((a, b) => a - b)).toEqual(hits)
  await expect(widget(page, 'wl').locator('li[data-item] .tags .chip').first()).toContainText('keyword:ransomware')
  expect(await count(page, 'wc')).toBe(hits24)
}

export async function checkCveTracker(page: Page) {
  await show(page, [{ id: 'cv', type: 'cve-tracker', filters: { cves: ['CVE-2031-1001', 'CVE-2031-1002', 'CVE-2031-9999'] } }])
  const rows = lines(`SELECT c.cve_id, coalesce(c.cvss_v3, c.cvss_v4), c.epss, c.kev, (SELECT count(*) FROM tt.item_cves ic WHERE ic.cve_id = c.id) FROM tt.cves c WHERE c.cve_id IN ('CVE-2031-1001', 'CVE-2031-1002') ORDER BY 1`).map(l => l.split('|'))
  expect(rows.map(r => [r[0], Number(r[1]), Number(r[2]), r[3], Number(r[4])])).toEqual([['CVE-2031-1001', 9.8, 0.9, 't', 2], ['CVE-2031-1002', 7.5, 0.5, 'f', 2]])
  for (const r of rows) {
    const cells = await widget(page, 'cv').locator(`tr[data-cve="${r[0]}"] td`).allTextContents()
    expect(cells.slice(0, 2)).toEqual([r[0], Number(r[1]).toFixed(1)])
    expect(cells[2]).toBe(Number(r[2]).toFixed(3))
    expect(cells[3].startsWith(r[3] === 't' ? 'Yes' : 'No')).toBe(true)
    expect(cells[4]).toBe(r[4])
  }
  await expect(widget(page, 'cv').locator('tr[data-cve="CVE-2031-9999"]')).toContainText('not seen yet')
  await expect(widget(page, 'cv')).toContainText('EPSS trend: not available yet')
}

export async function checkActorsTechniques(page: Page) {
  await show(page, [{ id: 'ac', type: 'actors', filters: { window: '7d' } }, { id: 'te', type: 'techniques', filters: { window: '7d' } }])
  const actors = Object.fromEntries(lines(`SELECT a.canonical_name, count(*) FROM tt.items i JOIN tt.item_actors ia ON ia.item_id = i.id JOIN tt.actors a ON a.id = ia.actor_id WHERE ${ago('7 days')} AND ${VISIBLE} GROUP BY 1`).map(l => { const [n, c] = l.split('|'); return [n, Number(c)] }))
  const techs = Object.fromEntries(lines(`SELECT t.technique_id, count(*) FROM tt.items i JOIN tt.item_techniques t ON t.item_id = i.id WHERE ${ago('7 days')} AND ${VISIBLE} GROUP BY 1`).map(l => { const [n, c] = l.split('|'); return [n, Number(c)] }))
  expect(actors).toEqual({ 'APT-FX1': 2, 'APT-FX2': 1 })
  expect(techs).toEqual({ T1566: 2, T1486: 1, T1059: 1 })
  await expect(widget(page, 'ac').locator('li[data-actor]')).toHaveCount(Object.keys(actors).length, { timeout: 15_000 })
  for (const [name, n] of Object.entries(actors)) expect(await attr(page, 'ac', `li[data-actor="${name}"]`, 'data-total')).toBe(n)
  for (const [id, n] of Object.entries(techs)) expect(await attr(page, 'te', `li[data-technique="${id}"]`, 'data-count')).toBe(n)
}

/** IOC counts by type match SQL; the newest values are defanged and nothing in the widget is a link. */
export async function checkIocSummary(page: Page) {
  const read = page.waitForRequest(r => r.url().includes('/api/widgets/ioc-summary'))
  await show(page, [{ id: 'io', type: 'ioc-summary', filters: { window: '7d' } }])
  expect((await read).headers()['x-tt-passive']).toBe('1') // widget reads are passive: they do not extend the session's idle time
  const types = Object.fromEntries(lines(`SELECT x.type, count(DISTINCT x.id) FROM tt.items i JOIN tt.item_iocs ii ON ii.item_id = i.id JOIN tt.iocs x ON x.id = ii.ioc_id WHERE ${ago('7 days')} AND ${VISIBLE} GROUP BY 1`).map(l => { const [n, c] = l.split('|'); return [n, Number(c)] }))
  expect(types).toEqual({ ipv4: 2, domain: 2, url: 1, sha256: 1, email: 1 })
  for (const [t, n] of Object.entries(types)) expect(await attr(page, 'io', `li[data-ioc-type="${t}"]`, 'data-count')).toBe(n)
  const texts = await widget(page, 'io').locator('li[data-ioc] code').allTextContents()
  expect(texts.length).toBe(Object.values(types).reduce((a, b) => a + b, 0))
  for (const t of texts) expect(t.replace(/\[(\.|@|:|:\/\/)\]/g, '').replace(/^hxxps?:\/\//i, '')).not.toMatch(/[.@]|:\/\/|^https?/i) // once the brackets and the hxxp scheme are taken out, no dot, at-sign or scheme is left to follow
  expect(texts).toContain('hxxp://evil[.]example[.]net/payload[.]exe')
  expect(texts).toContain('203[.]0[.]113[.]9')
  await expect(widget(page, 'io').locator('a')).toHaveCount(0)
}

export async function checkSourceHealth(page: Page) {
  await show(page, [{ id: 'sh', type: 'source-health' }])
  for (const id of ['fx-a', 'fx-b', 'fx-c']) {
    const [health, errors, last, perDay] = sql(`SELECT coalesce(s.health, 'unknown'), (SELECT count(*) FROM tt.source_runs r WHERE r.source_id = '${id}' AND r.started_at >= now() - interval '24 hours' AND r.status IN ('error', 'rate_limited')),
      coalesce(s.last_success_at::text, ''), (SELECT count(*) FROM tt.items WHERE source_id = '${id}' AND fetched_at >= now() - interval '24 hours')
      FROM (SELECT 1) one LEFT JOIN tt.source_state s ON s.source_id = '${id}'`).split('|')
    const row = widget(page, 'sh').locator(`tr[data-source="${id}"]`)
    await expect(row).toHaveAttribute('data-health', health, { timeout: 15_000 })
    const cells = await row.locator('td').allTextContents()
    expect(cells[2]).toBe(last === '' ? 'never' : cells[2]) // a source that never succeeded says "never"
    expect(Number(cells[3])).toBe(Number(errors))
    expect(Number(cells[5])).toBe(Number(perDay))
  }
  expect(sql(`SELECT count(*) FROM tt.source_state WHERE source_id = 'fx-b' AND consecutive_failures = 3`)).toBe('1')
}

/** The IOC-hits widget reads the tracker's hits (no /api/widgets call); social and most-discussed ask, and say so when there is nothing yet. */
export async function checkEmptyStates(page: Page) {
  const requests: string[] = []
  page.on('request', r => { if (r.url().includes('/api/widgets/')) requests.push(r.url()) })
  await show(page, [{ id: 'so', type: 'social' }, { id: 'md', type: 'most-discussed' }, { id: 'ih', type: 'ioc-hits' }])
  for (const [id, text] of [['so', 'No posts in this window'], ['md', 'No discussions found'], ['ih', 'No hits yet']]) await expect(widget(page, id)).toContainText(text)
  await sleep(1500)
  expect(requests.filter(r => r.includes('/ioc-hits'))).toEqual([])
  expect(requests.some(r => r.includes('/api/widgets/social'))).toBe(true)
  expect(requests.some(r => r.includes('/api/widgets/most-discussed'))).toBe(true)
}

/** Out-of-bounds filters are refused with a 400, and the endpoints answer a signed-in user only. */
export async function checkBoundsAndAuth(page: Page, anonymous: (path: string) => Promise<number>) {
  const bad = ['count?window=31d', 'count?window=30m', 'count?window=soon', 'count?severity=urgent', 'count?limit=51', 'emerging?mode=sideways', 'timeline?bucket=week', 'items?from=2026-01-01T00:00:00Z',
    `count?${Array.from({ length: 9 }, (_, i) => `keywords=k${i}`).join('&')}`, `count?keywords=${'x'.repeat(65)}`, `count?${Array.from({ length: 33 }, (_, i) => `sources=s${i}`).join('&')}`, 'cve-tracker?cves=notacve']
  for (const p of bad) expect([p, (await call(page, `widgets/${p}`)).status]).toEqual([p, 400])
  for (const kind of ['emerging', 'top-list', 'count', 'timeline', 'severity', 'kev', 'watchlist', 'cve-tracker', 'actors', 'techniques', 'ioc-summary', 'source-health', 'social', 'most-discussed', 'llm-usage', 'items']) {
    expect([kind, await anonymous(`/api/widgets/${kind}`)]).toEqual([kind, 401])
  }
}

// ── Live refresh ──────────────────────────────────────────────────────────

const probeTitle = 'SSE probe item'
/** A newly stored item shows up without reloading the page (the worker's change notice becomes an "items" event). */
export async function checkLiveItems(page: Page) {
  await show(page, [{ id: 'lc', type: 'count', filters: { window: '24h' } }, { id: 'le', type: 'emerging', filters: { window: '24h', grouping: 'none' } }])
  const before = await count(page, 'lc')
  await page.evaluate(() => { (window as unknown as { ttMarker: number }).ttMarker = 1 })
  sql(`SET ROLE tt_worker; INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version)
    VALUES ('fx-a', 'http://fx/probe', sha256('probe-u'), sha256('probe-c'), '${probeTitle}', lower('${probeTitle}'), now(), now(), 1);
    SELECT pg_notify('tt_changes', '{"kind":"items","source_id":"fx-a","new":1}')`)
  try {
    await until('the new item is counted without a reload', async () => (await count(page, 'lc')) === before + 1, 20_000)
    await expect(widget(page, 'le')).toContainText(probeTitle)
    expect(await page.evaluate(() => (window as unknown as { ttMarker?: number }).ttMarker)).toBe(1) // still the same page
  } finally {
    sql(`SET ROLE tt_worker; DELETE FROM tt.items WHERE canonical_url = 'http://fx/probe'`)
  }
}

/** Enrichment changing a CVE's score moves the widgets that show it, without a reload (a trigger tells the stream). */
export async function checkLiveEnrichment(page: Page) {
  await show(page, [{ id: 'ls', type: 'severity', filters: { window: '7d' } }])
  const low = await attr(page, 'ls', 'li[data-band="low"]', 'data-count')
  const critical = await attr(page, 'ls', 'li[data-band="critical"]', 'data-count')
  await page.evaluate(() => { (window as unknown as { ttMarker: number }).ttMarker = 2 })
  sql(`SET ROLE tt_worker; UPDATE tt.cves SET cvss_v3 = 9.5 WHERE cve_id = 'CVE-2031-1004'`)
  try {
    await until('the severity bands follow the enrichment', async () => (await attr(page, 'ls', 'li[data-band="low"]', 'data-count')) === low - 1 && (await attr(page, 'ls', 'li[data-band="critical"]', 'data-count')) === critical + 1, 20_000)
    expect(await page.evaluate(() => (window as unknown as { ttMarker?: number }).ttMarker)).toBe(2)
  } finally {
    sql(`SET ROLE tt_worker; UPDATE tt.cves SET cvss_v3 = 2.0 WHERE cve_id = 'CVE-2031-1004'`)
  }
}
