// Browser proof for the widget catalog (design §8.2, §8.3): every widget with data
// renders the fixture's numbers and they equal an independent SQL answer, Count
// expands into linked items, each filter changes results correctly, the grouping
// mode override, timeline bar clicks, live refresh, empty states, refusals, preset
// tabs and zero CSP violations. Runs against the real Compose stack with a seeded
// signed-in session. Prints PASS/FAIL lines for the shell script; never a token
// or a request body.
import { expect, request, test } from '@playwright/test'
import { checkActorsTechniques, checkBoundsAndAuth, checkCount, checkCountExpands, checkCveTracker, checkEmptyStates, checkFilterKev, checkFilterKeywordsKev, checkFilterSeverity, checkFilterSources, checkFilterWindowAndEditor, checkGroupingOverride, checkIocSummary, checkKev, checkLiveEnrichment, checkLiveItems, checkSeverity, checkSourceHealth, checkTimelineBarClick, checkTimelineBySource, checkTopLists, checkWatchlist, num, VISIBLE, ago } from './widgets-checks'
import { baseURL, call, openDashboard, signIn, sleep, watchCsp } from './ui-helpers'

const CSP_COUNT = 'zero CSP violations across all widget pages'

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}

test('widget catalog', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 900 } })
  const csp = watchCsp(ctx)
  await signIn(ctx)
  const page = await ctx.newPage()
  await openDashboard(page)

  await proof('count: the last 24 h and 7 d, and the period before each, equal SQL counts (hidden items left out)', () => checkCount(page))
  await proof('count expands into the items it counted, each linked to /items/{id}', () => checkCountExpands(page))
  await proof('filter: sources keeps items carried by the named sources', () => checkFilterSources(page))
  await proof('filter: severity keeps the chosen CVSS bands', () => checkFilterSeverity(page))
  await proof('filter: keywords match titles, KEV only keeps items that mention a KEV CVE', () => checkFilterKeywordsKev(page))
  await proof('filter: KEV only', () => checkFilterKev(page))
  await proof('filter: time window, edited in the widget Filters panel and saved to the config file', () => checkFilterWindowAndEditor(page))
  await proof('grouping: per-widget override gives cve+title, actor and none groups', () => checkGroupingOverride(page))
  await proof('timeline: bars equal SQL per hour; clicking a bar lists exactly that hour\'s items; Clear restores', () => checkTimelineBarClick(page))
  await proof('timeline: stacked by source per day equals SQL', () => checkTimelineBySource(page))
  await proof('severity: count by CVSS band equals SQL', () => checkSeverity(page))
  await proof('top lists: CVSS, EPSS, source count and newest rank as SQL does; "most discussed" is disabled', () => checkTopLists(page))
  await proof('KEV: added today, this week and this month equal SQL', () => checkKev(page))
  await proof('watchlist: hits and their reasons equal item_watch; watchlist-only count', () => checkWatchlist(page))
  await proof('CVE tracker: pinned CVEs show CVSS, EPSS, KEV and mentions; unknown CVE and missing EPSS trend are said', () => checkCveTracker(page))
  await proof('actors and techniques: mentions equal SQL', () => checkActorsTechniques(page))
  await proof('IOC summary: counts by type equal SQL; values defanged; no links', () => checkIocSummary(page))
  await proof('source health: state, errors and items per day equal SQL', () => checkSourceHealth(page))
  await proof('empty-state widgets (social, most discussed, IOC hits) show their message and make no data request', () => checkEmptyStates(page))
  await proof('out-of-bounds filters get a 400; every widget endpoint refuses a signed-out request', async () => {
    const anon = await request.newContext({ ignoreHTTPSErrors: true, baseURL })
    try { await checkBoundsAndAuth(page, async p => (await anon.get(p)).status()) } finally { await anon.dispose() }
  })
  await proof('live: a newly stored item appears in the widgets without a reload', () => checkLiveItems(page))
  await proof('live: enrichment changing a CVE score moves the severity widget without a reload', () => checkLiveEnrichment(page))

  await proof('preset tabs: every preset tab renders real widgets with no error; Overview counts equal SQL', async () => {
    const fresh = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 900 } })
    const freshCsp = watchCsp(fresh)
    await signIn(fresh)
    const p = await fresh.newPage()
    const requests: string[] = []
    p.on('request', r => { if (r.url().includes('/api/widgets/')) requests.push(new URL(r.url()).pathname) })
    await p.goto('/')
    // The earlier proofs left the tab "W" in the file: remove it so the presets are offered as on a first run.
    const got = await call(p, 'dashboards')
    const csrf = (await call(p, 'session')).body.csrf as string
    expect((await call(p, 'dashboards', 'PUT', { base: got.body.hash, dashboards: [] }, csrf)).status).toBe(200)
    await p.evaluate(() => { try { localStorage.clear() } catch { /* none */ } })
    await p.goto('/')
    await p.getByRole('button', { name: 'Add the preset tabs' }).click()
    const tabs = ['Overview', 'Vulnerabilities', 'Actors & campaigns', 'IOCs', 'Social chatter', 'Watchlist', 'Ops']
    for (const t of tabs) {
      await p.getByRole('tab', { name: t, exact: true }).click()
      await expect(p.locator('.widget').first()).toBeVisible()
      await sleep(1200)
      await expect(p.locator('.widget [role="alert"]')).toHaveCount(0)
      await expect(p.locator('.widget [role="status"]')).toHaveCount(0) // nothing still loading
      expect(await p.getByText(/Placeholder for the/).count()).toBe(0)
    }
    await p.getByRole('tab', { name: 'Overview', exact: true }).click()
    const c24 = num(`SELECT count(*) FROM tt.items i WHERE ${ago('24 hours')} AND ${VISIBLE}`)
    const c7 = num(`SELECT count(*) FROM tt.items i WHERE ${ago('7 days')} AND ${VISIBLE}`)
    const c30 = num(`SELECT count(*) FROM tt.items i WHERE ${ago('30 days')} AND ${VISIBLE}`)
    const shown = await p.locator('.widget[data-type="count"] [data-count].big').evaluateAll(l => l.map(x => Number(x.getAttribute('data-count'))))
    expect(shown).toEqual([c24, c7, c30])
    // Social chatter asks the server for nothing (its two widgets are empty states).
    expect(requests.filter(r => r.endsWith('/social') || r.endsWith('/most-discussed') || r.endsWith('/ioc-hits'))).toEqual([])
    expect(freshCsp).toEqual([])
    await fresh.close()
  })

  await proof(CSP_COUNT, async () => { expect(csp).toEqual([]) })
  await ctx.close()
})
