// Browser proof for the IOC Tracker view (design §8.1, §8.4, §8.6) against the
// real Compose stack with the e2e mock lookup provider and fixture feed
// (scripts/ioc-view-e2e.sh). Prints PASS/FAIL lines for the shell script; never
// a token or a request body.
import { expect, request, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import fs from 'node:fs'
import { answer, checkDeleteConfirms, checkHistoryHighlights, checkNoIndicatorLinks, checkShareDefaultOff, checkTrackKeepsShareOff, detail, expectNoIndicatorLinks, feedAdd, idOf, listTable, openDetail, openList, post, shareOf, trackedCount } from './ioc-view-checks'
import { baseURL, call, csrfToken, handEdit, readFile, signIn, sql, until, watchCsp } from './ui-helpers'

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 16)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}

const INDICATORS = ['shared-host.net', 'quiet-host.net', 'phish@mail-host.net', 'related-host.net', '45.9.148.77', 'track-me-host.net', 'beacon-two.net']
const itemId = (title: string) => Number(sql(`SELECT id FROM tt.items WHERE title = '${title}'`))
const single = (page: Page) => page.getByRole('form', { name: 'Track one indicator' })
const bulk = (page: Page) => page.getByRole('region', { name: 'Bulk paste' })
const importer = (page: Page) => page.getByRole('region', { name: 'Import' })
const row = (page: Page, value: string) => listTable(page).locator(`tr[data-ioc="${idOf(value)}"]`)

test('IOC Tracker view: submit, list, detail, hits widget, Track, import, export, refusals, CSP', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1400, height: 900 }, acceptDownloads: true })
  const csp = watchCsp(ctx)
  const dialogs: string[] = []
  const foreign: string[] = []
  ctx.on('page', p => p.on('dialog', d => { dialogs.push(d.type()); void d.dismiss() }))
  ctx.on('request', r => { const u = r.url(); if (!u.startsWith(baseURL) && !u.startsWith('blob:') && !u.startsWith('data:')) foreign.push(u) })
  await signIn(ctx)
  const page = await ctx.newPage()

  await proof('signed out: /ioc-tracker and a detail URL show the sign-in form and nothing of the tracker; its API answers 401', async () => {
    const anonCtx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL })
    const anon = await anonCtx.newPage()
    for (const path of ['/ioc-tracker', '/ioc-tracker/1']) {
      await anon.goto(path)
      await expect(anon.getByRole('heading', { name: 'Sign in' })).toBeVisible()
      await expect(anon.getByRole('heading', { name: 'IOC Tracker' })).toHaveCount(0)
      await expect(anon.getByRole('navigation', { name: 'Main views' })).toHaveCount(0)
    }
    await anonCtx.close()
    const api = await request.newContext({ ignoreHTTPSErrors: true, baseURL })
    for (const p of ['ioc-tracker', 'ioc-tracker/iocs', 'ioc-tracker/hits', 'ioc-tracker/export.csv']) expect((await api.get(`/api/${p}`)).status()).toBe(401)
    await api.dispose()
  })

  await proof('top bar: Dashboard and IOC Tracker switch with their own URL, Back and Forward follow, and /ioc-tracker works cold', async () => {
    await page.goto('/')
    const nav = page.getByRole('navigation', { name: 'Main views' })
    await nav.getByRole('button', { name: 'IOC Tracker' }).click()
    await expect(page).toHaveURL(/\/ioc-tracker$/)
    await expect(nav.getByRole('button', { name: 'IOC Tracker' })).toHaveAttribute('aria-current', 'page')
    await page.goBack()
    await expect(nav.getByRole('button', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page')
    await expect(page.getByRole('heading', { name: 'IOC Tracker' })).toHaveCount(0)
    await page.goForward()
    await expect(page.getByRole('heading', { name: 'IOC Tracker' })).toBeVisible()
    await nav.getByRole('button', { name: 'Dashboard' }).click()
    await expect(page).toHaveURL(/\/$/)
    await openList(page)
    expect((await page.request.get('/ioc-tracker/no-such')).status()).toBe(200)
    expect((await page.request.get('/ioc-trackerx')).status()).toBe(404)
  })

  await proof('the share toggle is off before saving (single, bulk preview, import)', () => checkShareDefaultOff(page))

  await proof('submit one value: typed defanged, type detected, share turned on by hand; it is listed defanged and looked up', async () => {
    await answer('shared-host.net', { verdict: 'malicious', score: 85, tags: ['botnet'], related: ['related-host.net', '45.9.148.77'] })
    await openList(page)
    await single(page).getByLabel('Indicator').fill('shared-host[.]net')
    await single(page).getByLabel('Share with lookup providers').check()
    await single(page).getByRole('button', { name: 'Track', exact: true }).click()
    await expect(single(page).getByRole('status')).toHaveText('Added.')
    expect(shareOf('shared-host.net')).toBe('t')
    await expect(row(page, 'shared-host.net')).toContainText('shared-host[.]net')
    await expect(row(page, 'shared-host.net')).toContainText('flagged by 1 of 1 sources checked', { timeout: 60_000 })
    await single(page).getByLabel('Indicator').fill('10.0.0.1')
    await single(page).getByRole('button', { name: 'Track', exact: true }).click()
    await expect(single(page).getByRole('alert')).toContainText('not a single supported indicator')
  })

  await proof('bulk paste: the preview shows type, defanged value and the tracked mark, saves nothing; chosen rows save with share off and the batch tags, case, notes and interval', async () => {
    const before = trackedCount()
    await openList(page)
    await bulk(page).getByLabel('Text to read indicators from').fill('Seen: shared-host[.]net, quiet-host[.]net, phish[@]mail-host[.]net and 192.168.1.1')
    await bulk(page).getByRole('button', { name: 'Preview' }).click()
    const preview = bulk(page).locator('[data-preview]')
    await expect(preview).toContainText('phish[@]mail-host[.]net')
    await expect(preview).not.toContainText('192')
    await expect(preview.locator('tbody tr').filter({ hasText: 'already tracked' })).toContainText('shared-host[.]net')
    await expect(preview.getByRole('checkbox', { name: 'Choose shared-host[.]net' })).not.toBeChecked()
    await expect(preview.getByRole('checkbox', { name: 'Share with lookup providers' })).not.toBeChecked()
    expect(trackedCount()).toBe(before)
    await preview.getByLabel('Tags (comma separated)').fill('phishing, batch')
    await preview.getByLabel('Case').fill('case-7')
    await preview.getByLabel('Notes').fill('from a mail')
    await preview.getByLabel('Re-check every').fill('2d')
    // Leave the plain domain of the mail address out: only what is chosen is saved.
    for (const box of await preview.getByRole('checkbox', { name: /^Choose / }).all()) {
      const name = await box.getAttribute('aria-label')
      if (name !== 'Choose quiet-host[.]net' && name !== 'Choose phish[@]mail-host[.]net') await box.uncheck()
    }
    await preview.getByRole('button', { name: 'Save 2 indicators' }).click()
    await expect(bulk(page).getByRole('status')).toContainText('Added 2')
    expect(trackedCount()).toBe(before + 2)
    expect(sql(`SELECT string_agg(value_norm || '|' || share || '|' || array_to_string(tags, ',') || '|' || case_name || '|' || notes || '|' || extract(epoch FROM recheck_interval)::int, ';' ORDER BY value_norm) FROM tt.tracked_iocs WHERE case_name = 'case-7'`))
      .toBe('phish@mail-host.net|false|phishing,batch|case-7|from a mail|172800;quiet-host.net|false|phishing,batch|case-7|from a mail|172800')
  })

  await proof('a new feed item that mentions a tracked indicator: the list says "seen in 1 feed item"', async () => {
    await feedAdd('Beacon report one', 'The implant calls home to shared-host[.]net and track-me-host[.]net, and drops dropper.exe.')
    await until('the feed-mention hit', () => sql(`SELECT count(*) FROM tt.ioc_hits WHERE tracked_ioc_id = ${idOf('shared-host.net')} AND kind = 'feed-mention'`) === '1', 90_000)
    await openList(page)
    await expect(row(page, 'shared-host.net')).toContainText('seen in 1 feed item')
    await expect(row(page, 'shared-host.net')).toContainText('1 unseen hit')
    await expect(row(page, 'quiet-host.net')).toContainText('seen in 0 feed items')
    await expect(row(page, 'quiet-host.net')).toContainText('flagged by 0 of 0 sources checked')
    await expect(row(page, 'quiet-host.net')).toContainText('never')
  })

  await proof('list: filter by text, type, tag, case, share and status; sort', async () => {
    await openList(page)
    const filters = page.getByRole('group', { name: 'Filters' })
    const values = () => listTable(page).locator('tbody tr td:nth-child(2) .ioc-value').allInnerTexts()
    const all = ['phish[@]mail-host[.]net', 'quiet-host[.]net', 'shared-host[.]net']
    await expect.poll(async () => (await values()).sort()).toEqual(all)
    await filters.getByLabel('Search', { exact: true }).fill('quiet')
    await expect.poll(values).toEqual(['quiet-host[.]net'])
    await filters.getByLabel('Search', { exact: true }).fill('')
    await filters.getByLabel('Type', { exact: true }).selectOption('email')
    await expect.poll(values).toEqual(['phish[@]mail-host[.]net'])
    await filters.getByLabel('Type', { exact: true }).selectOption('')
    await filters.getByLabel('Tag', { exact: true }).fill('batch')
    await expect.poll(async () => (await values()).length).toBe(2)
    await filters.getByLabel('Tag', { exact: true }).fill('')
    await filters.getByLabel('Case', { exact: true }).fill('case-7')
    await expect.poll(async () => (await values()).length).toBe(2)
    await filters.getByLabel('Case', { exact: true }).fill('')
    await filters.getByLabel('Share', { exact: true }).selectOption('true')
    await expect.poll(values).toEqual(['shared-host[.]net'])
    await filters.getByLabel('Share', { exact: true }).selectOption('')
    await filters.getByLabel('Status', { exact: true }).selectOption('archived')
    await expect(page.getByText('No tracked indicators match.')).toBeVisible()
    await filters.getByLabel('Status', { exact: true }).selectOption('active')
    await filters.getByLabel('Sort by', { exact: true }).selectOption('value')
    await filters.getByLabel('Order', { exact: true }).selectOption('asc')
    await expect.poll(values).toEqual(all)
    await filters.getByLabel('Order', { exact: true }).selectOption('desc')
    await expect.poll(values).toEqual([...all].reverse())
  })

  await proof('bulk actions: re-check says how many were not shared; archive and unarchive', async () => {
    await openList(page)
    const actions = page.getByRole('group', { name: 'Selected indicators' })
    const status = page.getByRole('region', { name: 'Tracked indicators' }).getByRole('status')
    await row(page, 'shared-host.net').getByRole('checkbox').check()
    await row(page, 'quiet-host.net').getByRole('checkbox').check()
    await actions.getByRole('button', { name: 'Re-check' }).click()
    await expect(status).toHaveText('Re-check queued for 1; 1 not shared (nothing is sent for them).')
    await row(page, 'quiet-host.net').getByRole('checkbox').check()
    await actions.getByRole('button', { name: 'Archive', exact: true }).click()
    const ask = page.getByRole('alertdialog', { name: 'Archive indicators' })
    await ask.getByRole('button', { name: 'Cancel' }).click()
    await expect(ask).toHaveCount(0)
    expect(sql(`SELECT status FROM tt.tracked_iocs WHERE value_norm = 'quiet-host.net'`)).toBe('active')
    await actions.getByRole('button', { name: 'Archive', exact: true }).click()
    await ask.getByRole('button', { name: 'Archive now' }).click()
    await expect(status).toHaveText('Archived 1.')
    await expect(listTable(page)).not.toContainText('quiet-host[.]net')
    await page.getByRole('group', { name: 'Filters' }).getByLabel('Status', { exact: true }).selectOption('archived')
    await row(page, 'quiet-host.net').getByRole('checkbox').check()
    await actions.getByRole('button', { name: 'Unarchive' }).click()
    await expect(status).toHaveText('Unarchived 1.')
    expect(sql(`SELECT status FROM tt.tracked_iocs WHERE value_norm = 'quiet-host.net'`)).toBe('active')
  })

  await proof('no indicator is a link anywhere in the list', async () => {
    await openList(page)
    await expectNoIndicatorLinks(page, 'main', INDICATORS)
    await checkNoIndicatorLinks(page)
    await expect(listTable(page).locator('tbody code.ioc-value').first()).toBeVisible()
  })

  await proof('keyboard: every control of the view is reached with Tab, and Enter on Details opens the indicator', async () => {
    await openList(page)
    await expect(row(page, 'shared-host.net')).toBeVisible()
    await bulk(page).getByLabel('Text to read indicators from').fill('kb-host[.]net')
    const wanted = await page.locator('main :is(input, select, textarea, button, a[href]):not(:disabled)').count()
    expect(wanted).toBeGreaterThan(30)
    expect(await page.locator('main [role="button"], main div[onclick]').count()).toBe(0)
    await page.locator('body').click({ position: { x: 2, y: 2 } })
    await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
    const seen = new Set<string>()
    for (let i = 0; i < wanted + 40; i++) {
      await page.keyboard.press('Tab')
      const at = await page.evaluate(() => {
        const el = document.activeElement
        const all = [...document.querySelectorAll('main :is(input, select, textarea, button, a[href]):not(:disabled)')]
        return el ? all.indexOf(el) : -1
      })
      if (at >= 0) seen.add(String(at))
    }
    expect(seen.size).toBe(wanted)
    await row(page, 'shared-host.net').getByRole('link', { name: /^Details of/ }).focus()
    await page.keyboard.press('Enter')
    await expect(detail(page)).toHaveAttribute('data-ioc', String(idOf('shared-host.net')))
    await expect(page).toHaveURL(new RegExp(`/ioc-tracker/${idOf('shared-host.net')}$`))
  })

  await proof('detail: its own URL works cold; panels in design order; feeds, reputation with a safe provider link; placeholders make no request', async () => {
    const seen: string[] = []
    const watch = (r: { url(): string; method(): string }) => { if (r.url().includes('/api/')) seen.push(`${r.method()} ${new URL(r.url()).pathname}`) }
    const id = idOf('shared-host.net')
    page.on('request', watch)
    await openDetail(page, id)
    const d = detail(page)
    await expect(d.getByRole('region', { name: 'Reputation' })).toContainText('Verdict: malicious · score 85')
    expect(await d.locator('section h3').allInnerTexts()).toEqual(['Hits', 'In your feeds', 'Reputation', 'Infrastructure', 'Web mentions', 'Discussion', 'History', 'Related indicators'])
    await expect(d.locator('[data-placeholder]')).toHaveCount(2)
    await expect(d.getByRole('region', { name: 'Infrastructure' })).toContainText('under Reputation')
    await expect(d.getByRole('region', { name: 'Web mentions' })).toContainText('#29')
    await expect(d.getByRole('region', { name: 'In your feeds' }).getByRole('link', { name: 'Beacon report one' })).toHaveAttribute('href', `/items/${itemId('Beacon report one')}`)
    const reputation = d.getByRole('region', { name: 'Reputation' })
    await expect(reputation).toContainText('Tags: botnet')
    await expect(reputation).toContainText('Related: 45[.]9[.]148[.]77, related-host[.]net')
    const link = reputation.getByRole('link', { name: 'Open the mock report' })
    await expect(link).toHaveAttribute('href', 'https://mock.test/ioc/shared-host.net')
    await expect(link).toHaveAttribute('rel', 'noopener noreferrer')
    await expect(link).toHaveAttribute('target', '_blank')
    await page.waitForTimeout(1500)
    page.off('request', watch)
    // The shell's own reads (session, theme, stream, locked banner) and this indicator: nothing for the placeholders.
    const allowed = ['GET /api/session', 'GET /api/secrets/wizard', 'GET /api/dashboards', 'GET /api/events', 'GET /api/worker/status', 'GET /api/ioc-tracker', `GET /api/ioc-tracker/iocs/${id}`]
    expect([...new Set(seen)].filter(s => !allowed.includes(s))).toEqual([])
    await expectNoIndicatorLinks(page, 'main', INDICATORS)
    await d.getByRole('region', { name: 'In your feeds' }).getByRole('link', { name: 'Beacon report one' }).click()
    await expect(page.getByRole('dialog', { name: 'Item detail' })).toBeVisible()
    await expect(detail(page)).toBeVisible()
    await page.goBack()
    await expect(page.getByRole('dialog', { name: 'Item detail' })).toHaveCount(0)
    await expect(detail(page)).toHaveAttribute('data-ioc', String(id))
    await openDetail(page, idOf('phish@mail-host.net'))
    await expect(detail(page).getByRole('region', { name: 'Breaches' })).toContainText('under Reputation')
    await expect(detail(page).getByRole('region', { name: 'Reputation' })).toContainText('Not shared')
    await expect(detail(page).getByRole('button', { name: 'Re-check now' })).toBeDisabled()
  })

  await proof('related indicators: nothing is added until Track is chosen; Track saves it with share off', async () => {
    const before = trackedCount()
    await openDetail(page, idOf('shared-host.net'))
    const related = detail(page).getByRole('region', { name: 'Related indicators' })
    await expect(related.locator('li[data-related]')).toHaveCount(2)
    expect(trackedCount()).toBe(before)
    await related.getByRole('button', { name: 'Track related-host[.]net' }).click()
    await expect(related.getByRole('button', { name: 'Tracked related-host[.]net' })).toBeDisabled()
    expect([trackedCount(), shareOf('related-host.net')]).toEqual([before + 1, 'f'])
  })

  await proof('changed: a re-check with a different mock answer highlights the change in the history, with a changed badge in the detail and the list', async () => {
    await checkHistoryHighlights(page, 'beacon-two.net')
    await openList(page)
    await expect(row(page, 'beacon-two.net').locator('[data-changed]')).toHaveText('changed')
    await expect(row(page, 'quiet-host.net').locator('[data-changed]')).toHaveCount(0)
  })

  await proof('dashboard: the ioc-hits widget shows the hits (unseen first, defanged, item and tracker links, no indicator link), by passive reads, and takes a new hit without a reload', async () => {
    await page.goto('/')
    const got = await call(page, 'dashboards')
    await post(page, 'dashboards', { base: got.body.hash, dashboards: [{ id: 'h', name: 'Hits', widgets: [{ id: 'ih', type: 'ioc-hits', title: '', filters: {}, layout: { lg: { x: 0, y: 0, w: 8, h: 12 } } }] }] }, 'PUT')
    const reads: Record<string, string>[] = []
    page.on('request', r => { if (r.url().includes('/api/ioc-tracker/hits')) reads.push(r.headers()) })
    await page.goto('/')
    const widget = page.locator('.widget[data-widget="ih"]')
    await expect(widget.locator('li[data-hit="feed-mention"]')).toContainText('shared-host[.]net')
    await expect(widget.locator('li[data-hit="lookup-change"]')).toContainText('beacon-two[.]net')
    expect(await widget.locator('li[data-hit]').evaluateAll(l => l.map(x => x.getAttribute('data-seen')))).not.toContain('true')
    await expect(widget.getByRole('link', { name: 'Beacon report one' })).toHaveAttribute('href', `/items/${itemId('Beacon report one')}`)
    expect(reads.length).toBeGreaterThan(0)
    expect(reads.every(h => h['x-tt-passive'] === '1')).toBe(true)
    await expectNoIndicatorLinks(page, 'main', INDICATORS)
    const before = await widget.locator('li[data-hit]').count()
    await feedAdd('Second sighting', 'Another campaign uses shared-host[.]net again.')
    await expect(widget.locator('li[data-hit]')).toHaveCount(before + 1, { timeout: 90_000 })
    await widget.getByRole('link', { name: 'IOC Tracker entry for shared-host[.]net' }).first().click()
    await expect(detail(page)).toHaveAttribute('data-ioc', String(idOf('shared-host.net')))
  })

  await proof('hits on the indicator are shown and marked seen with the button', async () => {
    const id = idOf('shared-host.net')
    await openDetail(page, id)
    const hits = detail(page).getByRole('region', { name: 'Hits' })
    await hits.getByRole('button', { name: /^Mark \d+ seen$/ }).click()
    await expect(hits.getByRole('button', { name: /^Mark/ })).toHaveCount(0)
    expect(sql(`SELECT count(*) FROM tt.ioc_hits WHERE tracked_ioc_id = ${id} AND NOT seen`)).toBe('0')
  })

  await proof('item detail: Track is enabled for a supported type, saves with the default share (off), then says already tracked; an unsupported type says why', async () => {
    await checkTrackKeepsShareOff(page, itemId('Beacon report one'), 'track-me-host.net')
    await expect(page.getByRole('button', { name: 'Tracked track-me-host[.]net' })).toBeDisabled()
    await page.reload()
    await page.locator('button#ioc-line').click()
    await page.getByRole('button', { name: 'Track track-me-host[.]net', exact: true }).click()
    await expect(page.getByRole('button', { name: 'Already tracked track-me-host[.]net' })).toBeVisible()
    const unsupported = page.getByRole('button', { name: /does not track this type$/ })
    await expect(unsupported).toBeDisabled()
    await expectNoIndicatorLinks(page, 'article', INDICATORS).catch(async () => {
      // The item's own title link is the one other link of the item view.
      const hrefs = await page.locator('article a').evaluateAll(as => as.map(a => a.getAttribute('href') ?? ''))
      expect(hrefs.filter(h => !h.startsWith('https://feeds.test/ioc/'))).toEqual([])
    })
  })

  await proof('edit: tags, notes, case, interval, share and status are saved', async () => {
    const id = idOf('quiet-host.net')
    await openDetail(page, id)
    const form = detail(page).getByRole('form', { name: 'Edit indicator' })
    await form.getByLabel('Tags (one per line)').fill('edited\ntwo')
    await form.getByLabel('Notes').fill('line one')
    await form.getByLabel('Case').fill('case-9')
    await form.getByLabel('Re-check every').fill('12h')
    await form.getByLabel('Share with lookup providers').check()
    await form.getByLabel('Status').selectOption('archived')
    await form.getByRole('button', { name: 'Save changes' }).click()
    const ask = form.getByRole('alertdialog', { name: 'Archive indicator' })
    await ask.getByRole('button', { name: 'Cancel' }).click()
    expect(sql(`SELECT status FROM tt.tracked_iocs WHERE id = ${id}`)).toBe('active')
    await form.getByRole('button', { name: 'Save changes' }).click()
    await ask.getByRole('button', { name: 'Archive and save' }).click()
    await until('the edit is saved', () => sql(`SELECT array_to_string(tags, ',') || '|' || notes || '|' || case_name || '|' || extract(epoch FROM recheck_interval)::int || '|' || share || '|' || status FROM tt.tracked_iocs WHERE id = ${id}`) === 'edited,two|line one|case-9|43200|true|archived')
    await expect(detail(page)).toContainText('archived')
    await expect(form.getByRole('status')).toHaveText('Saved.')
    await expect(form.getByLabel('Tags (one per line)')).toHaveValue('edited\ntwo')
  })

  await proof('edit: a tag holding a comma survives an edit of other fields', async () => {
    await post(page, 'ioc-tracker/iocs', { value: 'tagged-host.net', tags: ['campaign,west'] })
    const id = idOf('tagged-host.net')
    await openDetail(page, id)
    const form = detail(page).getByRole('form', { name: 'Edit indicator' })
    await form.getByLabel('Notes').fill('only the notes')
    await form.getByRole('button', { name: 'Save changes' }).click()
    await until('the notes are saved', () => sql(`SELECT notes FROM tt.tracked_iocs WHERE id = ${id}`) === 'only the notes')
    expect(sql(`SELECT array_length(tags, 1) || '|' || tags[1] FROM tt.tracked_iocs WHERE id = ${id}`)).toBe('1|campaign,west')
    const tags = form.getByLabel('Tags (one per line)')
    await expect(tags).toHaveValue('campaign,west')
    await tags.fill('campaign,west\nurgent')
    await form.getByRole('button', { name: 'Save changes' }).click()
    await until('the added tag is saved', () => sql(`SELECT array_to_string(tags, '|') FROM tt.tracked_iocs WHERE id = ${id}`) === 'campaign,west|urgent')
    sql(`DELETE FROM tt.tracked_iocs WHERE id = ${id}`)
  })

  await proof('delete asks in the page first (no browser dialog), Cancel keeps it, confirm removes it', () => checkDeleteConfirms(page))

  await proof('paging: 50 to a page, next and previous', async () => {
    await openList(page)
    await post(page, 'ioc-tracker/iocs/bulk', { rows: Array.from({ length: 60 }, (_, i) => ({ type: 'domain', value: `page-${i}-host.net` })), tags: ['pg'] })
    await page.getByRole('group', { name: 'Filters' }).getByLabel('Tag', { exact: true }).fill('pg')
    const count = page.locator('[data-total]')
    await expect(count).toHaveText('1–50 of 60')
    await page.getByRole('button', { name: 'Next page' }).click()
    await expect(count).toHaveText('51–60 of 60')
    await expect(listTable(page).locator('tbody tr')).toHaveCount(10)
    await page.getByRole('button', { name: 'Previous page' }).click()
    await expect(count).toHaveText('1–50 of 60')
    // Emptying the last page moves back to the last page with rows.
    await page.getByRole('button', { name: 'Next page' }).click()
    await expect(count).toHaveText('51–60 of 60')
    sql(`DELETE FROM tt.tracked_iocs WHERE 'pg' = ANY(tags) AND value_norm NOT IN (SELECT value_norm FROM tt.tracked_iocs WHERE 'pg' = ANY(tags) ORDER BY added_at DESC, id DESC LIMIT 50)`)
    await expect(count).toHaveText('1–50 of 50', { timeout: 20_000 })
    sql(`DELETE FROM tt.tracked_iocs WHERE 'pg' = ANY(tags)`)
  })

  await proof('import CSV: dry run shows added and rejected and saves nothing; import saves with share off although the file says true', async () => {
    const before = trackedCount()
    await openList(page)
    await importer(page).getByLabel('File').setInputFiles({ name: 'in.csv', mimeType: 'text/csv', buffer: Buffer.from('type,value,share,tags\ndomain,import-one-host.net,true,imported\nipv4,10.0.0.5,true,\n') })
    await importer(page).getByRole('button', { name: 'Dry run' }).click()
    await expect(importer(page).getByRole('status')).toContainText('would add up to 1, rejected 1')
    await expect(importer(page).getByRole('list', { name: 'Rejected rows' })).toContainText('Row 2')
    expect(trackedCount()).toBe(before)
    await importer(page).getByRole('button', { name: 'Import', exact: true }).click()
    await expect(importer(page).getByRole('status')).toContainText('Added 1')
    expect([trackedCount(), shareOf('import-one-host.net')]).toEqual([before + 1, 'f'])
  })

  await proof('import: a changed file or share setting, or a late dry-run answer for older inputs, never enables Import', async () => {
    await openList(page)
    const imp = importer(page), importButton = imp.getByRole('button', { name: 'Import', exact: true }), share = imp.getByLabel('Share with lookup providers')
    const fileA = { name: 'a.csv', mimeType: 'text/csv', buffer: Buffer.from('type,value\ndomain,preview-a-host.net\n') }
    const fileB = { name: 'b.csv', mimeType: 'text/csv', buffer: Buffer.from('type,value\ndomain,preview-b-host.net\n') }
    await imp.getByLabel('File').setInputFiles(fileA)
    await imp.getByRole('button', { name: 'Dry run' }).click()
    await expect(imp.getByRole('status')).toContainText('would add up to 1')
    await expect(importButton).toBeEnabled()
    await imp.getByLabel('File').setInputFiles(fileB)
    await expect(importButton).toBeDisabled()
    await share.check()
    await imp.getByRole('button', { name: 'Dry run' }).click()
    await expect(importButton).toBeEnabled()
    await share.uncheck()
    await expect(importButton).toBeDisabled()
    // A dry run held back by the network, answered after the share setting changed, enables nothing.
    let release = () => {}
    const held = new Promise<void>(r => { release = r })
    await page.route('**/api/ioc-tracker/import', async route => { await held; await route.continue() })
    await imp.getByRole('button', { name: 'Dry run' }).click()
    await share.check()
    release()
    await page.waitForResponse(r => r.url().includes('/api/ioc-tracker/import'))
    await page.unroute('**/api/ioc-tracker/import')
    await expect(importButton).toBeDisabled()
    expect(sql(`SELECT count(*) FROM tt.tracked_iocs WHERE value_norm IN ('preview-a-host.net', 'preview-b-host.net')`)).toBe('0')
  })

  await proof('import STIX 2.1: dry run then import', async () => {
    const before = trackedCount()
    await openList(page)
    const bundle = { type: 'bundle', id: 'bundle--e2e', objects: [{ type: 'indicator', pattern_type: 'stix', pattern: "[domain-name:value = 'import-two-host.net']" }, { type: 'identity', name: 'x' }] }
    await importer(page).getByLabel('File').setInputFiles({ name: 'in.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(bundle)) })
    await expect(importer(page).getByLabel('Format')).toHaveValue('stix')
    await importer(page).getByRole('button', { name: 'Dry run' }).click()
    await expect(importer(page).getByRole('status')).toContainText('would add up to 1, rejected 0, skipped 1')
    expect(trackedCount()).toBe(before)
    await importer(page).getByRole('button', { name: 'Import', exact: true }).click()
    await expect(importer(page).getByRole('status')).toContainText('Added 1')
    expect(trackedCount()).toBe(before + 1)
  })

  await proof('export: CSV and STIX 2.1 download the listed indicators', async () => {
    await openList(page)
    const read = async (button: string) => {
      const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: button }).click()])
      return { name: download.suggestedFilename(), text: fs.readFileSync((await download.path())!, 'utf8') }
    }
    const csv = await read('Export CSV')
    expect(csv.name).toBe('tracked-iocs.csv')
    expect(csv.text.split('\n')[0]).toContain('type,value,value_defanged')
    expect(csv.text).toContain('domain,shared-host.net,shared-host[.]net')
    const stix = await read('Export STIX 2.1')
    expect(stix.name).toBe('tracked-iocs.stix.json')
    expect((JSON.parse(stix.text).objects as { pattern: string }[]).map(o => o.pattern)).toContain("[domain-name:value = 'shared-host.net']")
  })

  await proof('tracker switched off (config file): the view says so and nothing can be added; item Track is disabled with the reason', async () => {
    const set = (on: boolean) => handEdit(readFile().replace(/(ioc_tracker:\n\s+enabled: )(true|false)/, `$1${on}`))
    expect(readFile()).toMatch(/ioc_tracker:\n\s+enabled: true/)
    await openList(page)
    set(false)
    try {
      await expect(page.getByText('The IOC Tracker is switched off (ioc_tracker.enabled).')).toBeVisible({ timeout: 20_000 })
      await single(page).getByLabel('Indicator').fill('off-host.net')
      await expect(single(page).getByRole('button', { name: 'Track', exact: true })).toBeDisabled()
      await page.goto(`/items/${itemId('Beacon report one')}`)
      await page.locator('button#ioc-line').click()
      await expect(page.getByRole('button', { name: /^Track .*the IOC Tracker is switched off$/ }).first()).toBeDisabled()
      await expect(page.locator('li.ioc .track button:enabled')).toHaveCount(0)
    } finally { set(true) }
    await openList(page)
    await expect(page.getByText('is switched off (ioc_tracker.enabled)')).toHaveCount(0, { timeout: 20_000 })
  })

  await proof('a session that ends while the view is open returns to sign-in', async () => {
    await openList(page)
    await csrfToken(page)
    sql(`DELETE FROM tt.sessions`)
    await single(page).getByLabel('Indicator').fill('late-host.net')
    await single(page).getByRole('button', { name: 'Track', exact: true }).click().catch(() => undefined)
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible({ timeout: 20_000 })
    expect(idOf('late-host.net')).toBe(0)
  })

  await proof('zero CSP violations, no browser dialog, and no request leaves the site', async () => {
    expect(csp).toEqual([])
    expect(dialogs).toEqual([])
    expect(foreign).toEqual([])
  })
  await ctx.close()
})
