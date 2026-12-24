// Browser proof for the item detail card (design §8.4, §6.2, §4.4, §4.5): the item
// API, the drawer and the full page, the IOC line, copy and export, marks and the
// refusals, against the real Compose stack with two seeded signed-in users and
// fixture items (scripts/item-e2e.sh). Prints PASS/FAIL lines for the shell
// script; never a token or a request body.
import { expect, request, test } from '@playwright/test'
import fs from 'node:fs'
import path from 'node:path'
import { article, checkCollapsedLines, checkCountsMatchLists, checkCsrfRefused, checkLlmMarker, checkMarksPerUser, checkMarksPersist, checkNoIocLinks, checkStixRaw, checkTitleLink, openPage } from './item-checks'
import { T, baseURL, call, csrfToken, fetchText, idOf, outDir, session2, signIn, signInAs, sql, until, watchCsp } from './item-helpers'

const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}

test('item detail: API, drawer, page, IOCs, exports, marks, refusals, CSP', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 900 } })
  const csp = watchCsp(ctx)
  await ctx.addInitScript(() => {
    // Records what each copy puts on the clipboard (the real clipboard cannot be read from a page the policy denies it).
    const w = window as unknown as { __copied: string[] }
    w.__copied = []
    window.addEventListener('copy', e => { const t = e.target; w.__copied.push(t instanceof HTMLTextAreaElement ? t.value : String(getSelection())) }, true)
  })
  await signIn(ctx)
  const page = await ctx.newPage()
  const [M, B, D] = [T.M, T.B, T.D].map(idOf)
  const copied = () => page.evaluate(() => (window as unknown as { __copied: string[] }).__copied.slice())

  await proof('API detail: source with trust, times, sanitized summary, LLM summary marker, CVEs, actors, techniques, watchlist, marks', async () => {
    await page.goto('/')
    const r = await call(page, `items/${M}`)
    expect(r.status).toBe(200)
    const d = r.body as Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
    expect(d.title).toBe(T.M)
    expect(d.canonical_url).toBe('https://news.example/post-main')
    expect(d.domain).toBe('news.example')
    expect(d.source).toEqual({ id: 'fx-a', name: 'Fixture Feed A', trust: 4 })
    expect(typeof d.fetched_at).toBe('string')
    expect(typeof d.published_at).toBe('string')
    expect(d.summary).toContain('<strong>Acme</strong>')
    expect(d.summary_llm).toEqual({ text: 'LLM says: patch the gateway first.', llm: true })
    expect(d.cves.map((c: { id: string }) => c.id)).toEqual(['CVE-2031-1111', 'CVE-2031-2222'])
    expect(d.cves[0]).toMatchObject({ cvss_v3: 9.8, cvss_v4: 9.3, severity: 'CRITICAL', kev: true, cwe: ['CWE-78'], vendors: ['acme'], products: ['gateway'] })
    expect(d.cves[0].epss).toBeCloseTo(0.97, 5)
    expect(d.cves[0].kev_added_at).toBeTruthy()
    expect(d.actors).toEqual([{ name: 'APT-E2E', kind: 'group' }, { name: 'Op-E2E', kind: 'campaign' }])
    expect(d.techniques).toEqual(['T1059.001', 'T1190'])
    expect(d.watchlist).toEqual({ matched: true, reasons: ['keyword:ransomware'] })
    expect(d.marks).toEqual({ read: false, hidden: false })
    expect(d.iocs.groups.map((g: { key: string }) => g.key)).toEqual(['ips', 'domains', 'urls', 'hashes', 'files', 'paths', 'registry', 'emails', 'wallets', 'asns', 'locations'])
    const b = (await call(page, `items/${B}`)).body as Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
    expect(b.summary_llm).toBeNull()
    expect(b.source).toEqual({ id: 'fx-b', name: 'Fixture Feed B', trust: 2 })
    expect(b.watchlist).toEqual({ matched: false, reasons: [] })
    const ip = d.iocs.groups[0].iocs.find((i: { value_norm: string }) => i.value_norm === '185.220.101.5')
    expect(ip).toMatchObject({ type: 'ipv4', display: '185[.]220[.]101[.]5', extraction: 'regex', seen_in_other_items: 1 })
    expect(ip.confidence).toBeCloseTo(0.9, 5)
    expect(d.iocs.groups[1].iocs.find((i: { value_norm: string }) => i.value_norm === 'bad.example.org').extraction).toBe('llm')
  })

  await proof('API: also reported by follows the mode (default cve+title; ?mode=actor; none), skips the items this user hid, and is bounded', async () => {
    const titles = async (p: string) => {
      const r = await call(page, p)
      expect(r.status).toBe(200)
      return r.body.also_reported as { mode: string; items: { title: string }[] }
    }
    const def = await titles(`items/${M}`)
    expect(def.mode).toBe('cve+title')
    expect(def.items.map(i => i.title).sort()).toEqual([T.B, T.E].sort())
    expect((await titles(`items/${M}?mode=actor`)).items.map(i => i.title)).toEqual([T.F])
    expect((await titles(`items/${M}?mode=none`)).items).toEqual([])
    expect((await call(page, `items/${M}?mode=bogus`)).status).toBe(400)
    // e2e-other hid E, so for them E is not "also reported".
    const ctx2 = await browser.newContext({ ignoreHTTPSErrors: true, baseURL })
    await signInAs(ctx2, session2)
    const p2 = await ctx2.newPage()
    await p2.goto('/')
    const otherAnswer = await call(p2, `items/${M}`)
    expect([otherAnswer.status, (await call(p2, 'session')).body.authenticated, session2.length]).toEqual([200, true, 43])
    const other = otherAnswer.body.also_reported as { items: { title: string }[] }
    expect(other.items.map(i => i.title)).toEqual([T.B])
    await ctx2.close()
  })

  await proof('API: IOC lists are capped per group (100 of 120) while the count is whole; unknown ids and ids that are not numbers are 404', async () => {
    const d = (await call(page, `items/${D}`)).body.iocs as { total: number; groups: { key: string; count: number; iocs: unknown[]; capped: boolean }[] }
    const domains = d.groups.find(g => g.key === 'domains')!
    expect([domains.count, domains.iocs.length, domains.capped, d.total]).toEqual([120, 100, true, 120])
    const m = (await call(page, `items/${M}`)).body.iocs as { groups: { capped: boolean }[] }
    expect(m.groups.some(g => g.capped)).toBe(false)
    expect((await call(page, 'items/999999999')).status).toBe(404)
    expect((await call(page, 'items/abc')).status).toBe(404)
    expect((await call(page, 'items/0')).status).toBe(404)
  })

  await proof('refusals: signed-out requests are refused (401) on every item endpoint, a write with no session is refused too', async () => {
    const anon = await request.newContext({ ignoreHTTPSErrors: true, baseURL })
    for (const p of [`items/${M}`, `items/${M}/iocs.csv`, `items/${M}/iocs.stix.json`]) expect((await anon.get(`/api/${p}`)).status()).toBe(401)
    // A write with no session fails the CSRF check first (403): refused either way, and nothing is written.
    expect([401, 403]).toContain((await anon.put(`/api/items/${M}/marks`, { data: { read: true } })).status())
    expect(sql(`SELECT count(*) FROM tt.item_marks WHERE item_id = ${M}`)).toBe('0')
    await anon.dispose()
  })

  await proof('refusals: a marks write with no CSRF token or a wrong one is refused (403) and writes nothing', () => checkCsrfRefused(page))

  await proof('refusals: marks bodies are validated (empty, unknown field, wrong type, wrong content type)', async () => {
    await page.goto('/')
    const csrf = await csrfToken(page)
    const bad = await Promise.all([
      call(page, `items/${B}/marks`, 'PUT', {}, csrf),
      call(page, `items/${B}/marks`, 'PUT', { read: true, user_id: 1 }, csrf),
      call(page, `items/${B}/marks`, 'PUT', { read: 'yes' }, csrf),
      call(page, `items/${B}/marks`, 'PUT', undefined, csrf, 'not json'),
    ])
    expect(bad.map(r => r.status)).toEqual([400, 400, 400, 400])
    expect(sql(`SELECT count(*) FROM tt.item_marks WHERE item_id = ${B}`)).toBe('0')
  })

  await proof('collapsed IOC line: fixed order of design §6.2, singular and plural, zero counts hidden', () => checkCollapsedLines(page))
  await proof('collapsed counts equal the expanded list lengths per group and the rows in the database (D: 120 counted, 100 listed with a note)', async () => {
    await checkCountsMatchLists(page)
    await expect(page.locator('.ioc-group .empty')).toContainText('Showing the first 100 of 120')
  })
  await proof('IOC values are defanged text, never links (a DOM check over the whole item), and each has Track, disabled with the reason for a type the tracker does not take', async () => {
    await checkNoIocLinks(page)
    const domain = page.locator('li.ioc[data-type="domain"] .ioc-value').first()
    expect(await domain.innerText()).toMatch(/^[a-z0-9-]+(\[\.\][a-z0-9-]+)+$/)
    expect(await page.locator('li.ioc[data-type="url"] .ioc-value').innerText()).toBe('hxxp://evil-c2[.]example[.]com/payload[.]bin')
    expect(await page.locator('li.ioc[data-type="ipv6"] .ioc-value').innerText()).toBe('2a0b[:]f4c2[:][:]1')
    const off = 'the IOC Tracker does not track this type'
    await expect(page.locator('li.ioc .track button:enabled')).toHaveCount(11)
    const track = page.getByRole('button', { name: new RegExp(`^Track .*${off}$`) })
    await expect(track).toHaveCount(6)
    for (const b of await track.all()) { await expect(b).toBeDisabled(); expect(await b.getAttribute('title')).toBe(off) }
    await expect(page.locator('li.ioc').first().getByText(/confidence \d\.\d\d/)).toBeVisible()
    await expect(page.locator('li.ioc[data-type="ipv4"]').first()).toContainText('seen in 1 other item')
  })

  await proof('copy defanged and copy refanged put the displayed and the raw text on the clipboard', async () => {
    await openPage(page, M)
    await page.locator('button#ioc-line').click()
    for (const [type, defanged, raw] of [['ipv4', '185[.]220[.]101[.]5', '185.220.101.5'], ['domain', 'evil-c2[.]example[.]com', 'evil-c2.example.com'], ['url', 'hxxp://evil-c2[.]example[.]com/payload[.]bin', 'http://evil-c2.example.com/payload.bin']]) {
      const row = page.locator(`li.ioc[data-type="${type}"]`).filter({ hasText: defanged })
      await row.getByRole('button', { name: /^Copy defanged/ }).click()
      await expect(page.getByRole('status')).toHaveText('Copied defanged value')
      await row.getByRole('button', { name: /^Copy refanged/ }).click()
      await expect(page.getByRole('status')).toHaveText('Copied refanged value')
      expect((await copied()).slice(-2)).toEqual([defanged, raw])
    }
  })

  await proof('CSV export (button): safe attachment name, both a raw and a defanged column, one row per IOC, formula-looking values neutralised', async () => {
    await openPage(page, M)
    await page.locator('button#ioc-line').click()
    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export CSV' }).click()])
    expect(download.suggestedFilename()).toBe(`item-${M}-iocs.csv`)
    const file = path.join(outDir, 'main.csv')
    await download.saveAs(file)
    const rows = fs.readFileSync(file, 'utf8').trim().split('\n')
    expect(rows[0]).toBe('type,value,value_defanged,confidence,extraction,seen_in_other_items')
    expect(rows.length - 1).toBe(17)
    expect(rows).toContain('ipv4,185.220.101.5,185[.]220[.]101[.]5,0.90,regex,1')
    expect(rows).toContain("filename,'@odd.exe,'@odd[.]exe,0.45,regex,0")
    // A formula hidden behind leading whitespace is neutralized too (the value is kept).
    expect(rows).toContain(`filename,' \t=1+1.exe,' \t=1+1[.]exe,0.45,regex,0`)
    expect(rows.some(r => r.startsWith('domain,bad.example.org,bad[.]example[.]org,0.60,llm,'))).toBe(true)
    const r = await fetchText(page, `items/${M}/iocs.csv`)
    expect(r.type).toMatch(/^text\/csv/)
    expect(r.disposition).toBe(`attachment; filename="item-${M}-iocs.csv"`)
  })

  await proof('STIX export (button): a 2.1 bundle of indicators with raw patterns and a report that names the item URL; wallets and locations are CSV-only', async () => {
    await openPage(page, M)
    await page.locator('button#ioc-line').click()
    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export STIX 2.1' }).click()])
    expect(download.suggestedFilename()).toBe(`item-${M}-iocs.stix.json`)
    const file = path.join(outDir, 'main.stix.json')
    await download.saveAs(file)
    const bundle = JSON.parse(fs.readFileSync(file, 'utf8')) as { type: string; id: string; objects: Record<string, any>[] } // eslint-disable-line @typescript-eslint/no-explicit-any
    expect(bundle.type).toBe('bundle')
    const indicators = bundle.objects.filter(o => o.type === 'indicator')
    expect(indicators.length).toBe(15) // 17 minus the wallet and the location
    expect(indicators.every(o => o.spec_version === '2.1' && o.pattern_type === 'stix')).toBe(true)
    expect(indicators.map(o => o.pattern)).toContain("[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']")
    expect(indicators.map(o => o.pattern)).toContain("[windows-registry-key:key = 'HKLM\\\\Software\\\\Run\\\\evil']")
    expect(indicators.map(o => o.pattern)).toContain('[autonomous-system:number = 13335]')
    const report = bundle.objects.find(o => o.type === 'report')!
    expect(report.external_references[0]).toEqual({ source_name: 'Fixture Feed A', url: 'https://news.example/post-main' })
    expect([...report.object_refs].sort()).toEqual(indicators.map(o => o.id).sort())
    // The same export a second time has the same ids (stable across exports).
    const again = JSON.parse((await fetchText(page, `items/${M}/iocs.stix.json`)).text) as typeof bundle
    expect(again.id).toBe(bundle.id)
    expect(again.objects.map(o => o.id)).toEqual(bundle.objects.map(o => o.id))
    const r = await fetchText(page, `items/${M}/iocs.stix.json`)
    expect(r.type).toBe('application/stix+json;version=2.1')
    expect(r.disposition).toBe(`attachment; filename="item-${M}-iocs.stix.json"`)
    // Files for the pinned validator: the other items' bundles, and one with a broken pattern, which it must reject.
    fs.writeFileSync(path.join(outDir, 'b.stix.json'), (await fetchText(page, `items/${B}/iocs.stix.json`)).text)
    fs.writeFileSync(path.join(outDir, 'd.stix.json'), (await fetchText(page, `items/${D}/iocs.stix.json`)).text)
    const empty = await fetchText(page, `items/${idOf(T.C)}/iocs.stix.json`)
    expect(JSON.parse(empty.text).objects).toEqual([])
    fs.writeFileSync(path.join(outDir, 'c-empty.stix.json'), empty.text)
    bundle.objects.find(o => o.type === 'indicator')!.pattern = "[ipv4-addr:value = '1.2.3.4'"
    fs.writeFileSync(path.join(outDir, 'invalid', 'broken-pattern.json'), JSON.stringify(bundle))
    await checkStixRaw(page)
  })

  await proof('summary: the sanitized HTML is shown as text and a short list of tags; no script, image, frame or link survives and nothing runs', async () => {
    await openPage(page, M)
    const s = article(page).locator('.summary')
    await expect(s).toContainText('The Acme gateway flaw is exploited in a ransomware campaign.')
    await expect(s.locator('strong')).toHaveText('Acme')
    await expect(s.locator('li')).toHaveText('patch now')
    expect(await s.locator('script, img, iframe, a, style, object').count()).toBe(0)
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined()
    expect(await page.locator('img, iframe').count()).toBe(0)
  })

  await proof('title link: a new tab without opener or referrer, with the domain beside it; javascript: and missing links are plain text', async () => {
    await checkTitleLink(page)
    await openPage(page, idOf(T.J))
    expect(await article(page).locator('.item-title a').count()).toBe(0)
    await expect(article(page).locator('.item-title')).toContainText(T.J)
    await openPage(page, idOf(T.N))
    expect(await article(page).locator('.item-title a').count()).toBe(0)
    await expect(article(page)).toContainText('No summary.')
  })

  await proof('LLM marker: a summary made by a model is marked, others carry no marker', () => checkLlmMarker(page))

  await proof('sections: source and trust, times, vulnerability block, threat context, watchlist, talking placeholder, disabled watchlist button', async () => {
    await openPage(page, M)
    const a = article(page)
    await expect(a).toContainText('Fixture Feed A · trust 4/5')
    await expect(a.locator('header time')).toHaveCount(2)
    const cve = a.locator('.cve[data-cve="CVE-2031-1111"]')
    await expect(cve).toContainText('KEV since')
    await expect(cve).toContainText('CRITICAL')
    await expect(cve).toContainText('CVSS v3 9.8 · v4 9.3 · EPSS 97.0% (percentile 100)')
    await expect(cve).toContainText('CWE CWE-78')
    await expect(cve).toContainText('Vendors: acme')
    await expect(cve).toContainText('Products: gateway')
    await expect(a.locator('.cve[data-cve="CVE-2031-2222"]')).toContainText('CVSS v3 5.4 · v4 –')
    await expect(a).toContainText('APT-E2E (group)')
    await expect(a).toContainText('Op-E2E (campaign)')
    await expect(a).toContainText('T1190')
    await expect(a.locator('[data-watch]')).toContainText('keyword:ransomware')
    await expect(a.getByText('No discussion integrations enabled.')).toBeVisible()
    await expect(a.getByRole('button', { name: 'Add to watchlist' })).toBeDisabled()
    await expect(a).toContainText('Add to watchlist is coming with the watchlist settings.')
    await expect(a.locator('#ioc-panel')).toHaveCount(0) // collapsed by default
    expect(await a.locator('button#ioc-line').getAttribute('aria-expanded')).toBe('false')
  })

  await proof('drawer from an item click: the URL is /items/{id}, Back closes it, Forward reopens it, Escape closes it', async () => {
    await page.goto('/items')
    await expect(page.getByRole('heading', { name: 'Items' })).toBeVisible()
    await page.getByRole('button', { name: T.M, exact: true }).click()
    const drawer = page.getByRole('dialog', { name: 'Item detail' })
    await expect(drawer).toBeVisible()
    await expect(drawer.getByRole('heading', { name: T.M })).toBeVisible()
    expect(new URL(page.url()).pathname).toBe(`/items/${M}`)
    await page.goBack()
    await expect(drawer).toHaveCount(0)
    expect(new URL(page.url()).pathname).toBe('/items')
    await expect(page.getByRole('heading', { name: 'Items' })).toBeVisible()
    await page.goForward()
    await expect(drawer).toBeVisible()
    expect(new URL(page.url()).pathname).toBe(`/items/${M}`)
    await page.keyboard.press('Escape')
    await expect(drawer).toHaveCount(0)
    expect(new URL(page.url()).pathname).toBe('/items')
  })

  await proof('deep link: /items/{id} typed cold is the full page; "Open full page" turns a drawer into it; an item in "also reported by" opens its own page', async () => {
    await page.goto(`/items/${M}`)
    await expect(page.getByRole('region', { name: 'Item page' })).toBeVisible()
    expect(await page.getByRole('dialog').count()).toBe(0)
    await page.goto('/items')
    await page.getByRole('button', { name: T.B, exact: true }).click()
    await expect(page.getByRole('dialog', { name: 'Item detail' })).toBeVisible()
    await page.getByRole('button', { name: 'Open full page' }).click()
    await expect(page.getByRole('region', { name: 'Item page' })).toBeVisible()
    expect(await page.getByRole('dialog').count()).toBe(0)
    expect(new URL(page.url()).pathname).toBe(`/items/${B}`)
    await openPage(page, M)
    await article(page).getByRole('button', { name: T.B, exact: true }).click()
    await expect(article(page)).toHaveAttribute('data-item', String(B))
    expect(new URL(page.url()).pathname).toBe(`/items/${B}`)
    await page.goBack()
    await expect(article(page)).toHaveAttribute('data-item', String(M))
    await page.getByRole('button', { name: 'Back to the dashboard' }).click()
    await expect(page.getByRole('navigation', { name: 'Main views' })).toBeVisible()
    expect(new URL(page.url()).pathname).toBe('/')
    // The main navigation also leaves a full item page.
    await page.goto(`/items/${M}`)
    await expect(page.getByRole('region', { name: 'Item page' })).toBeVisible()
    await page.getByRole('navigation', { name: 'Main views' }).getByRole('button', { name: 'Items' }).click()
    expect(await page.getByRole('region', { name: 'Item page' }).count()).toBe(0)
    expect(new URL(page.url()).pathname).toBe('/')
  })

  await proof('marks in the UI: read and hide persist for this user, a hidden item leaves /api/items for them only, unhide brings it back', async () => {
    sql(`DELETE FROM tt.item_marks WHERE item_id = ${B} AND user_id IN (SELECT id FROM tt.users WHERE username = 'e2e')`)
    const listed = async (p: typeof page) => ((await call(p, 'items?mode=none&since=7d&limit=200')).body.groups as { items: { id: number }[] }[]).flatMap(g => g.items.map(i => i.id)).includes(B)
    const ctx2 = await browser.newContext({ ignoreHTTPSErrors: true, baseURL })
    await signInAs(ctx2, session2)
    const p2 = await ctx2.newPage()
    await p2.goto('/')
    await openPage(page, B)
    await article(page).getByRole('button', { name: 'Mark as read' }).click()
    await expect(article(page).getByRole('button', { name: 'Mark as unread' })).toHaveAttribute('aria-pressed', 'true')
    await until('read mark saved', () => sql(`SELECT read FROM tt.item_marks m JOIN tt.users u ON u.id = m.user_id WHERE u.username = 'e2e' AND m.item_id = ${B}`) === 't')
    await page.reload()
    await expect(article(page).getByRole('button', { name: 'Mark as unread' })).toBeVisible()
    await article(page).getByRole('button', { name: 'Hide' }).click()
    await expect(article(page).getByRole('button', { name: 'Unhide' })).toBeVisible()
    await until('hidden mark saved', () => sql(`SELECT hidden FROM tt.item_marks m JOIN tt.users u ON u.id = m.user_id WHERE u.username = 'e2e' AND m.item_id = ${B}`) === 't')
    expect(await listed(page)).toBe(false)
    expect(await listed(p2)).toBe(true)
    expect(sql(`SELECT count(*) FROM tt.item_marks WHERE item_id = ${B}`)).toBe('1')
    await article(page).getByRole('button', { name: 'Unhide' }).click()
    await expect(article(page).getByRole('button', { name: 'Hide' })).toBeVisible()
    await until('item listed again', async () => listed(page))
    await ctx2.close()
    sql(`DELETE FROM tt.item_marks WHERE item_id = ${B} AND user_id IN (SELECT id FROM tt.users WHERE username = 'e2e')`)
  })

  await proof('marks: written for the signed-in user only (another user\'s mark on the same item is untouched), persisted and applied to /api/items', async () => {
    await checkMarksPerUser(page)
    await checkMarksPersist(page)
  })

  await proof('strict CSP: the served policy is the design\'s and the browser reported zero violations through all of the above', async () => {
    const r = await page.request.get('/items/' + M)
    expect(r.headers()['content-security-policy']).toBe(CSP)
    expect(r.status()).toBe(200)
    expect(csp).toEqual([])
  })

  await proof('dark and light: the drawer follows the chosen theme', async () => {
    await page.goto('/items')
    await page.getByRole('button', { name: T.M, exact: true }).click()
    const drawer = page.getByRole('dialog', { name: 'Item detail' })
    await expect(drawer).toBeVisible()
    const bg = async () => drawer.evaluate(el => getComputedStyle(el).backgroundColor)
    await page.emulateMedia({ colorScheme: 'light' })
    const light = await bg()
    await page.emulateMedia({ colorScheme: 'dark' })
    const dark = await bg()
    expect(light).toBe('rgb(255, 255, 255)')
    expect(dark).toBe('rgb(24, 27, 33)')
  })
})
