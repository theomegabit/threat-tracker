// The journey (design §14.1): one browser run against the real Compose stack walks the
// user's path from first-run setup to retention (scripts/journey-e2e.sh). It is a
// smoke-level walk: the per-card suites own the edge cases and their helpers are
// reused here (ui-helpers.ts). Prints PASS/FAIL lines for the shell script; never a
// token, a password or a request body.
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { baseURL, call, centre, csrfToken, drag, fileDashboards, fileHash, fileLg, fileTheme, handEdit, readFile, settledGrid, sleep, sql, until, watchCsp } from './ui-helpers'

const token = process.env.TT_J_TOKEN || ''
const ctl = process.env.TT_J_CTL!
const password = 'Aster!dawn-forest-7359'
const COMMENT = '# journey-e2e: this comment must survive every UI save'

interface GoldenItem { title: string; cves: string[]; actors: string[]; iocs: Record<string, number>; line: string }
interface Golden { items: GoldenItem[]; totals: Record<string, number>; groups: Record<string, number[][]> }
const golden = JSON.parse(fs.readFileSync(path.join(process.env.TT_J_FIXTURES!, 'golden-corpus.json'), 'utf8')) as Golden
const IOC_KEYS = ['ips', 'domains', 'urls', 'hashes', 'files', 'paths', 'registry', 'emails', 'wallets', 'asns', 'locations']
const q = (s: string) => s.replace(/'/g, "''")
const sum = (o: Record<string, number>) => Object.values(o).reduce((a, b) => a + b, 0)

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}
const nav = (page: Page) => page.getByRole('navigation', { name: 'Main views' })
const idOf = (title: string) => Number(sql(`SELECT id FROM tt.items WHERE title = '${q(title)}'`))
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Detail = Record<string, any>
const detail = async (page: Page, id: number) => (await call(page, `items/${id}`)).body as Detail
const ctlLog = async () => (await (await fetch(`${ctl}/ctl/log`)).text()).split('\n').filter(Boolean)
const containerLog = (id: string) => { const r = spawnSync('docker', ['logs', id], { encoding: 'utf8', maxBuffer: 64 << 20 }); return `${r.stdout}${r.stderr}` } // a container's log goes to both streams

/** The tab names of the dashboards: a rename by hand changes the n-th tab, not another list's "name:" line (sources have one too). */
function renameTabByHand(index: number, name: string) {
  const text = readFile()
  const start = text.search(/^dashboards:/m)
  const rest = text.slice(start)
  const afterKey = rest.indexOf('\n') + 1
  const next = rest.slice(afterKey).search(/^\S/m) // the next top-level key, if any
  const end = next < 0 ? rest.length : afterKey + next
  let n = -1
  const renamed = rest.slice(0, end).replace(/^( {4}name: ).*$/gm, (m, lead: string) => (++n === index ? `${lead}${name}` : m))
  handEdit(text.slice(0, start) + renamed + rest.slice(end))
}

/** The groups of the Emerging widget as lists of golden item numbers (1-5), sorted. */
async function emergingGroups(page: Page, mode: string): Promise<number[][]> {
  const widget = page.locator('.widget[data-type="emerging"]')
  await expect(widget.locator('ul[data-mode]')).toHaveAttribute('data-mode', mode, { timeout: 15_000 })
  const groups = await widget.locator('li[data-group]').evaluateAll(lis => lis.map(li => {
    const nested = [...li.querySelectorAll('details li a')].map(a => a.textContent ?? '')
    return nested.length > 0 ? nested : [li.querySelector(':scope > a')?.textContent ?? '']
  }))
  return groups.map(g => g.map(t => golden.items.findIndex(i => i.title === t) + 1).sort((a, b) => a - b)).sort((a, b) => a[0] - b[0])
}

test('journey: setup to retention', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 900 } })
  const csp = watchCsp(ctx)
  const page = await ctx.newPage()
  const cdp = await ctx.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })

  // ── 1. First-run setup, password and passkey, sign out, sign in ─────────
  await proof('first run: the setup page takes the token, creates the admin with a password and registers a passkey', async () => {
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Set up ThreatTracker' })).toBeVisible()
    await page.getByLabel('Setup token', { exact: true }).fill(token)
    await page.getByLabel('Username', { exact: true }).fill('admin')
    await page.getByLabel('Password', { exact: true }).fill(password)
    await page.getByRole('button', { name: 'Create admin' }).click()
    await expect(page.getByRole('heading', { name: 'Register your first passkey' })).toBeVisible()
    await page.getByLabel('Passkey name', { exact: true }).fill('Journey passkey')
    await page.getByRole('button', { name: 'Register passkey', exact: true }).click()
    // The first-run secrets step (design §4.7) shows once, after the first passkey.
    await expect(page.getByRole('heading', { name: 'Where your secrets live' })).toBeVisible()
    await page.getByRole('button', { name: 'Continue', exact: true }).click()
    await expect(nav(page)).toBeVisible()
    expect(sql('SELECT count(*) FROM tt.users')).toBe('1')
    expect(sql('SELECT count(*) FROM tt.webauthn_credentials')).toBe('1')
    expect(sql("SELECT password_hash LIKE '$argon2id$%' FROM tt.users")).toBe('t')
    expect((await call(page, 'session')).body.setup).toBe(false)
  })
  await proof('sign out, then sign in with the password and the passkey', async () => {
    await page.getByRole('button', { name: /Account menu/ }).click()
    await page.getByRole('menuitem', { name: 'Sign out' }).click()
    await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
    expect(sql('SELECT count(*) FROM tt.sessions')).toBe('0')
    await page.getByLabel('Username', { exact: true }).fill('admin')
    await page.getByLabel('Password', { exact: true }).fill(password)
    await page.getByRole('button', { name: 'Continue', exact: true }).click()
    await expect(page.getByRole('button', { name: 'Use passkey', exact: true })).toBeVisible()
    expect(sql('SELECT count(*) FROM tt.sessions')).toBe('0') // the password alone makes no session
    await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
    await expect(nav(page)).toBeVisible()
    expect(sql('SELECT count(*) FROM tt.sessions')).toBe('1')
  })

  // ── 2. A fixture feed source, its items, the golden counts ──────────────
  await proof('add the golden feed as a source: its five items appear', async () => {
    const csrf = await csrfToken(page)
    const added = await call(page, 'sources', 'POST', { id: 'golden', name: 'Golden corpus', type: 'feed', url: 'http://feeds.test/golden.xml', enabled: true, interval: '1d', tags: ['journey'], trust: 3 }, csrf)
    expect(added.status).toBe(200)
    expect(readFile()).toContain('id: golden')
    let tries = 0
    await until('five items from the golden feed', async () => {
      if (tries++ % 20 === 10) await call(page, 'sources/golden/poll', 'POST', {}, csrf) // "Poll now", in case the worker had not read the new source yet
      return sql("SELECT count(*) FROM tt.items WHERE source_id = 'golden'") === String(golden.totals.items)
    }, 120_000)
    const listed = (await call(page, 'items?mode=none&since=7d&limit=200')).body.groups as { items: { title: string }[] }[]
    expect(listed.flatMap(g => g.items.map(i => i.title)).sort()).toEqual(golden.items.map(i => i.title).sort())
  })
  await proof('the CVE, actor and IOC counts of every golden item match the golden corpus', async () => {
    for (const g of golden.items) {
      const id = idOf(g.title)
      await until(`extraction of "${g.title}"`, async () => {
        const d = await detail(page, id)
        return d.iocs?.total === sum(g.iocs) && d.cves?.length === g.cves.length && d.actors?.length === g.actors.length
      }, 90_000)
      const d = await detail(page, id)
      expect(d.cves.map((c: { id: string }) => c.id).sort(), `CVEs of ${g.title}`).toEqual(g.cves)
      expect(d.actors.map((a: { name: string }) => a.name).sort(), `actors of ${g.title}`).toEqual(g.actors)
      const byKey = Object.fromEntries((d.iocs.groups as { key: string; count: number }[]).map(x => [x.key, x.count]))
      for (const key of IOC_KEYS) expect(byKey[key] ?? 0, `${key} of ${g.title}`).toBe(g.iocs[key] ?? 0)
    }
    const t = golden.totals
    expect(sql('SELECT count(*) FROM tt.item_cves')).toBe(String(t.cveLinks))
    expect(sql('SELECT count(DISTINCT cve_id) FROM tt.item_cves')).toBe(String(t.distinctCves))
    expect(sql('SELECT count(*) FROM tt.item_actors')).toBe(String(t.actorLinks))
    expect(sql('SELECT count(DISTINCT actor_id) FROM tt.item_actors')).toBe(String(t.distinctActors))
    expect(sql('SELECT count(*) FROM tt.item_iocs')).toBe(String(t.iocLinks))
    // The documentation address in item 3 is not an indicator.
    expect(sql("SELECT count(*) FROM tt.iocs WHERE value_norm = '198.51.100.7'")).toBe('0')
  })

  // ── 3. Presets, grouping, widgets, tabs, layout, theme ──────────────────
  await proof('the dashboard offers the preset tabs on a first run; accepting writes the seven tabs', async () => {
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Start with the preset tabs?' })).toBeVisible()
    await page.getByRole('button', { name: 'Add the preset tabs' }).click()
    await until('seven preset tabs in the file', () => fileDashboards().length === 7)
    await expect(page.getByRole('tab')).toHaveCount(7)
    await expect(page.locator('.widget [role="alert"]')).toHaveCount(0)
  })
  const addTab = async (name: string) => {
    await page.getByRole('button', { name: 'Add tab' }).click()
    await page.getByLabel('New tab name').fill(name)
    await page.getByRole('button', { name: 'Create tab' }).click()
    await until(`${name} in the file`, () => fileDashboards().some(t => t.name === name))
  }
  const addWidget = async (label: string) => {
    await page.getByLabel('Edit layout').check()
    if (!(await page.getByRole('region', { name: 'Widget catalog' }).isVisible())) await page.getByRole('button', { name: 'Add widget' }).click()
    await page.getByRole('button', { name: `Add ${label}`, exact: true }).click()
  }
  await proof('grouping: the Emerging widget groups the golden items by CVE and title, and the toggle changes the groups to actor and to none', async () => {
    await addTab('Groups')
    await addWidget('Emerging threats')
    await until('the emerging widget in the file', () => fileDashboards().find(t => t.id === 'groups')?.widgets.length === 1)
    await page.getByLabel('Edit layout').uncheck()
    const expected = (mode: string) => golden.groups[mode].map(g => [...g].sort((a, b) => a - b)).sort((a, b) => a[0] - b[0])
    expect(await emergingGroups(page, 'cve+title')).toEqual(expected('cve+title'))
    for (const [label, mode] of [['Actor', 'actor'], ['None', 'none'], ['CVE and title', 'cve+title']] as const) {
      await page.getByRole('button', { name: /^Filters for/ }).click()
      await page.getByLabel('Grouping').selectOption({ label })
      await page.getByRole('button', { name: 'Save filters' }).click()
      expect(await emergingGroups(page, mode), `groups in mode ${mode}`).toEqual(expected(mode))
    }
    await until('the grouping choice is in the file', () => JSON.stringify(fileDashboards().find(t => t.id === 'groups')!.widgets[0].filters).includes('cve+title'))
  })
  let shown: Record<string, { x: number; y: number; w: number; h: number }> = {}
  await proof('widgets and tabs: add a tab with two widgets, move one, reload: the layout in the file and on the page is the same', async () => {
    await addTab('Journey')
    await addWidget('Count')
    await addWidget('Timeline')
    const journey = () => fileDashboards().find(t => t.id === 'journey')!
    await until('two widgets in the file', () => journey().widgets.length === 2)
    expect(journey().widgets.map(w => w.type)).toEqual(['count', 'timeline'])
    const grid = await page.locator('.react-grid-layout').boundingBox()
    const step = (grid!.width - 12 * 11) / 12 + 12
    await drag(page, await centre(page, '.widget[data-widget="w1"] .widget-title'), step * 4, 0)
    await until('the move is written', () => journey().widgets[0].layout!.lg!.x !== 0)
    await sleep(1500)
    shown = await settledGrid(page)
    expect(shown).toEqual(fileLg(journey()))
    const before = fileHash()
    await page.reload()
    await page.getByRole('tab', { name: 'Journey' }).click()
    expect(await settledGrid(page)).toEqual(shown)
    await sleep(1500)
    expect(fileHash()).toBe(before) // loading a layout writes nothing
  })
  await proof('theme: Dark, then Light, is written to the file and survives a reload', async () => {
    const select = page.getByLabel('Theme', { exact: true })
    await select.selectOption('dark')
    await until('dark in the file', () => fileTheme() === 'dark')
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
    await page.reload()
    await expect(page.getByLabel('Theme', { exact: true })).toHaveValue('dark')
    await page.getByLabel('Theme', { exact: true }).selectOption('light')
    await until('light in the file', () => fileTheme() === 'light')
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  })

  // ── 4. The item drawer ───────────────────────────────────────────────────
  await proof('open an item: the drawer shows its IOC line, the expanded lists equal the counts and the database rows', async () => {
    for (const g of [golden.items[1], golden.items[0]]) {
      await page.goto('/')
      await nav(page).getByRole('button', { name: 'Items' }).click()
      await page.getByRole('button', { name: g.title, exact: true }).click()
      const drawer = page.getByRole('dialog', { name: 'Item detail' })
      await expect(drawer).toBeVisible()
      await expect(drawer.locator('#ioc-line')).toHaveText(g.line)
      await drawer.locator('button#ioc-line').click()
      const counts = await drawer.locator('.ioc-group h4').evaluateAll(els => els.map(e => Number((e.textContent ?? '').split(' ')[0])))
      const listed = await drawer.locator('.ioc-group').evaluateAll(els => els.map(e => e.querySelectorAll('li.ioc').length))
      expect(listed).toEqual(counts)
      expect(counts.reduce((a, b) => a + b, 0)).toBe(sum(g.iocs))
      expect(sql(`SELECT count(*) FROM tt.item_iocs WHERE item_id = ${idOf(g.title)}`)).toBe(String(sum(g.iocs)))
      await drawer.getByRole('button', { name: 'Close' }).click()
      await expect(drawer).toHaveCount(0)
    }
  })

  // ── 5. The mock integration ──────────────────────────────────────────────
  await proof('turn on the e2e mock integration: the card shows its fields, Save writes the file, Test is run by the worker and passes', async () => {
    await page.goto('/')
    await nav(page).getByRole('button', { name: 'Integrations' }).click()
    const card = page.locator('article[data-integration="mock"]')
    await expect(card).toBeVisible()
    await card.getByRole('switch').check()
    await card.getByLabel('Daily call cap').fill('50') // high enough that the scheduled runs (every 60 s in this build) cannot use it up before Test
    await card.getByRole('button', { name: 'Save' }).click()
    await expect(card.getByRole('status')).toHaveText(/Saved/)
    expect(readFile()).toMatch(/mock:\n\s+enabled: true/)
    const before = (await ctlLog()).filter(l => l.split(' ')[2] === '1').length
    await card.getByRole('button', { name: 'Test' }).click()
    await expect(card.locator('[data-test-result]')).toContainText('Passed', { timeout: 30_000 })
    expect((await ctlLog()).filter(l => l.split(' ')[2] === '1').length).toBe(before + 1)
  })

  // ── 6. The config file round trip ────────────────────────────────────────
  await proof('config round trip (a): the UI changes are in the file, and its comment and other settings are kept', async () => {
    const text = readFile()
    expect(text).toContain(COMMENT)
    expect(text).toMatch(/^server:\n {2}bind_addr: 127\.0\.0\.1\n/m)
    expect(text).toMatch(/^auth:\n {2}default_mode: password\+passkey\n/m)
    expect(text).toContain('name: Journey')
    expect(text).toMatch(/theme: light/)
    expect(sql("SELECT count(*) FROM tt.config_versions WHERE origin = 'ui'")).not.toBe('0')
  })
  await proof('config round trip (b): a hand edit of the file shows on the open page within 5 seconds', async () => {
    await page.goto('/')
    await page.evaluate(() => { (window as unknown as { ttNoReload: number }).ttNoReload = 1 })
    await expect(page.getByRole('tab', { name: 'Journey', exact: true })).toBeVisible()
    const start = Date.now()
    renameTabByHand(fileDashboards().findIndex(t => t.id === 'journey'), 'Edited by hand')
    expect(fileDashboards().some(t => t.name === 'Edited by hand'), 'the hand edit is in the file').toBe(true)
    let shownAfter = -1
    while (Date.now() - start < 20_000 && shownAfter < 0) {
      if ((await page.getByRole('tab', { name: 'Edited by hand', exact: true }).count()) > 0) shownAfter = Date.now() - start
      else await sleep(100)
    }
    console.log(`     hand edit shown after ${shownAfter} ms`)
    expect(shownAfter, 'the hand edit shows on the page at all').toBeGreaterThan(-1)
    expect(shownAfter, 'milliseconds until the hand edit shows (design §9.2: within 5 seconds)').toBeLessThanOrEqual(5_000)
    expect(await page.evaluate(() => (window as unknown as { ttNoReload?: number }).ttNoReload)).toBe(1) // no reload
    expect(fileDashboards().some(t => t.name === 'Edited by hand')).toBe(true)
  })
  await proof('config round trip (c): an invalid hand edit keeps the last good configuration, shows the banner, and the next valid edit is taken', async () => {
    const good = readFile()
    const web = process.env.TT_J_WEB!, worker = process.env.TT_J_WORKER!
    handEdit(good + '\nbroken: [unclosed\n')
    await expect(page.getByRole('status').filter({ hasText: 'Could not read the configuration file.' })).toBeVisible({ timeout: 10_000 })
    await expect(page.getByRole('tab', { name: 'Edited by hand', exact: true })).toBeVisible() // the page still shows the last good dashboards
    await until('web keeps the last good configuration', () => containerLog(web).includes('keeping last good configuration'), 20_000)
    await until('the worker keeps the last good configuration', () => containerLog(worker).includes('keeping last good configuration'), 20_000)
    expect((await call(page, 'dashboards')).status).toBe(409) // the file is not served while it is invalid
    handEdit(good)
    await until('the file is valid again', async () => (await call(page, 'dashboards')).status === 200, 20_000)
    await page.getByRole('button', { name: 'Dismiss' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Could not read' })).toHaveCount(0)
  })
  await proof('config round trip (d): a save made on a stale copy is refused (409) and the newer file is kept', async () => {
    const stale = (await call(page, 'dashboards')).body.hash as string
    renameTabByHand(0, 'Newer by hand')
    await until('the hash moved', () => fileHash() !== stale)
    const after = fileHash()
    await until('the server has read the edit', async () => (await call(page, 'dashboards')).body.hash === after)
    const r = await call(page, 'dashboards', 'PUT', { base: stale, dashboards: [{ id: 'overwrite', name: 'Overwrite', widgets: [] }] }, await csrfToken(page))
    expect(r.status).toBe(409)
    expect(fileHash()).toBe(after)
    expect(fileDashboards()[0].name).toBe('Newer by hand')
  })

  // ── 7. Retention ─────────────────────────────────────────────────────────
  await proof('retention: the nightly job (every 60 s in this build) removes an old item and keeps an old watchlist hit and a young item', async () => {
    const mk = (label: string, days: number, title: string) => sql(`SET ROLE tt_worker; INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, fetched_at, extracted_version) VALUES ('fx-old', 'http://fx/${label}', sha256(convert_to('u${label}', 'UTF8')), sha256(convert_to('c${label}', 'UTF8')), '${title}', lower('${title}'), now() - interval '${days} days', 1)`)
    mk('r_plain', 40, 'old advisory without any hit')
    mk('r_kw', 40, 'New RANSOMWARE gang leaks data')
    mk('r_young', 2, 'a young advisory without any hit')
    const exists = (label: string) => sql(`SELECT count(*) FROM tt.items WHERE canonical_url = 'http://fx/${label}'`) === '1'
    const runs = () => Number(sql('SELECT count(*) FROM tt.retention_runs'))
    const before = runs()
    await until('a retention run after the seeding finished ok', () => runs() > before && sql('SELECT status FROM tt.retention_runs ORDER BY id DESC LIMIT 1') === 'ok' && !exists('r_plain'), 240_000)
    expect(exists('r_plain')).toBe(false)
    expect(exists('r_kw')).toBe(true) // old, but its title names the watched keyword "ransomware"
    expect(exists('r_young')).toBe(true)
    expect(sql("SELECT count(*) FROM tt.items WHERE source_id = 'golden'")).toBe(String(golden.totals.items)) // the golden items are young
    expect(sql("SELECT count(*) FROM tt.item_watch w JOIN tt.items i ON i.id = w.item_id WHERE i.canonical_url = 'http://fx/r_kw'")).not.toBe('0')
  })

  await proof('zero CSP violations across the whole journey', async () => {
    await page.goto('/')
    await expect(nav(page)).toBeVisible()
    await sleep(1500)
    expect(csp, `violations: ${csp.join(' | ')}`).toEqual([])
  })
  await ctx.close()
})
