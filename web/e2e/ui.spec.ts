// Browser proof for the UI shell (design §8.1, §9.2): theme, tabs, the draggable
// grid, sync with the config file, presets, the API's refusals and a strict CSP.
// Runs against the real Compose stack with a seeded signed-in session (the sign-in
// flows have their own suite). Prints PASS/FAIL lines for the shell script; never
// a token or a request body.
import { expect, request, test } from '@playwright/test'
import fs from 'node:fs'
import path from 'node:path'
import { checkCsrfRefused, checkHandEditAppears, checkOneRowPerGesture, checkStaleBaseRefused, checkThemePersists, seedDashboards } from './ui-checks'
import { baseURL, call, centre, csrfToken, drag, fileDashboards, fileHash, fileLg, fileTheme, openDashboard, readFile, renameTabByHand, setThemeByHand, settledGrid, shotDir, signIn, sleep, tabNames, until, watchCsp } from './ui-helpers'

const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
const PRESETS = ['Overview', 'Vulnerabilities', 'Actors & campaigns', 'IOCs', 'Social chatter', 'Watchlist', 'Ops']

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}

test('UI shell: theme, tabs, grid, sync, presets, refusals, CSP', async ({ browser }) => {
  fs.mkdirSync(shotDir, { recursive: true })
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 900 } })
  const csp = watchCsp(ctx)
  await signIn(ctx)
  const page = await ctx.newPage()

  await proof('shell: top bar has Dashboard and IOC Tracker views, theme switcher and account menu', async () => {
    await openDashboard(page).catch(async err => { console.log(`     page text: ${(await page.locator('body').innerText()).slice(0, 300).replace(/\n/g, ' | ')}`); throw err })
    const nav = page.getByRole('navigation', { name: 'Main views' })
    await expect(nav.getByRole('button', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page')
    await nav.getByRole('button', { name: 'IOC Tracker' }).click()
    await expect(page.getByRole('heading', { name: 'IOC Tracker' })).toBeVisible()
    await nav.getByRole('button', { name: 'Dashboard' }).click()
    await expect(page.getByLabel('Theme', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: /Account menu/ }).click()
    await expect(page.getByRole('menuitem', { name: 'Account settings' })).toBeVisible()
    await expect(page.getByRole('menuitem', { name: 'Sign out' })).toBeVisible()
    await page.keyboard.press('Escape')
    await page.getByRole('button', { name: /Account menu/ }).click()
  })

  await proof('presets (f): offered when dashboards is empty; Skip writes nothing and is remembered', async () => {
    expect(fileDashboards().length).toBe(0)
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Start with the preset tabs?' })).toBeVisible()
    const before = fileHash()
    await page.getByRole('button', { name: 'Skip' }).click()
    await expect(page.getByRole('heading', { name: 'Start with the preset tabs?' })).toHaveCount(0)
    await sleep(1500)
    expect(fileHash()).toBe(before)
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Start with the preset tabs?' })).toHaveCount(0)
  })

  await proof('presets (f): offered again in a fresh browser; accepting writes the seven tabs with all three layouts', async () => {
    const fresh = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 900 } })
    const freshCsp = watchCsp(fresh)
    await signIn(fresh)
    const p = await fresh.newPage()
    await openDashboard(p)
    await expect(p.getByRole('heading', { name: 'Start with the preset tabs?' })).toBeVisible()
    await p.getByRole('button', { name: 'Add the preset tabs' }).click()
    await until('seven preset tabs in the file', () => fileDashboards().length === 7)
    expect(fileDashboards().map(t => t.name)).toEqual(PRESETS)
    expect(await tabNames(p)).toEqual(PRESETS)
    for (const t of fileDashboards()) {
      expect(t.widgets.length).toBeGreaterThan(1)
      for (const w of t.widgets) expect([w.layout?.lg, w.layout?.md, w.layout?.sm].every(Boolean)).toBe(true)
    }
    expect(new Set(fileDashboards().map(t => t.id)).size).toBe(7)
    csp.push(...freshCsp)
    await fresh.close()
    await page.reload()
    await expect(page.getByRole('tab')).toHaveCount(7)
  })

  await proof('tabs (a): add a tab, add widgets from the catalog, move and resize, reload gives the identical layout and the file matches', async () => {
    await page.getByRole('button', { name: 'Add tab' }).click()
    await page.getByLabel('New tab name').fill('Alpha')
    await page.getByRole('button', { name: 'Create tab' }).click()
    await until('alpha tab in the file', () => fileDashboards().some(t => t.id === 'alpha'))
    await expect(page.getByRole('button', { name: 'Add widget' })).toHaveCount(0)
    await page.getByLabel('Edit layout').check()
    await page.getByRole('button', { name: 'Add widget' }).click()
    await expect(page.getByRole('region', { name: 'Widget catalog' }).getByRole('button')).toHaveCount(16)
    for (const label of ['Count', 'Timeline', 'Top list']) {
      if (!(await page.getByRole('region', { name: 'Widget catalog' }).isVisible())) await page.getByRole('button', { name: 'Add widget' }).click()
      await page.getByRole('button', { name: `Add ${label}`, exact: true }).click()
    }
    await until('three widgets in the file', () => fileDashboards().find(t => t.id === 'alpha')?.widgets.length === 3)
    const alpha = () => fileDashboards().find(t => t.id === 'alpha')!
    expect(alpha().widgets.map(w => w.type)).toEqual(['count', 'timeline', 'top-list'])
    expect(alpha().widgets.every(w => w.layout?.lg && w.layout?.md && w.layout?.sm)).toBe(true)
    expect(await settledGrid(page)).toEqual(fileLg(alpha()))
    // move the count widget three columns right, resize the timeline widget
    const grid = await page.locator('.react-grid-layout').boundingBox()
    const step = (grid!.width - 12 * 11) / 12 + 12
    await drag(page, await centre(page, '.widget[data-widget="w1"] .widget-title'), step * 4, 0)
    await until('move written', () => alpha().widgets[0].layout!.lg!.x !== 0)
    const handle = await centre(page, '.widget[data-widget="w2"] .react-resizable-handle-se')
    await drag(page, handle, step * 2, 52 * 2)
    await until('resize written', () => alpha().widgets[1].layout!.lg!.w !== 6)
    await sleep(1500)
    const shown = await settledGrid(page)
    expect(shown).toEqual(fileLg(alpha()))
    expect(alpha().widgets[0].layout!.lg!.x).toBeGreaterThan(0)
    const before = fileHash()
    await page.reload()
    await page.getByRole('tab', { name: 'Alpha' }).click()
    expect(await settledGrid(page)).toEqual(shown)
    await sleep(1500)
    expect(fileHash()).toBe(before)
    // remove needs edit mode
    await expect(page.getByRole('button', { name: /^Remove / })).toHaveCount(0)
    await page.getByLabel('Edit layout').check()
    await page.getByRole('button', { name: 'Remove Top list' }).click()
    await until('widget removed from the file', () => alpha().widgets.length === 2)
    await expect(page.locator('.widget')).toHaveCount(2)
  })

  await proof('tabs (b): rename, reorder, duplicate and delete are each written and the file matches', async () => {
    const names = () => fileDashboards().map(t => t.name)
    await page.getByRole('button', { name: 'Rename tab' }).click()
    await page.getByLabel('Tab name').fill('Alpha 2')
    await page.getByRole('button', { name: 'Save name' }).click()
    await until('renamed', () => names().includes('Alpha 2'))
    expect(fileDashboards().find(t => t.name === 'Alpha 2')!.id).toBe('alpha')
    expect(await tabNames(page)).toEqual(names())
    await page.getByRole('button', { name: 'Move tab left' }).click()
    await until('moved left', () => names().indexOf('Alpha 2') === 7 - 1)
    expect(await tabNames(page)).toEqual(names())
    await page.getByRole('button', { name: 'Move tab right' }).click()
    await until('moved right', () => names().indexOf('Alpha 2') === 7)
    await page.getByRole('button', { name: 'Duplicate tab' }).click()
    await until('duplicated', () => names().includes('Alpha 2 copy'))
    const [orig, copy] = [fileDashboards().find(t => t.id === 'alpha')!, fileDashboards().find(t => t.name === 'Alpha 2 copy')!]
    expect(names().indexOf('Alpha 2 copy')).toBe(names().indexOf('Alpha 2') + 1)
    expect(copy.widgets).toEqual(orig.widgets)
    expect(copy.id).not.toBe(orig.id)
    expect(await tabNames(page)).toEqual(names())
    await expect(page.getByRole('tab', { name: 'Alpha 2 copy' })).toHaveAttribute('aria-selected', 'true')
    await page.getByRole('button', { name: 'Delete tab' }).click()
    await page.getByRole('button', { name: 'Cancel' }).click()
    expect(names()).toContain('Alpha 2 copy')
    await page.getByRole('button', { name: 'Delete tab' }).click()
    await page.getByRole('alertdialog', { name: 'Delete tab' }).getByRole('button', { name: 'Delete' }).click()
    await until('deleted', () => !names().includes('Alpha 2 copy'))
    expect(await tabNames(page)).toEqual(names())
    expect(names().length).toBe(8)
  })

  await proof('seed a known two-tab state for the next checks', async () => { await seedDashboards(page) })

  await proof('sync (c): one drag gesture makes exactly one config version', async () => { await checkOneRowPerGesture(page) })
  await proof('sync (d): a hand edit of dashboards shows in the open page with no reload', async () => { await checkHandEditAppears(page) })
  await proof('sync: a save made on a stale copy is refused (409) and the newer file is kept', async () => { await checkStaleBaseRefused(page) })
  await proof('sync: a hand edit made while the page holds an unsaved change is not silently overwritten', async () => {
    await openDashboard(page)
    await page.getByRole('tab', { name: 'Newer by hand' }).click()
    await page.getByLabel('Edit layout').check()
    renameTabByHand(1, 'Other by hand')
    await expect(page.getByRole('tab', { name: 'Other by hand' })).toBeVisible({ timeout: 12_000 })
    expect(fileDashboards().map(t => t.name)).toEqual(['Newer by hand', 'Other by hand'])
    await page.getByLabel('Edit layout').uncheck()
  })

  await proof('theme (e): Light, Dark and Auto; Auto follows the system both ways, live; the choice is in the file', async () => {
    const bg = () => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--tt-bg').trim())
    const LIGHT = '#f4f5f7', DARK = '#101216'
    await page.emulateMedia({ colorScheme: 'dark' })
    await openDashboard(page)
    const select = page.getByLabel('Theme', { exact: true })
    await select.selectOption('light')
    await until('light in the file', () => fileTheme() === 'light')
    expect(await bg()).toBe(LIGHT)
    fs.mkdirSync(shotDir, { recursive: true })
    await page.screenshot({ path: path.join(shotDir, 'theme-light.png') })
    await page.emulateMedia({ colorScheme: 'light' })
    await select.selectOption('dark')
    await until('dark in the file', () => fileTheme() === 'dark')
    expect(await bg()).toBe(DARK)
    await page.screenshot({ path: path.join(shotDir, 'theme-dark.png') })
    await select.selectOption('auto')
    await until('auto in the file', () => fileTheme() === 'auto')
    expect(await bg()).toBe(LIGHT)
    await page.emulateMedia({ colorScheme: 'dark' })
    await expect.poll(bg).toBe(DARK)
    await page.emulateMedia({ colorScheme: 'light' })
    await expect.poll(bg).toBe(LIGHT)
    await page.reload()
    await expect(page.getByLabel('Theme', { exact: true })).toHaveValue('auto')
    await checkThemePersists(page)
    expect(fileTheme()).toBe('light')
    await page.getByLabel('Theme', { exact: true }).selectOption('auto')
    await until('auto again', () => fileTheme() === 'auto')
  })

  await proof('theme: a hand edit of appearance.theme shows live', async () => {
    await openDashboard(page)
    setThemeByHand('dark')
    await expect(page.getByLabel('Theme', { exact: true })).toHaveValue('dark', { timeout: 12_000 })
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
    await page.getByLabel('Theme', { exact: true }).selectOption('auto')
    await until('auto', () => fileTheme() === 'auto')
  })

  await proof('api (g): writes without a session or without the CSRF token are refused and change nothing', async () => {
    await checkCsrfRefused(page)
    const anon = await request.newContext({ baseURL, ignoreHTTPSErrors: true })
    const before = fileHash()
    for (const [p, data] of [['dashboards', { base: 'x', dashboards: [] }], ['appearance', { base: 'x', theme: 'dark' }]] as const) {
      const r = await anon.put(`/api/${p}`, { data })
      expect([401, 403]).toContain(r.status())
    }
    expect((await anon.get('/api/dashboards')).status()).toBe(401)
    await anon.dispose()
    expect(fileHash()).toBe(before)
  })

  await proof('api (g): oversized and out-of-bounds payloads are refused and change nothing', async () => {
    const csrf = await csrfToken(page)
    const hash = () => call(page, 'dashboards').then(r => r.body.hash as string)
    const before = fileHash()
    const base = await hash()
    const tab = (i: number) => ({ id: `t${i}`, name: `T${i}`, widgets: [] })
    const widget = (over: Record<string, unknown>) => ({ id: 'w1', type: 'count', title: '', filters: {}, layout: { lg: { x: 0, y: 0, w: 2, h: 2 } }, ...over })
    const put = (dashboards: unknown) => call(page, 'dashboards', 'PUT', { base, dashboards }, csrf)
    let deep: Record<string, unknown> = { leaf: 1 }
    for (let i = 0; i < 6; i++) deep = { n: deep }
    const cases: [string, number, Promise<{ status: number }>][] = [
      ['body over 64 KiB', 400, call(page, 'dashboards', 'PUT', undefined, csrf, `{"base":"${base}","dashboards":[],"pad":"${'a'.repeat(70_000)}"}`)],
      ['25 tabs', 422, put(Array.from({ length: 25 }, (_, i) => tab(i)))],
      ['61 widgets in a tab', 422, put([{ id: 'a', name: 'A', widgets: Array.from({ length: 61 }, (_, i) => widget({ id: `w${i}` })) }])],
      ['tab name over 60 characters', 422, put([{ id: 'a', name: 'n'.repeat(61), widgets: [] }])],
      ['empty tab name', 422, put([{ id: 'a', name: '  ', widgets: [] }])],
      ['widget title over 100 characters', 422, put([{ id: 'a', name: 'A', widgets: [widget({ title: 't'.repeat(101) })] }])],
      ['unknown widget type', 422, put([{ id: 'a', name: 'A', widgets: [widget({ type: 'nope' })] }])],
      ['filters nested too deep', 422, put([{ id: 'a', name: 'A', widgets: [widget({ filters: deep })] }])],
      ['grid size zero', 422, put([{ id: 'a', name: 'A', widgets: [widget({ layout: { lg: { x: 0, y: 0, w: 0, h: 1 } } })] }])],
      ['duplicate widget ids', 422, put([{ id: 'a', name: 'A', widgets: [widget({}), widget({})] }])],
      ['bad tab id', 422, put([{ id: 'Not Valid', name: 'A', widgets: [] }])],
      ['unknown field', 400, put([{ id: 'a', name: 'A', widgets: [], extra: 1 }])],
      ['theme not in the list', 400, call(page, 'appearance', 'PUT', { base, theme: 'neon' }, csrf)],
      ['no base', 400, call(page, 'dashboards', 'PUT', { dashboards: [] }, csrf)],
    ]
    for (const [label, want, result] of cases) expect.soft((await result).status, label).toBe(want)
    expect(test.info().errors.length).toBe(0)
    expect(fileHash()).toBe(before)
  })

  await proof('file: comments and the other settings survive every UI save', async () => {
    const text = readFile()
    expect(text).toContain('# ui-e2e: this comment must survive every UI save')
    expect(text).toMatch(/^server:\n {2}bind_addr: 127\.0\.0\.1\n/m)
  })

  await proof('csp (h): the served page carries the strict CSP, and the whole run had zero violations', async () => {
    const r = await page.request.get('/')
    expect(r.headers()['content-security-policy']).toBe(CSP)
    const html = await r.text()
    expect(/<style\b|\sstyle\s*=|<script(?![^>]*\bsrc=)[^>]*>/i.test(html)).toBe(false)
    // drag once more after everything, so a late violation would show
    await openDashboard(page)
    await page.getByRole('tab', { name: 'Newer by hand' }).click()
    await page.getByLabel('Edit layout').check()
    await drag(page, await centre(page, '.widget[data-widget="w1"] .widget-title'), 60, 40)
    await sleep(2500)
    expect(csp, `violations: ${csp.join(' | ')}`).toEqual([])
  })

  await proof('account: Account settings opens the account page; Sign out ends the session', async () => {
    await page.getByRole('button', { name: /Account menu/ }).click()
    await page.getByRole('menuitem', { name: 'Account settings' }).click()
    await expect(page.getByRole('heading', { name: 'Account', exact: true })).toBeVisible()
    await page.getByRole('button', { name: /Account menu/ }).click()
    await page.getByRole('menuitem', { name: 'Sign out' }).click()
    await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
    expect((await call(page, 'dashboards')).status).toBe(401)
  })

  await ctx.close()
})
