// Browser proof for the settings pages (design §8.5, §9.2, §4.8): one page per
// part of the config file, each showing the YAML path it writes. For each page
// built in this card: a save writes the config file, survives a reload, takes
// effect, and writes an audit entry; a hand edit of the same key shows on the
// open page; a save made against a stale file is refused and the form keeps its
// edits. The audit page never shows stored detail. The config-file page shows
// the file as stored (download equals the file) and withholds it while invalid.
// Runs against the real Compose stack with a seeded signed-in session. Prints
// PASS/FAIL lines for the shell script; never a token or a request body.
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import { Pair, parse, parseDocument, Scalar, YAMLMap, YAMLSeq } from 'yaml'
import { auditCount, baseURL, call, configPath, csrfToken, fileHash, handEdit, readFile, signIn, sleep, sql, until, watchCsp } from './ui-helpers'

interface Cfg {
  network?: { egress_allowlist?: { enabled?: boolean; domains?: string[] } }
  retention?: { items?: string; keep_watchlist_hits?: boolean; audit_log?: string }
  grouping?: { mode?: string; window?: string }
  watchlist?: { keywords?: string[]; vendors?: string[] }
  appearance?: { theme?: string }
  auth?: { session_idle_timeout?: string }
  secrets?: { provider?: string }
  sources?: { id: string; name: string; enabled: boolean; url: string }[]
}
const cfg = () => parse(readFile()) as Cfg
const proxyId = process.env.TT_SET_PROXY!

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}
const section = (page: Page, name: string) => page.locator(`section[data-section="${name}"]`)
async function openSettings(page: Page, pageId: string) {
  await page.goto(`/settings/${pageId}`)
  await expect(page.getByRole('navigation', { name: 'Settings' })).toBeVisible()
  await expect(page.locator(`[data-settings-page="${pageId}"]`)).toBeVisible()
}
async function save(page: Page, name: string) {
  const s = section(page, name)
  await s.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(s.getByRole('status')).toHaveText(/Saved/)
}
/** groups of /api/items as "a,b|c": labels are the last part of the url. */
async function groups(page: Page): Promise<string> {
  const r = await call(page, 'items?since=7d')
  const gs = (r.body.groups as { items: { canonical_url: string }[] }[]).map(g => g.items.map(i => i.canonical_url.split('/').pop()).sort().join(','))
  return gs.sort().join('|')
}
// The proxy logs to stderr: docker replays both streams.
const proxyLog = () => { const r = spawnSync('docker', ['logs', proxyId], { encoding: 'utf8' }); return `${r.stdout}${r.stderr}` }

test('settings', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 1000 }, acceptDownloads: true })
  const csp = watchCsp(ctx)
  await signIn(ctx)
  const page = await ctx.newPage()

  await proof('the settings area has one page per design item, each URL opens its page, and /settings alone opens the first', async () => {
    await page.goto('/settings')
    await expect(page).toHaveURL(/\/settings\/sources$/)
    const nav = page.getByRole('navigation', { name: 'Settings' })
    const pages: [string, string][] = [['Sources', 'sources'], ['Integrations', 'integrations'], ['AI/LLM', 'llm'], ['Secrets', 'secrets'], ['Network', 'network'], ['Data', 'data'], ['Account', 'account'], ['Appearance', 'appearance'], ['Watchlist', 'watchlist'], ['IOC Tracker', 'ioc-tracker'], ['Audit log', 'audit'], ['Config file', 'config']]
    await expect(nav.getByRole('link')).toHaveCount(pages.length)
    for (const [label, id] of pages) {
      await nav.getByRole('link', { name: label, exact: true }).click()
      await expect(page).toHaveURL(new RegExp(`/settings/${id}$`))
      await expect(page.locator(`[data-settings-page="${id}"]`)).toBeVisible()
      await expect(nav.getByRole('link', { name: label, exact: true })).toHaveAttribute('aria-current', 'page')
    }
    await page.goto('/settings/network')
    await expect(page.getByRole('heading', { name: 'Network', level: 2 })).toBeVisible()
    await page.goto('/settings/nope')
    await expect(page.getByRole('heading', { name: 'No such settings page' })).toBeVisible()
  })

  await proof('the pages show the YAML path they write', async () => {
    const want: [string, string[]][] = [['sources', ['sources']], ['network', ['network.egress_allowlist.enabled', 'network.egress_allowlist.domains']], ['data', ['retention.items', 'retention.keep_watchlist_hits', 'retention.audit_log', 'grouping.mode', 'grouping.title_similarity', 'grouping.window']], ['watchlist', ['watchlist.keywords', 'watchlist.vendors', 'watchlist.products', 'watchlist.cves', 'watchlist.actors']], ['appearance', ['appearance.theme']], ['llm', ['llm']], ['ioc-tracker', ['ioc_tracker']]]
    for (const [id, paths] of want) {
      await openSettings(page, id)
      for (const p of paths) await expect(page.locator(`[data-settings-page="${id}"] code`).filter({ hasText: new RegExp(`^${p.replace(/\./g, '\\.')}$`) }).first()).toBeVisible()
    }
  })

  const reauth = (fresh: boolean) => sql(`UPDATE tt.sessions SET reauth_at = now() - interval '${fresh ? '0 seconds' : '1 hour'}' WHERE id_hash = sha256(convert_to('${process.env.TT_UI_SESSION}', 'UTF8'))`)
  await proof('Secrets: the page names the provider and shows every secret field only as set or not set (with the kind), never a value or a reference', async () => {
    const r = await call(page, 'settings/secrets-status')
    expect(r.status).toBe(200)
    const body = r.body as { provider: string; provider_needs_restart: boolean; fields: { path: string; set: boolean; kind?: string }[] }
    expect(body.provider_needs_restart).toBe(true)
    expect(body.fields.length).toBeGreaterThan(0)
    expect(body.fields.every(f => Object.keys(f).every(k => ['path', 'set', 'kind'].includes(k)))).toBe(true)
    const text = JSON.stringify(body)
    for (const leak of ['file://', 'sealed:v1:', 'keychain://', 'op://']) expect(text).not.toContain(leak)
    await openSettings(page, 'secrets')
    await expect(page.locator(`[data-secrets-provider="${body.provider}"]`)).toBeVisible()
    const first = body.fields[0]
    await expect(page.locator(`[data-secret-path="${first.path}"]`)).toContainText(first.set ? 'set (' : 'not set')
    const pageText = await page.locator('body').innerText()
    for (const leak of ['file://', 'sealed:v1:', 'keychain://', 'op://']) expect(pageText).not.toContain(leak)
    expect((await call(page, 'settings/secrets')).status).toBe(400)
  })
  await proof('Session policy: needs a fresh re-authentication, saves auth.* within bounds to the file (audited, restart noted), refuses max age below idle timeout and out-of-range values; the generic API still refuses auth', async () => {
    const get = await call(page, 'settings/session-policy')
    expect(get.status).toBe(200)
    const view = get.body as { hash: string; restart_required: string[]; values: Record<string, unknown> }
    expect(view.restart_required).toContain('auth.session_idle_timeout')
    reauth(false)
    const stale = await call(page, 'settings/session-policy', 'PUT', { base: view.hash, values: { session_idle_timeout: '45m' } }, await csrfToken(page))
    expect(stale.status).toBe(403)
    expect(cfg().auth?.session_idle_timeout).not.toBe('45m')
    reauth(true)
    const before = auditCount('settings.auth.update')
    for (const bad of [{ session_idle_timeout: '1m' }, { password_min_length: 8 }, { password_min_length: 12.5 }, { lockout: 1 }, { session_max_age: '30m', session_idle_timeout: '2h' }]) {
      const r = await call(page, 'settings/session-policy', 'PUT', { base: (await call(page, 'settings/session-policy')).body.hash, values: bad }, await csrfToken(page))
      expect(r.status, JSON.stringify(bad)).toBe(400)
    }
    const ok = await call(page, 'settings/session-policy', 'PUT', { base: (await call(page, 'settings/session-policy')).body.hash, values: { session_idle_timeout: '45m' } }, await csrfToken(page))
    expect(ok.status).toBe(200)
    await until('the file has the new idle timeout', () => cfg().auth?.session_idle_timeout === '45m')
    expect(auditCount('settings.auth.update')).toBe(before + 1)
    for (const m of ['GET', 'PUT'] as const) expect((await call(page, 'settings/auth', m, m === 'PUT' ? { base: 'x', values: { default_mode: 'passkey-only' } } : undefined, await csrfToken(page))).status).toBe(400)
    await openSettings(page, 'account')
    await expect(page.getByRole('heading', { name: 'Session policy' })).toBeVisible()
    await expect(page.getByText('applies after web restarts')).toBeVisible()
  })

  await proof('Sources: add, enable (the worker runs it), edit, poll now, delete with confirmation; each writes the file and the audit log', async () => {
    await openSettings(page, 'sources')
    await expect(page.getByText('No sources are configured.')).toBeVisible()
    await page.getByRole('button', { name: 'Add a source' }).click()
    const form = page.getByRole('form', { name: 'Add a source' })
    await form.getByLabel('Id', { exact: true }).fill('e2e-feed')
    await form.getByLabel('Name').fill('E2E feed')
    await form.getByLabel('URL').fill('https://feeds.example.org/e2e.xml')
    await form.getByLabel('Poll every').fill('1h')
    await form.getByRole('button', { name: 'Add source' }).click()
    const row = page.locator('tr[data-source="e2e-feed"]')
    await expect(row).toBeVisible()
    expect(cfg().sources?.find(s => s.id === 'e2e-feed')?.enabled).toBe(false)
    await expect(row.getByRole('button', { name: 'Poll now' })).toBeDisabled()
    await row.getByRole('button', { name: 'Enable' }).click()
    await until('source enabled in the file', () => cfg().sources?.find(s => s.id === 'e2e-feed')?.enabled === true)
    await expect(row.locator('[data-enabled]')).toHaveText('On')
    await row.getByRole('button', { name: 'Poll now' }).click()
    await expect(row.getByRole('status')).toContainText('Queued')
    await until('the worker ran the enabled source', () => Number(sql("SELECT count(*) FROM tt.source_runs WHERE source_id = 'e2e-feed'")) >= 1, 60_000)
    await expect(row.locator('[data-health]')).not.toHaveText('not run yet', { timeout: 20_000 })
    await row.getByRole('button', { name: 'Edit' }).click()
    const edit = page.getByRole('form', { name: 'Edit E2E feed' })
    await edit.getByLabel('Name').fill('E2E feed renamed')
    await edit.getByRole('button', { name: 'Save source' }).click()
    await expect(page.locator('tr[data-source="e2e-feed"]')).toContainText('E2E feed renamed')
    await page.reload()
    await expect(page.locator('tr[data-source="e2e-feed"]')).toContainText('E2E feed renamed')
    // A hand edit of the same source shows on the open page.
    handEdit(readFile().replace('name: E2E feed renamed', 'name: Renamed by hand'))
    await expect(page.locator('tr[data-source="e2e-feed"]')).toContainText('Renamed by hand', { timeout: 20_000 })
    await page.locator('tr[data-source="e2e-feed"]').getByRole('button', { name: 'Delete' }).click()
    expect(cfg().sources?.some(s => s.id === 'e2e-feed')).toBe(true)
    await page.locator('tr[data-source="e2e-feed"]').getByRole('button', { name: 'Confirm delete' }).click()
    await expect(page.locator('tr[data-source="e2e-feed"]')).toHaveCount(0)
    expect(cfg().sources?.some(s => s.id === 'e2e-feed') ?? false).toBe(false)
    for (const a of ['source.add', 'source.enable', 'source.poll', 'source.update', 'source.delete']) expect(auditCount(a), a).toBeGreaterThanOrEqual(1)
  })

  await proof('Integrations: the page embeds the integration cards', async () => {
    await openSettings(page, 'integrations')
    await expect(page.locator('article[data-integration="nvd"]')).toBeVisible()
  })

  await proof('IOC Tracker: the page has the tracker settings and the provider cards, and names its YAML path', async () => {
    await openSettings(page, 'ioc-tracker')
    const s = page.locator('[data-settings-page="ioc-tracker"]')
    await expect(s.locator('code', { hasText: /^ioc_tracker$/ })).toBeVisible()
    await expect(s.locator('[data-section="ioc_tracker"]')).toBeVisible()
    await expect(s.locator('[data-provider="virustotal"]')).toBeVisible()
  })

  await proof('Network: the allowlist saves to the file, survives a reload, reaches the egress proxy and is audited; a bad domain is refused; a hand edit shows', async () => {
    await openSettings(page, 'network')
    const s = section(page, 'network')
    await s.getByLabel('Only allow listed domains').check()
    await s.getByLabel('Allowed domains').fill('Example.org\n*.cisa.gov')
    await save(page, 'network')
    const n = cfg().network!.egress_allowlist!
    expect(n.enabled).toBe(true)
    expect(n.domains).toEqual(['example.org', '*.cisa.gov'])
    await page.reload()
    await expect(section(page, 'network').getByLabel('Only allow listed domains')).toBeChecked()
    await expect(section(page, 'network').getByLabel('Allowed domains')).toHaveValue('example.org\n*.cisa.gov')
    await until('the egress proxy loaded the allowlist', () => /allowlist=true domains=2/.test(proxyLog()), 40_000)
    expect(auditCount('settings.network.update')).toBeGreaterThanOrEqual(1)
    const before = fileHash()
    await section(page, 'network').getByLabel('Allowed domains').fill('bad domain!\nexample.org')
    await section(page, 'network').getByRole('button', { name: 'Save', exact: true }).click()
    await expect(section(page, 'network').getByRole('alert')).toContainText('is not a domain name')
    expect(fileHash()).toBe(before)
    await section(page, 'network').getByRole('button', { name: 'Discard changes' }).click()
    handEdit(readFile().replace(/(egress_allowlist:\s+enabled: )true/, '$1false'))
    await expect(section(page, 'network').getByLabel('Only allow listed domains')).not.toBeChecked({ timeout: 20_000 })
  })

  await proof('Data: retention saves with units, survives a reload, takes effect and is audited; out-of-range values are refused; a hand edit shows', async () => {
    await openSettings(page, 'data')
    const s = section(page, 'retention')
    await s.getByLabel('Keep collected items for', { exact: true }).fill('30')
    await s.getByLabel('Keep collected items for: unit').selectOption('d')
    await s.getByLabel('Keep watchlist hits past retention').uncheck()
    await save(page, 'retention')
    expect(cfg().retention).toMatchObject({ items: '30d', keep_watchlist_hits: false })
    await page.reload()
    await expect(section(page, 'retention').getByLabel('Keep collected items for', { exact: true })).toHaveValue('30')
    await expect(section(page, 'retention').getByLabel('Keep watchlist hits past retention')).not.toBeChecked()
    await until('the worker published keep_watchlist_hits=false', () => sql('SELECT keep_watchlist_hits FROM tt.grouping_state') === 'f', 40_000)
    expect(auditCount('settings.retention.update')).toBeGreaterThanOrEqual(1)
    const before = fileHash(), audits = auditCount('settings.retention.update')
    for (const [amount, unit, text] of [['3', 'd', /between 7d and 7y/], ['8', 'y', /between 7d and 7y/]] as const) {
      await section(page, 'retention').getByLabel('Keep collected items for', { exact: true }).fill(amount)
      await section(page, 'retention').getByLabel('Keep collected items for: unit').selectOption(unit)
      await section(page, 'retention').getByRole('button', { name: 'Save', exact: true }).click()
      await expect(section(page, 'retention').getByRole('alert')).toContainText(text)
    }
    expect(fileHash()).toBe(before)
    expect(auditCount('settings.retention.update')).toBe(audits)
    await section(page, 'retention').getByRole('button', { name: 'Discard changes' }).click()
    handEdit(readFile().replace('items: 30d', 'items: 90d'))
    await expect(section(page, 'retention').getByLabel('Keep collected items for', { exact: true })).toHaveValue('90', { timeout: 20_000 })
  })

  await proof('Data: grouping mode saves, takes effect on /api/items without a restart, and a hand edit of the window shows', async () => {
    await openSettings(page, 'data')
    expect(await groups(page)).toBe('a1|a2|c1,c2|w1')
    const s = section(page, 'grouping')
    await s.getByLabel('Group items by').selectOption('actor')
    await save(page, 'grouping')
    expect(cfg().grouping?.mode).toBe('actor')
    await until('the items API groups by actor', async () => (await groups(page)) === 'a1,a2|c1|c2|w1')
    await page.reload()
    await expect(section(page, 'grouping').getByLabel('Group items by')).toHaveValue('actor')
    expect(auditCount('settings.grouping.update')).toBeGreaterThanOrEqual(1)
    handEdit(readFile().replace('window: 72h', 'window: 48h'))
    // The page shows the value the way the server spells it: 48h is 2d.
    await expect(section(page, 'grouping').getByLabel('Grouping window', { exact: true })).toHaveValue('2', { timeout: 20_000 })
    await expect(section(page, 'grouping').getByLabel('Grouping window: unit')).toHaveValue('d')
    const before = fileHash()
    await section(page, 'grouping').getByLabel('Title similarity').fill('0.99')
    await section(page, 'grouping').getByRole('button', { name: 'Save', exact: true }).click()
    await expect(section(page, 'grouping').getByRole('alert')).toContainText('between 0.3 and 0.95')
    expect(fileHash()).toBe(before)
  })

  await proof('Watchlist: a keyword saves, takes effect (the item is flagged), is audited without its value; the limits are shown; a hand edit shows', async () => {
    await openSettings(page, 'watchlist')
    const s = section(page, 'watchlist')
    const hit = async () => ((await call(page, 'items?since=7d')).body.groups as { items: { canonical_url: string; watchlist: boolean }[] }[]).flatMap(g => g.items).find(i => i.canonical_url.endsWith('/w1'))?.watchlist === true
    expect(await hit()).toBe(false)
    await s.getByLabel('Keywords').fill('ransomware\nxyzzy-canary')
    await save(page, 'watchlist')
    expect(cfg().watchlist?.keywords).toEqual(['ransomware', 'xyzzy-canary'])
    await page.reload()
    await expect(section(page, 'watchlist').getByLabel('Keywords')).toHaveValue('ransomware\nxyzzy-canary')
    await until('the watchlist hit appears on the item', async () => await hit(), 60_000)
    const before = fileHash()
    await section(page, 'watchlist').getByLabel('Vendors').fill(Array.from({ length: 501 }, (_, i) => `v${i}`).join('\n'))
    await section(page, 'watchlist').getByRole('button', { name: 'Save', exact: true }).click()
    await expect(section(page, 'watchlist').getByRole('alert')).toContainText('at most 500 entries')
    await section(page, 'watchlist').getByLabel('Vendors').fill('x'.repeat(129))
    await section(page, 'watchlist').getByRole('button', { name: 'Save', exact: true }).click()
    await expect(section(page, 'watchlist').getByRole('alert')).toContainText('longer than 128')
    expect(fileHash()).toBe(before)
    await section(page, 'watchlist').getByRole('button', { name: 'Discard changes' }).click()
    handEdit(readFile().replace(/vendors: \[.*\]/, 'vendors: [quuxcorp]'))
    await expect(section(page, 'watchlist').getByLabel('Vendors')).toHaveValue('quuxcorp', { timeout: 20_000 })
  })

  await proof('Appearance: the theme saves, applies at once, survives a reload and a hand edit shows', async () => {
    await openSettings(page, 'appearance')
    await section(page, 'appearance').getByLabel('Theme').selectOption('dark')
    await save(page, 'appearance')
    expect(cfg().appearance?.theme).toBe('dark')
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
    await page.reload()
    await expect(section(page, 'appearance').getByLabel('Theme')).toHaveValue('dark')
    handEdit(readFile().replace('theme: dark', 'theme: light'))
    await expect(section(page, 'appearance').getByLabel('Theme')).toHaveValue('light', { timeout: 20_000 })
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
    expect(auditCount('settings.appearance.update')).toBeGreaterThanOrEqual(1)
  })

  // All settings/{section} reads share one limit of 120 a minute, which the proofs above can use up; the
  // reload after the refused save below would then be answered 429. Start it in a fresh minute.
  await sleep(61_000)

  await proof('a save made against a stale file is refused (409) and the form keeps its edits; "Save my edits over the file" then saves them', async () => {
    await openSettings(page, 'watchlist')
    const s = section(page, 'watchlist')
    await s.getByLabel('Actors').fill('apt-unsaved-edit')
    // A hand edit of the file (another key) lands while the form holds unsaved edits.
    handEdit(readFile().replace('window: 48h', 'window: 36h'))
    await sleep(4000)
    await s.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(s.locator('[data-conflict]')).toBeVisible()
    await expect(s.getByLabel('Actors')).toHaveValue('apt-unsaved-edit')
    expect(cfg().watchlist).not.toHaveProperty('actors', ['apt-unsaved-edit'])
    expect(readFile()).not.toContain('apt-unsaved-edit')
    await expect(s.locator('[data-file-now]')).toContainText('The file now has')
    await s.getByRole('button', { name: 'Save my edits over the file' }).click()
    await expect(s.getByRole('status')).toHaveText(/Saved/)
    expect(readFile()).toContain('apt-unsaved-edit')
    expect(readFile()).toContain('window: 36h')
  })

  await proof('Audit log: newest first, filtered by action and time, shows who/what/where/when and only the allowlisted summary, never a stored value', async () => {
    await openSettings(page, 'audit')
    const rows = page.locator('tr[data-audit-id]')
    await expect(rows.first()).toBeVisible()
    const ids = (await rows.evaluateAll(els => els.map(e => Number((e as HTMLElement).dataset.auditId))))
    expect(ids).toEqual([...ids].sort((a, b) => b - a))
    const first = rows.filter({ hasText: 'settings.watchlist.update' }).first()
    await expect(first).toContainText('e2e')
    await expect(first).toContainText('changed: watchlist.')
    const text = await page.locator('[data-audit-table]').innerText()
    for (const value of ['xyzzy-canary', 'quuxcorp', 'apt-unsaved-edit', 'example.org', 'cisa.gov', '30d', '90d']) expect(text, value).not.toContain(value)
    await page.getByLabel('Action').fill('settings.network.update')
    await page.getByRole('button', { name: 'Apply filters' }).click()
    await expect(page.locator('tr[data-audit-id]').first()).toContainText('settings.network.update')
    expect(await page.locator('tr[data-audit-id]').filter({ hasNotText: 'settings.network.update' }).count()).toBe(0)
    await page.getByLabel('Until').fill('2001-01-01T00:00')
    await page.getByRole('button', { name: 'Apply filters' }).click()
    await expect(page.getByText('No entries match.')).toBeVisible()
    await page.getByRole('button', { name: 'Reset' }).click()
    await expect(page.locator('tr[data-audit-id]').first()).toBeVisible()
  })

  await proof('Config file: path, last change (UI, then disk), validation, YAML with every secret field masked, and a download equal to the file that needs a fresh re-authentication', async () => {
    await openSettings(page, 'config')
    await expect(page.locator('[data-config-path]')).toContainText('threattracker.yaml')
    await expect(page.locator('[data-validation="ok"]')).toBeVisible()
    await expect(page.locator('[data-last-change]')).toContainText('in the UI')
    handEdit(readFile() + '\n# a comment added by hand\n')
    await expect(page.locator('[data-last-change]')).toContainText('on disk', { timeout: 20_000 })
    await page.getByRole('button', { name: 'Show as YAML' }).click()
    const shown = (await page.locator('[data-yaml]').textContent()) ?? ''
    expect(shown).toContain('# a comment added by hand')
    for (const leak of ['file://', 'sealed:v1:', 'keychain://', 'op://']) expect(shown).not.toContain(leak)
    reauth(false)
    await page.getByRole('button', { name: 'Download' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Re-authenticate' })).toBeVisible()
    reauth(true)
    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download' }).click()])
    expect(download.suggestedFilename()).toBe('threattracker.yaml')
    const saved = await download.path()
    expect(fs.readFileSync(saved).equals(fs.readFileSync(configPath))).toBe(true)
    expect(auditCount('settings.config.download')).toBeGreaterThanOrEqual(1)
    expect(fs.readFileSync(saved, 'utf8')).not.toContain('PLAINSECRET')
  })

  await proof('Config file: an invalid file shows the issues with line numbers and withholds the YAML and the download, even with a plain value in a secret field', async () => {
    const good = readFile()
    handEdit(good.replace(/items: \d+d/, 'items: 1d') + '\nintegrations:\n  nvd:\n    api_key: PLAINSECRET-9f3a\n')
    await openSettings(page, 'config')
    await expect(page.locator('[data-validation="invalid"]')).toBeVisible({ timeout: 20_000 })
    const issues = page.getByRole('list', { name: 'Validation issues' })
    await expect(issues).toContainText('retention.items')
    await expect(issues).toContainText(/line \d+/)
    await expect(page.getByRole('button', { name: 'Show as YAML' })).toBeDisabled()
    await expect(page.getByRole('link', { name: 'Download' })).toHaveCount(0)
    expect(await page.locator('main').innerText()).not.toContain('PLAINSECRET')
    const api = await call(page, 'settings/config')
    expect(JSON.stringify(api.body)).not.toContain('PLAINSECRET')
    expect(api.body.yaml).toBeNull()
    handEdit(good)
    await expect(page.locator('[data-validation="ok"]')).toBeVisible({ timeout: 20_000 })
  })

  await proof('a YAML alias cannot carry a generic save into another section: retention.items aliased into auth.session_max_age makes the save refused (400) and the file unchanged', async () => {
    const good = readFile()
    // The proofs poll this route, so a read here can meet the per-route limit (429, one minute): wait it out.
    const retention = async () => {
      let read = await call(page, 'settings/retention')
      if (read.status === 429) console.log('     the retention read met the rate limit; waiting it out')
      for (let w = 0; read.status === 429 && w < 15; w++) { await sleep(5_000); read = await call(page, 'settings/retention') }
      return read
    }
    try {
      // The anchor must be on the key the save changes (retention.items) and come first
      // in the file, so the auth block (whatever its style) moves to the end, in block
      // style, with session_max_age as the alias.
      const doc = parseDocument(good)
      const items = doc.getIn(['retention', 'items'], true) as Scalar
      items.value = '30d'
      items.anchor = 'ttl'
      const auth = (doc.get('auth', true) as YAMLMap | undefined) ?? new YAMLMap()
      doc.delete('auth')
      auth.flow = false
      auth.delete('session_max_age')
      auth.set('session_max_age', doc.createAlias(items, 'ttl'))
      doc.set('auth', auth)
      const aliased = doc.toString()
      expect(aliased).toContain('&ttl')
      expect(aliased).toContain('*ttl')
      handEdit(aliased)
      await until('the server sees the aliased file', async () => ((await retention()).body.values as { items?: string } | undefined)?.items === '30d')
      const before = readFile()
      // A 409 only means the file moved between the read and the save: try again with the fresh version.
      let r = { status: 0, body: {} as Record<string, unknown> }
      for (let n = 0; n < 3; n++) {
        r = await call(page, 'settings/retention', 'PUT', { base: (await retention()).body.hash, values: { items: '7y' } }, await csrfToken(page))
        if (r.status !== 409) break
        await sleep(500)
      }
      expect(r.status, JSON.stringify(r.body)).toBe(400)
      expect(JSON.stringify(r.body)).toContain('alias')
      expect(readFile()).toBe(before)
    } finally {
      handEdit(good)
      await until('the server sees the restored file', async () => (await retention()).body.hash !== undefined && !readFile().includes('&ttl'))
    }
  })
  await proof('Sources: the list reports a credential only as set and its kind; an edit that leaves it empty keeps the stored reference; an auth template with anything beyond one scheme word is refused', async () => {
    const src = { id: 'fx-cred', name: 'Credential probe', type: 'json-api', url: 'http://api.test/v1/alerts', enabled: false, interval: '1h', trust: 3,
      auth: { header: 'Authorization', value: 'Bearer {{secret}}', secret: 'file:///run/secrets/fx_cred_probe' }, mapping: { items: '$.data[*]', title: '$.headline', link: '$.url' } }
    expect((await call(page, 'sources', 'POST', src, await csrfToken(page))).status).toBe(200)
    const list = (await call(page, 'sources')).body
    expect(JSON.stringify(list)).not.toContain('file://')
    const mine = (list.sources as { id: string; auth?: { secret: unknown } }[]).find(x => x.id === 'fx-cred')!
    expect(mine.auth!.secret).toEqual({ set: true, kind: 'file' })
    expect((await call(page, 'sources/fx-cred', 'PUT', { ...src, name: 'Credential probe 2', auth: { ...src.auth, secret: '' } }, await csrfToken(page))).status).toBe(200)
    expect(readFile()).toContain('file:///run/secrets/fx_cred_probe')
    expect(readFile()).toContain('Credential probe 2')
    const bad = await call(page, 'sources/fx-cred', 'PUT', { ...src, auth: { ...src.auth, value: 'Bearer PLAINTEXT-TOKEN {{secret}}', secret: '' } }, await csrfToken(page))
    expect(bad.status).toBe(422)
    expect(readFile()).not.toContain('PLAINTEXT-TOKEN')
    // Any YAML shape that could copy a secret reference where it shows makes the file
    // invalid: a merge key (<<) in a mapping holding a secret (literal, as a sequence or
    // at the root), an anchor on something holding a secret, or an alias as a key
    // (`*k : ref`, which the checks would otherwise see under the wrong name), or a second
    // document (only the first is decoded, validated and masked).
    const withRef = readFile()
    const ref = 'file:///run/secrets/fx_cred_probe'
    const secretLine = /^(\s+)secret: ["']?file:\/\/\/run\/secrets\/fx_cred_probe["']?\s*$/m
    const probeSource = () => {
      const doc = parseDocument(withRef)
      const list = doc.get('sources', true) as YAMLSeq<YAMLMap>
      const it = list.items.find(m => m.get('id') === 'fx-cred')!
      return { doc, it, auth: it.get('auth', true) as YAMLMap }
    }
    const aliasKey = (() => {
      const { doc, it, auth } = probeSource()
      const name = it.get('name', true) as Scalar
      name.value = 'secret'
      name.anchor = 'k'
      auth.flow = false
      auth.delete('secret')
      auth.items.push(new Pair(doc.createAlias(name, 'k'), new Scalar(ref)))
      return doc.toString()
    })()
    const anchoredAuth = (() => {
      const { doc, auth } = probeSource()
      auth.anchor = 'a'
      return doc.toString()
    })()
    const shapes: [string, string, string][] = [
      ['a merge key in auth', withRef.replace(secretLine, `$1<<: {secret: "${ref}"}`), 'merge key'],
      ['a merge sequence in auth', withRef.replace(secretLine, `$1<<: [{secret: "${ref}"}]`), 'merge key'],
      ['a merge key at the root', `<<: {}\n${withRef}`, 'merge key'],
      ['an anchor on the source auth', anchoredAuth, 'must be written out'],
      ['an alias as a key', aliasKey, 'alias (*) must not be used as a key'],
      ['a second YAML document', `${withRef.trimEnd()}\n---\nintegrations:\n  x:\n    bearer_token: "${ref}"\n`, 'single YAML document'],
    ]
    for (const [what, text, message] of shapes) {
      expect(text, what).not.toBe(withRef)
      try {
        handEdit(text)
        await until(`the config page reports ${what}`, async () => {
          const c = (await call(page, 'settings/config')).body as { validation?: { ok: boolean; issues: { message: string }[] } }
          return c.validation?.ok === false && c.validation.issues.some(i => i.message.includes(message))
        })
        // An invalid file's text is withheld, so no copy of the reference shows.
        const shown = (await call(page, 'settings/config')).body as { yaml?: string | null }
        expect(shown.yaml, what).toBeNull()
        expect(JSON.stringify(shown), what).not.toContain('fx_cred_probe')
      } finally {
        handEdit(withRef)
        await until('the config is valid again', async () => ((await call(page, 'settings/config')).body as { validation?: { ok: boolean } }).validation?.ok === true)
      }
    }
    const keyed = await call(page, 'sources/fx-cred', 'PUT', { ...src, url: 'http://api.test/v1/alerts?api_key=PRIVATEKEY', auth: { ...src.auth, secret: '' } }, await csrfToken(page))
    expect(keyed.status).toBe(422)
    expect(readFile()).not.toContain('PRIVATEKEY')
    expect((await call(page, 'sources/fx-cred', 'DELETE', undefined, await csrfToken(page))).status).toBe(200)
  })

  await proof('Secrets wizard: after first-run setup it shows the provider, tests it through the worker (counts and YAML paths only), changes it only with a fresh re-authentication, and shows once', async () => {
    const audits = (action: string) => Number(sql(`SELECT count(*) FROM tt.audit_log WHERE action = '${action}'`))
    sql(`INSERT INTO tt.audit_log (user_id, action, target) SELECT id, 'auth.setup', '' FROM tt.users WHERE username = 'e2e'`)
    await page.goto('/')
    const wiz = page.locator('[data-wizard="secrets"]')
    await expect(wiz).toBeVisible()
    const provider = cfg().secrets?.provider ?? 'keychain'
    await expect(wiz.locator(`[data-secrets-provider="${provider}"]`)).toBeVisible()
    await expect(wiz.locator('[data-worker-state="ok"]')).toBeVisible()
    // Every reference in the file is held by the worker.
    await wiz.getByRole('button', { name: 'Test', exact: true }).click()
    await expect(wiz.locator('[data-secrets-test="ok"]')).toBeVisible({ timeout: 40_000 })
    expect(audits('secrets.test')).toBeGreaterThan(0)
    // A reference the worker does not hold: the test names its YAML path, never the reference.
    const good = readFile()
    const before = (await call(page, 'secrets/wizard')).body.hash
    try {
      handEdit(`${good.trimEnd()}\nintegrations:\n  nvd:\n    api_key: file:///run/secrets/wizard_missing_probe\n`)
      await until('web sees the edit', async () => (await call(page, 'secrets/wizard')).body.hash !== before)
      await page.reload()
      await sleep(6000) // one more test gap
      await wiz.getByRole('button', { name: 'Test', exact: true }).click()
      await expect(wiz.locator('[data-secrets-test="failed"]')).toContainText('integrations.nvd.api_key', { timeout: 40_000 })
      const status = JSON.stringify((await call(page, 'secrets/wizard')).body)
      for (const leak of ['file://', 'wizard_missing_probe', 'sealed:v1:', 'keychain://', 'op://']) expect(status).not.toContain(leak)
      expect(await wiz.innerText()).not.toContain('wizard_missing_probe')
    } finally {
      handEdit(good)
      await until('the file is restored', async () => (await call(page, 'secrets/wizard')).body.hash === before)
    }
    // Changing the provider needs a fresh re-authentication, and a restart.
    await page.reload()
    const other = provider === 'file' ? 'sealed' : 'file'
    const updates = audits('settings.secrets.update')
    try {
      reauth(false)
      await wiz.getByRole('combobox').selectOption(other)
      await wiz.getByRole('button', { name: 'Save provider' }).click()
      await expect(wiz.getByRole('status').last()).toContainText('Re-authenticate')
      expect(cfg().secrets?.provider).toBe(provider)
      reauth(true)
      await wiz.getByRole('button', { name: 'Save provider' }).click()
      await expect(wiz.getByRole('status').last()).toContainText('after a restart')
      await until('the file names the new provider', () => cfg().secrets?.provider === other)
      expect(audits('settings.secrets.update')).toBe(updates + 1)
      const raw = await call(page, 'settings/secrets-provider')
      expect(raw.body.restart_required).toContain('secrets.provider')
      expect((await call(page, 'settings/secrets')).status).toBe(400)
    } finally {
      handEdit(good)
      await until('the provider is restored', () => cfg().secrets?.provider === provider)
    }
    // Continue: the step is done and does not show again.
    await page.reload()
    await wiz.getByRole('button', { name: 'Continue' }).click()
    await expect(wiz).toHaveCount(0)
    expect(audits('setup.secrets.done')).toBe(1)
    await page.reload()
    await expect(page.locator('header.topbar')).toBeVisible()
    await expect(page.locator('[data-wizard="secrets"]')).toHaveCount(0)
    // The Secrets page shows the provider, the worker state and the last test.
    await openSettings(page, 'secrets')
    await expect(page.locator('.secrets-provider [data-secrets-test]')).toBeVisible()
    await expect(page.locator('.secrets-provider [data-worker-state]')).toBeVisible()
  })

  await proof('Locked banner: none while the worker is unlocked; a failing check shows it (never counts as unlocked); it appears after the worker restarts (locked, its secret files were consumed) and clears after make unlock', async () => {
    const banner = page.locator('[data-banner="worker-locked"]')
    await page.goto('/')
    await expect(page.locator('header.topbar')).toBeVisible()
    await expect(banner).toHaveCount(0)
    // A failing check never counts as unlocked: after one "ok", status answers of 503 show the banner.
    await page.route('**/api/worker/status', route => route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"worker status unavailable"}' }))
    await expect(banner).toBeVisible({ timeout: 30_000 })
    await expect(banner).toHaveAttribute('data-worker-state', 'unknown')
    await page.unrouteAll({ behavior: 'ignoreErrors' })
    await expect(banner).toHaveCount(0, { timeout: 30_000 })
    const restart = spawnSync('docker', ['compose', 'restart', 'worker'], { encoding: 'utf8', env: process.env })
    expect(restart.status, 'docker compose restart worker').toBe(0)
    await expect(banner).toBeVisible({ timeout: 90_000 })
    await expect(banner).toContainText('make unlock')
    expect((await call(page, 'worker/status')).body.state).toBe('locked')
    const unlock = spawnSync('../scripts/unlock.sh', [], { encoding: 'utf8', env: process.env })
    expect(unlock.status, 'make unlock').toBe(0)
    await expect(banner).toHaveCount(0, { timeout: 90_000 })
    expect((await call(page, 'worker/status')).body.state).toBe('ok')
  })

  await proof('zero CSP violations across every settings page', async () => {
    for (const id of ['sources', 'integrations', 'llm', 'secrets', 'network', 'data', 'account', 'appearance', 'watchlist', 'ioc-tracker', 'audit', 'config']) await openSettings(page, id)
    await sleep(2500)
    expect(csp, `violations: ${csp.join(' | ')}`).toEqual([])
  })

  await ctx.close()
})
