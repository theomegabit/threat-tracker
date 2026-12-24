// Browser proof for the IOC lookup providers (design §8.6, §10.1, §12.4): the
// settings page has the tracker settings and one card per provider (hosts, cost,
// pricing, terms, key as a secret field), a save reaches the file, a keyed
// provider without a key cannot be turned on, Test runs through the worker and
// shows the verdict and counts only, and no key is in the page. The indicator
// detail shows hostile provider text as text and only https report links. Runs
// against the real Compose stack (scripts/ioc-providers-e2e.sh) with a seeded
// signed-in session. Prints PASS/FAIL lines for the shell script.
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import fs from 'node:fs'
import { auditCount, baseURL, handEdit, readFile, signIn, until, watchCsp } from './ui-helpers'

const hostileId = Number(process.env.TT_IOC_ID)
const keyPattern = /(TF|UH|MB|OT|GN|AB|SH|VT|US|HB|PD|HY)KEY-[0-9a-f]+|sealed:v1:/
const echoId = Number(process.env.TT_IOC_ECHO_ID || 0)
const providers = ['threatfox', 'urlhaus', 'malwarebazaar', 'otx', 'greynoise', 'abuseipdb', 'shodan_internetdb', 'shodan',
  'virustotal', 'urlscan', 'crtsh', 'rdap', 'hibp', 'pulsedive', 'hybrid_analysis']

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}

const card = (page: Page, id: string) => page.locator(`[data-provider="${id}"]`)

test('ioc lookup providers', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 1000 } })
  const csp = watchCsp(ctx)
  await signIn(ctx)
  const page = await ctx.newPage()
  let dialogs = 0
  page.on('dialog', d => { dialogs++; void d.dismiss() })
  // Every answer the settings page reads is kept and searched for a key.
  const answers: string[] = []
  page.on('response', r => { if (r.url().includes('/api/')) void r.text().then(t => answers.push(t)).catch(() => {}) })

  if (echoId) {
    // Every form a key could be seen in: whole, base64, halves and \u escaped.
    const forms = fs.readFileSync(process.env.TT_IOC_ECHO_FORMS!, 'utf8').split('\n').filter(Boolean).map(f => f.toLowerCase())
    const holds = (text: string) => keyPattern.test(text) || forms.some(f => text.toLowerCase().includes(f))
    await proof('indicator detail after answers that echo the keys: each keyed provider shows only the fixed error, and no key is in the page or in any answer it read', async () => {
      await page.goto(`/ioc-tracker/${echoId}`)
      const reputation = page.getByRole('region', { name: 'Reputation' })
      await expect(reputation).toContainText('answer: the answer contained the credential; nothing was kept', { timeout: 15_000 })
      expect(await reputation.locator('[data-provider="shodan"]').innerText()).toContain('nothing was kept')
      await page.waitForTimeout(1500)
      expect(forms.length).toBeGreaterThan(12)
      expect(holds(await page.content())).toBe(false)
      expect(answers.length).toBeGreaterThan(1)
      expect(answers.filter(holds).length).toBe(0)
      expect(csp).toEqual([])
    })
    await ctx.close()
    return
  }

  await proof('indicator detail: hostile provider text is shown as text, nothing from it runs, and report links are https with noopener noreferrer', async () => {
    await page.goto(`/ioc-tracker/${hostileId}`)
    const reputation = page.getByRole('region', { name: 'Reputation' })
    await expect(reputation).toContainText('<img src=x onerror=window.__pwn=1>', { timeout: 15_000 })
    expect(await reputation.locator('img, script').count()).toBe(0)
    expect(await page.evaluate(() => (window as unknown as { __pwn?: number }).__pwn ?? 0)).toBe(0)
    expect(dialogs).toBe(0)
    const links = reputation.locator('a[href]')
    expect(await links.count()).toBeGreaterThan(5)
    expect(await links.evaluateAll(l => l.filter(a => !/^https:\/\//.test(a.getAttribute('href') ?? '') || a.getAttribute('rel') !== 'noopener noreferrer').map(a => a.getAttribute('href')))).toEqual([])
  })

  await proof('settings page: tracker settings and one card per provider with what it gives, hosts, cost, pricing link and terms', async () => {
    await page.goto('/settings/ioc-tracker')
    await expect(page.locator('[data-section="ioc_tracker"]')).toBeVisible()
    await expect(page.locator('[data-provider]')).toHaveCount(providers.length)
    for (const id of providers) {
      await expect(card(page, id).locator('.cost-line .badge')).toBeVisible()
      await expect(card(page, id).locator('.cost-line a')).toHaveAttribute('href', /^https:\/\//)
      await expect(card(page, id).locator('.path-note').first()).toContainText('calls ')
    }
    await expect(card(page, 'rdap').locator('[data-hosts]')).toContainText('rdap.arin.net')
    await expect(card(page, 'rdap').locator('[data-hosts]')).toContainText('rdap.db.ripe.net')
    await expect(card(page, 'virustotal')).toContainText('non-commercial')
    await expect(card(page, 'shodan_internetdb')).toContainText('Non-commercial')
    await expect(card(page, 'threatfox')).toContainText('fair use')
    await expect(card(page, 'virustotal').locator('input[type="number"]')).toHaveCount(2)
    await expect(card(page, 'threatfox').locator('input[type="number"]')).toHaveCount(1)
    await expect(card(page, 'crtsh').locator('.secret-field')).toHaveCount(0)
    await expect(card(page, 'virustotal').locator('.secret-field')).toContainText('set (encrypted in the config file)')
  })

  await proof('settings page: the tracker settings save to the config file', async () => {
    const section = page.locator('[data-section="ioc_tracker"]')
    await section.getByLabel('Most tracked indicators').fill('4321')
    await section.getByRole('button', { name: 'Save' }).click()
    await until('file has max_tracked', () => /max_tracked: 4321/.test(readFile()))
  })

  await proof('settings page: a provider toggle and daily cap save to the file, survive a reload and are audited', async () => {
    const before = auditCount('ioc.provider.update')
    await card(page, 'crtsh').getByRole('switch').check()
    await card(page, 'crtsh').getByLabel('Daily cap').fill('17')
    await card(page, 'crtsh').getByRole('button', { name: 'Save' }).click()
    await until('file has the cap', () => /daily_cap: 17/.test(readFile()))
    await page.reload()
    await expect(card(page, 'crtsh').getByRole('switch')).toBeChecked()
    await expect(card(page, 'crtsh').getByLabel('Daily cap')).toHaveValue('17')
    expect(auditCount('ioc.provider.update')).toBe(before + 1)
  })

  // A second page that never hears of a change to the file, so its cards hold an old version of it.
  await proof('settings page: a save against an older file version goes through when this provider was not changed; when it was, nothing is written, the edit is kept with a message, and saving again writes it', async () => {
    const stale = await ctx.newPage()
    await stale.route('**/api/events', r => r.abort())
    await stale.goto('/settings/ioc-tracker')
    const c = card(stale, 'crtsh'), cap = c.getByLabel('Daily cap')
    await expect(cap).toHaveValue('17')
    handEdit(readFile().replace('max_tracked: 4321', 'max_tracked: 4322'))
    await cap.fill('19')
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(c.getByRole('status').last()).toHaveText('Saved')
    expect(readFile()).toMatch(/daily_cap: 19\n/)
    expect(readFile()).toMatch(/max_tracked: 4322/)
    await cap.fill('23')
    handEdit(readFile().replace('daily_cap: 19\n', 'daily_cap: 55\n'))
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(c.getByRole('status').last()).toContainText('the config file changed. It now has: on, daily cap 55')
    await expect(cap).toHaveValue('23')
    expect(readFile()).toMatch(/daily_cap: 55\n/)
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(c.getByRole('status').last()).toHaveText('Saved')
    expect(readFile()).toMatch(/daily_cap: 23\n/)
    handEdit(readFile().replace('daily_cap: 23\n', 'daily_cap: 17\n'))
    await stale.close()
  })

  // Another writer changes the card after a save is written and before the page has read the file back.
  await proof('settings page: a provider turned off by another writer right after a save is shown as a conflict; the newer edit is kept and the next save does not turn it back on unseen', async () => {
    const other = await ctx.newPage()
    await other.route('**/api/events', r => r.abort())
    await other.goto('/settings/ioc-tracker')
    const c = card(other, 'crtsh'), cap = c.getByLabel('Daily cap'), toggle = c.getByRole('switch'), status = c.getByRole('status').last()
    await expect(cap).toHaveValue('17')
    await expect(toggle).toBeChecked()
    let stage: 'put' | 'get' | 'done' = 'put'
    await other.route('**/api/ioc-tracker/providers/crtsh', async route => {
      if (stage !== 'put') return route.continue()
      const response = await route.fetch() // the save is written
      await cap.fill('23') // typed while the save is pending
      stage = 'get'
      await route.fulfill({ response })
    })
    await other.route('**/api/ioc-tracker/providers', async route => {
      if (stage !== 'get') return route.continue()
      stage = 'done'
      const off = readFile().replace(/(crtsh:\n\s+)enabled: true/, '$1enabled: false')
      expect(off).not.toBe(readFile())
      handEdit(off)
      let response = await route.fetch()
      for (let n = 0; n < 50; n++) {
        const body = await response.json() as { providers: { id: string; enabled: boolean }[] }
        if (body.providers.find(p => p.id === 'crtsh')?.enabled === false) break
        await new Promise(r => setTimeout(r, 200))
        response = await route.fetch()
      }
      await route.fulfill({ response })
    })
    await cap.fill('19')
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(status).toContainText('changed again right after. It now has: off, daily cap 19')
    await expect(cap).toHaveValue('23')
    await expect(toggle).toBeChecked()
    expect(readFile()).toMatch(/crtsh:\n\s+enabled: false\n\s+daily_cap: 19\n/)
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(status).toContainText('Not saved: the config file changed. It now has: off, daily cap 19')
    await expect(cap).toHaveValue('23')
    expect(readFile()).toMatch(/crtsh:\n\s+enabled: false\n\s+daily_cap: 19\n/)
    // Having been told twice, the user may still write the edit over it.
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(status).toHaveText('Saved')
    expect(readFile()).toMatch(/crtsh:\n\s+enabled: true\n\s+daily_cap: 23\n/)
    handEdit(readFile().replace('daily_cap: 23\n', 'daily_cap: 17\n'))
    await other.close()
  })

  // The page hears of its own save (the config event) and reads the file while the save is still pending.
  await proof('settings page: an edit typed while a save is pending is kept when the page reads the file back before the save returns', async () => {
    const other = await ctx.newPage()
    await other.goto('/settings/ioc-tracker')
    const c = card(other, 'crtsh'), cap = c.getByLabel('Daily cap'), status = c.getByRole('status').last()
    await expect(cap).toHaveValue('17')
    let armed = true, typed: () => void, read: () => void
    const afterTyping = new Promise<void>(r => { typed = r }), readBack = new Promise<void>(r => { read = r })
    await other.route('**/api/ioc-tracker/providers', async route => {
      if (!armed) return route.continue()
      await afterTyping
      const response = await route.fetch()
      const body = await response.json() as { providers: { id: string; daily_cap: number }[] }
      await route.fulfill({ response })
      if (body.providers.find(p => p.id === 'crtsh')?.daily_cap === 19) read()
    })
    await other.route('**/api/ioc-tracker/providers/crtsh', async route => {
      if (!armed) return route.continue()
      const response = await route.fetch() // the save is written
      await cap.fill('17') // typed while the save is pending: the value from before it
      typed()
      await Promise.race([readBack, new Promise((_, no) => setTimeout(() => no(new Error('no background read')), 20_000))])
      await other.waitForTimeout(1000) // let the page take the answer up
      armed = false
      await route.fulfill({ response })
    })
    await cap.fill('19')
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(status).toContainText('Saved', { timeout: 30_000 })
    await expect(cap).toHaveValue('17') // the typed value, not the one the file was read back with
    await expect(status).toContainText('Saved. What you changed after pressing Save is not saved yet.')
    expect(readFile()).toMatch(/daily_cap: 19\n/)
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(status).toHaveText('Saved')
    expect(readFile()).toMatch(/daily_cap: 17\n/)
    await other.close()
  })

  // Another writer saves what is in the card while this page's save is pending, and the page reads it before the refusal.
  await proof('settings page: a refused save is not sent again when the provider changed after Save was pressed, even if the page has already taken the change up', async () => {
    const other = await ctx.newPage()
    await other.goto('/settings/ioc-tracker')
    const c = card(other, 'crtsh'), cap = c.getByLabel('Daily cap'), toggle = c.getByRole('switch'), status = c.getByRole('status').last()
    await expect(cap).toHaveValue('17')
    await expect(toggle).toBeChecked()
    let armed = true, puts = 0
    await other.route('**/api/ioc-tracker/providers/crtsh', async route => {
      puts++
      if (!armed) return route.continue()
      armed = false
      await toggle.uncheck() // typed while the save is pending
      await cap.fill('23')
      const readBack = other.waitForResponse(async r => r.url().endsWith('/api/ioc-tracker/providers') &&
        ((await r.json()) as { providers: { id: string; enabled: boolean; daily_cap: number }[] }).providers.some(p => p.id === 'crtsh' && !p.enabled && p.daily_cap === 23), { timeout: 20_000 })
      handEdit(readFile().replace(/(crtsh:\n\s+)enabled: true(\n\s+)daily_cap: 17\n/, '$1enabled: false$2daily_cap: 23\n'))
      await readBack
      await other.waitForTimeout(1000) // let the page take the answer up
      await route.continue() // and only now does the save arrive, with the old version
    })
    await cap.fill('19')
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(status).toContainText(/saved/i, { timeout: 30_000 })
    expect(readFile()).toMatch(/crtsh:\n\s+enabled: false\n\s+daily_cap: 23\n/) // not written over
    await expect(status).toContainText('Not saved: the config file changed. It now has: off, daily cap 23')
    await expect(toggle).not.toBeChecked()
    await expect(cap).toHaveValue('23')
    expect(puts).toBe(1)
    handEdit(readFile().replace(/(crtsh:\n\s+)enabled: false(\n\s+)daily_cap: 23\n/, '$1enabled: true$2daily_cap: 17\n'))
    await other.close()
  })

  await proof('settings page: a keyed provider without a key cannot be turned on and the message says why', async () => {
    const c = card(page, 'greynoise')
    await expect(c.locator('.secret-field')).toContainText('not set')
    await c.getByRole('switch').check()
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(c.getByRole('status').last()).toContainText('api_key is not set')
    await expect(c.getByRole('button', { name: 'Test' })).toBeDisabled()
    expect(/greynoise:\n\s+enabled: true/.test(readFile())).toBe(false)
  })

  await proof('settings page: Test runs one lookup through the worker and shows the verdict and counts only', async () => {
    const c = card(page, 'crtsh')
    await c.getByRole('button', { name: 'Test' }).click()
    await expect(c.locator('[data-test-result]')).toContainText(/ok: unknown, \d+ tags, \d+ related/, { timeout: 30_000 })
    await expect(c.locator('[data-test-result]')).not.toContainText('example.com')
    await expect(c.locator('[data-usage]')).toContainText('Calls today: 1 of 17')
  })

  await proof('no key or sealed value is in the settings page or in any answer it read', async () => {
    expect(keyPattern.test(await page.content())).toBe(false)
    expect(answers.length).toBeGreaterThan(3)
    expect(answers.filter(a => keyPattern.test(a)).length).toBe(0)
  })
  await proof('zero CSP violations on the indicator and settings pages', async () => { expect(csp).toEqual([]) })
  await ctx.close()
})
