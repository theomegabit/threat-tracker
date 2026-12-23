// Browser proof for the integration framework (design §8.5, §10): one card per
// integration with its cost badge, pricing link and checked date; the toggle
// reveals the fields; Save writes the config file and survives a reload; a hand
// edit shows on the open page; Test is run by the worker (a mock provider
// reached through the egress proxy) and shows ok or a category, never the
// server's words; the web-search provider selector shows only that provider's
// fields and keeps the others' saved references; secret fields show only
// "set" / "not set"; zero CSP violations. Runs against the real Compose stack
// with a seeded signed-in session. Prints PASS/FAIL lines for the shell script;
// never a token or a request body.
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { parse } from 'yaml'
import { baseURL, call, handEdit, readFile, signIn, sleep, sql, until, watchCsp } from './ui-helpers'

const ctl = process.env.TT_INT_CTL!
const log = async () => (await (await fetch(`${ctl}/ctl/log`)).text()).split('\n').filter(Boolean)
const testHits = async () => (await log()).filter(l => l.split(' ')[2] === '1').length
const mode = async (v: string) => { await fetch(`${ctl}/ctl/mode?v=${v}`) }
interface Section { enabled?: boolean; endpoint?: string; daily_cap?: number; provider?: string; brave?: { api_key?: string } }
const integrations = () => (parse(readFile()) as { integrations: Record<string, Section> }).integrations

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}
const card = (page: Page, id: string) => page.locator(`article[data-integration="${id}"]`)
const toggle = (page: Page, id: string) => card(page, id).getByRole('switch')
async function openPage(page: Page) {
  await page.goto('/')
  await page.getByRole('navigation', { name: 'Main views' }).getByRole('button', { name: 'Integrations' }).click()
  await expect(page.getByRole('heading', { name: 'Integrations', level: 2 })).toBeVisible()
  await expect(card(page, 'mock')).toBeVisible()
}

test('integrations', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 1000 } })
  const csp = watchCsp(ctx)
  await signIn(ctx)
  const page = await ctx.newPage()
  await openPage(page)

  await proof('the page lists every integration with its cost badge, pricing link and checked date', async () => {
    const want: Record<string, string> = { x: 'Paid', bluesky: 'Free', mastodon: 'Free', reddit: 'Free with limits', hackernews: 'Free', websearch: 'Paid', geolite2: 'Free with limits', nvd: 'Free with limits', github: 'Free with limits', mock: 'Free' }
    for (const [id, badge] of Object.entries(want)) {
      const c = card(page, id)
      await expect(c.locator('.badge')).toHaveText(new RegExp(`^${badge}`))
      await expect(c.getByRole('link', { name: 'Pricing' })).toHaveAttribute('href', /^https:\/\//)
      await expect(c).toContainText('checked 2026-12-06')
    }
    await expect(card(page, 'x')).toContainText('$0.005 per post read')
    await expect(card(page, 'reddit')).toContainText('⚠️')
  })

  await proof('toggling an integration reveals its fields, the schedule inputs and the Test button; toggling off hides them', async () => {
    const c = card(page, 'mock')
    await expect(c.getByRole('group', { name: /settings/ })).toHaveCount(0)
    await toggle(page, 'mock').check()
    const body = c.getByRole('group', { name: /settings/ })
    await expect(body.getByLabel(/Endpoint/)).toBeVisible()
    await expect(body.getByLabel('Run every')).toBeVisible()
    await expect(body.getByLabel('Daily call cap')).toBeVisible()
    await expect(body.getByLabel('Lookback')).toBeVisible()
    await expect(c.getByRole('button', { name: 'Test' })).toBeVisible()
    await toggle(page, 'mock').uncheck()
    await expect(c.getByRole('group', { name: /settings/ })).toHaveCount(0)
  })

  await proof('Save writes the config file and the values survive a reload', async () => {
    const c = card(page, 'mock')
    await toggle(page, 'mock').check()
    await c.getByLabel(/Endpoint/).fill('http://mock.test/lookup')
    await c.getByLabel('Daily call cap').fill('4')
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(c.getByRole('status')).toHaveText(/Saved/)
    const s = integrations().mock
    expect(s.enabled).toBe(true)
    expect(s.endpoint).toBe('http://mock.test/lookup')
    expect(s.daily_cap).toBe(4)
    await openPage(page)
    await expect(toggle(page, 'mock')).toBeChecked()
    await expect(card(page, 'mock').getByLabel(/Endpoint/)).toHaveValue('http://mock.test/lookup')
    await expect(card(page, 'mock').getByLabel('Daily call cap')).toHaveValue('4')
  })

  await proof('a hand edit of the file shows on the open page without a reload', async () => {
    handEdit(readFile().replace(/daily_cap: 4\b/, 'daily_cap: 7'))
    await expect(card(page, 'mock').getByLabel('Daily call cap')).toHaveValue('7', { timeout: 20_000 })
    await until('the file keeps the hand edit', () => integrations().mock.daily_cap === 7)
  })

  await proof('unsaved edits are not saved over a hand edit made meanwhile: the save is refused (409) and the file keeps the hand edit', async () => {
    const c = card(page, 'mock')
    const before = (await call(page, 'integrations')).body.hash
    await c.getByLabel('Daily call cap').fill('9')
    handEdit(readFile().replace(/daily_cap: 7\b/, 'daily_cap: 8'))
    await until('the server has the hand edit', async () => (await call(page, 'integrations')).body.hash !== before)
    await sleep(3000) // the open page reads the new file (config notice) while keeping the unsaved 9
    await expect(c.getByLabel('Daily call cap')).toHaveValue('9')
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(c.getByRole('status')).not.toHaveText(/Saved/)
    expect(integrations().mock.daily_cap).toBe(8)
    handEdit(readFile().replace(/daily_cap: 8\b/, 'daily_cap: 7'))
    await expect(c.getByLabel('Daily call cap')).toHaveValue('7', { timeout: 20_000 })
  })

  await proof('Test is run by the worker: the mock provider is called once and the card says Passed', async () => {
    await mode('normal')
    const before = await testHits()
    await card(page, 'mock').getByRole('button', { name: 'Test' }).click()
    await expect(card(page, 'mock').locator('[data-test-result]')).toContainText('Passed', { timeout: 30_000 })
    expect(await testHits()).toBe(before + 1)
  })

  await proof('a failing provider shows a category, never the server\'s words', async () => {
    for (const [m, want] of [['status', 'Failed (http_status: HTTP 500)'], ['garbage', 'Failed (error)']] as const) {
      await mode(m)
      await sleep(6000) // the per-integration test limit
      const prev = await card(page, 'mock').locator('[data-test-result]').innerText()
      await card(page, 'mock').getByRole('button', { name: 'Test' }).click()
      await expect(card(page, 'mock').locator('[data-test-result]')).toContainText(want, { timeout: 30_000 })
      expect(await card(page, 'mock').locator('[data-test-result]').innerText()).not.toBe(prev)
      expect(await page.locator('body').innerText()).not.toContain('SERVER-SAID-THIS')
    }
    await mode('normal')
  })

  await proof('web search: only the chosen provider\'s fields show, and switching keeps the other provider\'s saved reference', async () => {
    const c = card(page, 'websearch')
    await toggle(page, 'websearch').check()
    await expect(c.getByText('Brave API key (required)')).toBeVisible()
    await expect(c.getByText('Tavily API key')).toHaveCount(0)
    await c.getByLabel('Provider').selectOption('tavily')
    await expect(c.getByText('Tavily API key (required)')).toBeVisible()
    await expect(c.getByLabel('Search depth')).toBeVisible()
    await expect(c.getByText('Brave API key')).toHaveCount(0)
    await expect(c.locator('.badge')).toHaveText(/^Free with limits, then Paid/)
    // Turning it on needs the Tavily key, which is not set: refused, naming the field.
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(c.getByRole('status')).toContainText('Tavily API key')
    expect(integrations().websearch.enabled).toBe(false)
    // Switching the provider alone is saved; the Brave reference stays in the file.
    await toggle(page, 'websearch').uncheck()
    await c.getByRole('button', { name: 'Save' }).click()
    await expect(c.getByRole('status')).toHaveText(/Saved/)
    expect(integrations().websearch.provider).toBe('tavily')
    expect(integrations().websearch.brave?.api_key).toBe('file:///run/secrets/int_brave_key')
  })

  await proof('secret fields show only "set" or "not set", never a value or reference', async () => {
    await toggle(page, 'x').check()
    await expect(card(page, 'x').locator('[data-secret-path="integrations.x.bearer_token"]')).toContainText('not set')
    await toggle(page, 'nvd').check()
    await expect(card(page, 'nvd').locator('[data-secret-path="integrations.nvd.api_key"]')).toContainText(/\bset\b/)
    const text = await page.locator('body').innerText()
    expect(text).not.toContain('int_nvd_key')
    expect(text).not.toContain('int_brave_key')
    expect(text).not.toContain('file://')
  })

  // How a pasted key is stored depends on secrets.provider (design §4.7), which
  // web reads only at start (this suite runs with "file"). To drive the other
  // flows, only the page's own GET /api/integrations answer is rewritten to name
  // another provider; every write still goes to the real server, so the seal
  // endpoint, the config file and the API are the real ones.
  const asProvider = async (v: string | null) => {
    // ignoreErrors: a request still being rewritten when the route is removed
    // (or the page navigates away) must not fail the test from the handler.
    await page.unrouteAll({ behavior: 'ignoreErrors' })
    if (v !== null) {
      await page.route('**/api/integrations', async route => {
        try {
          if (route.request().method() !== 'GET') return await route.continue()
          const response = await route.fetch()
          const body = await response.json() as Record<string, unknown>
          body.secrets_provider = v
          await route.fulfill({ response, json: body })
        } catch {
          await route.continue().catch(() => undefined) // the request went away (navigation); nothing to rewrite
        }
      })
    }
    // A navigation can be aborted by one still in flight from the step before
    // (net::ERR_ABORTED); that is the browser, not the page, so it is retried once.
    try {
      await openPage(page)
    } catch (e) {
      if (!String(e).includes('ERR_ABORTED')) throw e
      await sleep(500)
      await openPage(page)
    }
    await toggle(page, 'x').check()
    return card(page, 'x').locator('[data-secret-path="integrations.x.bearer_token"]')
  }
  const plainKey = 'e2e-plain-key-must-never-appear-0f3c'
  await proof('a key pasted into a secret field is sealed into the config file (even with no x: block yet); the plain key appears nowhere and the API reports only the kind', async () => {
    expect(integrations().x).toBeUndefined()
    const field = await asProvider('sealed')
    await field.getByRole('button', { name: 'Set' }).click()
    await field.getByLabel(/key to encrypt into the config file/).fill(plainKey)
    await field.getByRole('button', { name: 'Encrypt and save' }).click()
    await expect(field).toContainText('set (encrypted in the config file)')
    await expect(field.getByLabel(/key to encrypt into the config file/)).toHaveCount(0)
    const stored = (integrations().x as Record<string, unknown>).bearer_token as string
    expect(stored.startsWith('sealed:v1:')).toBe(true)
    expect(readFile()).not.toContain(plainKey)
    const answer = (await call(page, 'integrations')).body
    expect(JSON.stringify(answer)).not.toContain(plainKey)
    expect(JSON.stringify(answer)).not.toContain('sealed:v1:')
    const x = (answer.integrations as { id: string; fields: { name: string; secret?: { set: boolean; kind?: string } }[] }[]).find(i => i.id === 'x')!
    expect(x.fields.find(f => f.name === 'bearer_token')!.secret).toEqual({ set: true, kind: 'sealed' })
    expect(await page.locator('body').innerText()).not.toContain(plainKey)
  })
  await proof('without a fresh re-authentication the key is refused, the file is unchanged and the page says to re-authenticate', async () => {
    const before = (integrations().x as Record<string, unknown>).bearer_token
    sql(`UPDATE tt.sessions SET reauth_at = now() - interval '1 hour' WHERE id_hash = sha256(convert_to('${process.env.TT_UI_SESSION}', 'UTF8'))`)
    const field = await asProvider('sealed')
    await field.getByRole('button', { name: 'Replace' }).click()
    await field.getByLabel(/key to encrypt into the config file/).fill('another-key')
    await field.getByRole('button', { name: 'Encrypt and save' }).click()
    await expect(field.getByRole('status')).toContainText('Re-authenticate in Account settings first')
    expect((integrations().x as Record<string, unknown>).bearer_token).toBe(before)
    sql(`UPDATE tt.sessions SET reauth_at = now() WHERE id_hash = sha256(convert_to('${process.env.TT_UI_SESSION}', 'UTF8'))`)
  })
  await proof('the Keychain flow asks the server for the command (refused here: the server\'s provider is file) and offers sealing instead; the file provider offers no input', async () => {
    const field = await asProvider('keychain')
    await field.getByRole('button', { name: 'Replace' }).click()
    await expect(field.getByLabel(/key to encrypt into the config file/)).toHaveCount(1)
    await field.getByRole('button', { name: 'Show the Keychain command' }).click()
    await expect(field.getByRole('status')).toContainText('not keychain')
    const plain = await asProvider(null)
    await expect(plain.getByRole('button')).toHaveCount(0)
    await expect(plain).toContainText('set (encrypted in the config file)')
  })

  await proof('zero CSP violations across the integrations page', async () => {
    await openPage(page)
    await toggle(page, 'mock').uncheck()
    await toggle(page, 'mock').check()
    expect(csp).toEqual([])
  })
})
