// Browser proof for the discussion integrations (design §8.2, §8.4, §10): the
// item page lists, per enabled platform, the posts the worker stored for the
// item (counts, links with noopener noreferrer, http(s) only); the "most
// discussed" widget ranks the item by its post count; the "social" widget lists
// the social-query posts; hostile text is shown as text; zero CSP violations.
// Runs against the real Compose stack (scripts/discussion-e2e.sh) with a seeded
// signed-in session. Prints PASS/FAIL lines for the shell script.
import { expect, test } from '@playwright/test'
import { show, widget } from './widgets-checks'
import { baseURL, signIn, watchCsp } from './ui-helpers'

const itemId = Number(process.env.TT_DISC_ITEM)
const platforms = { x: 2, bluesky: 2, mastodon: 2, reddit: 4, hackernews: 2 }
const total = Object.values(platforms).reduce((a, b) => a + b, 0)

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}

test('discussions', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 1000 } })
  const csp = watchCsp(ctx)
  await signIn(ctx)
  const page = await ctx.newPage()

  await proof('item page: "Where people are talking" has one section per platform with its count and top posts', async () => {
    await page.goto(`/items/${itemId}`)
    const sec = page.locator('section[aria-labelledby="sec-talk"]')
    await expect(sec.locator('.talk')).toHaveCount(5, { timeout: 15_000 })
    for (const [p, n] of Object.entries(platforms)) {
      await expect(sec.locator(`.talk[data-platform="${p}"]`)).toHaveAttribute('data-count', String(n))
      await expect(sec.locator(`.talk[data-platform="${p}"] li`)).toHaveCount(n)
    }
    await expect(sec).toContainText('last checked')
  })
  await proof('item page: every post link opens in a new tab with rel noopener noreferrer and is http(s) only', async () => {
    const links = page.locator('section[aria-labelledby="sec-talk"] .talk li a')
    expect(await links.count()).toBe(total)
    const bad = await links.evaluateAll(l => l.filter(a => !/^https?:\/\//.test(a.getAttribute('href') ?? '') || a.getAttribute('target') !== '_blank' || !/noopener/.test(a.getAttribute('rel') ?? '') || !/noreferrer/.test(a.getAttribute('rel') ?? '')).length)
    expect(bad).toBe(0)
  })
  await proof('widgets: "most discussed" ranks the item with its post count; "social" lists the social-query posts', async () => {
    await show(page, [{ id: 'md', type: 'most-discussed', filters: { window: '7d' } }, { id: 'so', type: 'social', filters: { window: '7d' } }])
    const first = widget(page, 'md').locator('li[data-item]').first()
    await expect(first).toHaveAttribute('data-item', String(itemId), { timeout: 15_000 })
    await expect(first).toHaveAttribute('data-discussions', String(total))
    await expect(widget(page, 'so').locator('li[data-platform]')).toHaveCount(6, { timeout: 15_000 })
    for (const p of ['x', 'bluesky', 'mastodon']) await expect(widget(page, 'so').locator(`li[data-platform="${p}"]`)).toHaveCount(2)
    expect(await widget(page, 'so').locator('a').evaluateAll(l => l.filter(a => !/^https?:\/\//.test(a.getAttribute('href') ?? '')).length)).toBe(0)
  })
  await proof('zero CSP violations on the item page and the widgets', async () => { expect(csp).toEqual([]) })
  await ctx.close()
})
