// Browser proof for web search (design §8.4, §10): the item page's "Where
// people are talking" has a Web section with the count, each result's title,
// host, snippet and time, and when it was last checked; links are http(s) with
// noopener noreferrer; hostile titles and snippets are shown as text; zero CSP
// violations. Runs against the real Compose stack (scripts/websearch-e2e.sh)
// with a seeded signed-in session. Prints PASS/FAIL lines for the shell script.
import { expect, test } from '@playwright/test'
import { baseURL, signIn, watchCsp } from './ui-helpers'

const itemId = Number(process.env.TT_WEB_ITEM)
const hostile = process.env.TT_WEB_MODE === 'hostile'

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}

test('web search', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 1000 } })
  const csp = watchCsp(ctx)
  await signIn(ctx)
  const page = await ctx.newPage()
  let dialogs = 0
  page.on('dialog', d => { dialogs++; void d.dismiss() })
  await page.goto(`/items/${itemId}`)
  const web = page.locator('section[aria-labelledby="sec-talk"] .talk[data-platform="web"]')

  if (!hostile) {
    await proof('item page: the Web section has its count, the results with title, host, snippet and time, and when it was last checked', async () => {
      await expect(web).toHaveAttribute('data-count', '2', { timeout: 15_000 })
      await expect(web.locator('h4')).toContainText('Web')
      await expect(web.locator('h4')).toContainText('2 results')
      await expect(web.locator('h4')).toContainText('last checked')
      await expect(web.locator('li')).toHaveCount(2)
      const first = web.locator('li').first()
      await expect(first.locator('a')).toHaveText('Web fixture advisory #1')
      await expect(first).toContainText('news.example.test')
      await expect(first.locator('.talk-snippet')).toHaveText('First fixture snippet.')
      await expect(web.locator('li').nth(1)).toContainText('time unknown')
      await expect(web).not.toContainText('score')
    })
  } else {
    await proof('item page: hostile titles and snippets are shown as text, nothing from them runs or becomes an element', async () => {
      await expect(web.locator('li')).toHaveCount(3, { timeout: 15_000 })
      await expect(web).toContainText('<img src=x onerror=window.__pwn=1> encoded')
      await expect(web).toContainText('<b>bold')
      expect(await web.locator('img, script, b').count()).toBe(0)
      expect(await page.evaluate(() => (window as unknown as { __pwn?: number }).__pwn ?? 0)).toBe(0)
      expect(dialogs).toBe(0)
    })
  }
  await proof(`item page (${hostile ? 'hostile' : 'normal'} results): every link is http(s), opens in a new tab with rel noopener noreferrer`, async () => {
    const links = web.locator('li a')
    expect(await links.count()).toBe(hostile ? 3 : 2)
    expect(await links.evaluateAll(l => l.filter(a => !/^https?:\/\//.test(a.getAttribute('href') ?? '') || a.getAttribute('target') !== '_blank' || !/noopener/.test(a.getAttribute('rel') ?? '') || !/noreferrer/.test(a.getAttribute('rel') ?? '')).length)).toBe(0)
  })
  await proof(`zero CSP violations on the item page (${hostile ? 'hostile' : 'normal'} results)`, async () => { expect(csp).toEqual([]) })
  await ctx.close()
})
