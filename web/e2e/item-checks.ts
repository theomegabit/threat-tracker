// Checks that have a negative twin: item.spec.ts runs them against the real build
// and item-neg.spec.ts against a deliberately broken one, where each must throw.
import { expect } from '@playwright/test'
import type { Page } from '@playwright/test'
import { B_LINE, M_LINE, T, call, csrfToken, fetchText, idOf, iocCount, sql } from './item-helpers'

export const article = (page: Page) => page.getByRole('article', { name: 'Item detail' })
export async function openPage(page: Page, id: number) {
  await page.goto(`/items/${id}`)
  await expect(page.getByRole('region', { name: 'Item page' })).toBeVisible()
  await expect(article(page)).toHaveAttribute('data-item', String(id))
}
const line = async (page: Page) => ((await page.locator('#ioc-line').innerText()).trim())
async function expand(page: Page) {
  const button = page.locator('button#ioc-line')
  if ((await button.getAttribute('aria-expanded')) !== 'true') await button.click()
  await expect(page.locator('#ioc-panel')).toBeVisible()
}

/** The collapsed line is in the fixed order, shows singular and plural, and hides zero counts. */
export async function checkCollapsedLines(page: Page) {
  await openPage(page, idOf(T.M))
  expect(await line(page)).toBe(M_LINE)
  await openPage(page, idOf(T.B))
  expect(await line(page)).toBe(B_LINE)
  await openPage(page, idOf(T.C))
  expect(await line(page)).toBe('IOCs: none')
}

/** The numbers of the collapsed line equal the lengths of the expanded lists and the rows in the database. */
export async function checkCountsMatchLists(page: Page) {
  for (const [title, capped] of [[T.M, false], [T.B, false], [T.D, true]] as const) {
    const id = idOf(title)
    await openPage(page, id)
    const counts = (await line(page)).replace('IOCs: ', '').split(' · ').map(p => Number(p.split(' ')[0]))
    await expand(page)
    const listed = await page.locator('.ioc-group').evaluateAll(els => els.map(e => e.querySelectorAll('li.ioc').length))
    const headers = await page.locator('.ioc-group h4').evaluateAll(els => els.map(e => Number((e.textContent ?? '').split(' ')[0])))
    expect(headers).toEqual(counts)
    expect(listed).toEqual(capped ? [100] : counts)
    expect(counts.reduce((a, b) => a + b, 0)).toBe(iocCount(id))
  }
}

/** No indicator is a link: not in the expanded lists, and no anchor of the whole item points anywhere but the source. */
export async function checkNoIocLinks(page: Page) {
  await openPage(page, idOf(T.M))
  await expand(page)
  const anchors = await article(page).locator('a').evaluateAll(as => as.map(a => a.getAttribute('href') ?? ''))
  expect(anchors).toEqual(['https://news.example/post-main'])
  expect(await page.locator('.ioc-panel a').count()).toBe(0)
  const tags = await page.locator('.ioc-value').evaluateAll(els => [...new Set(els.map(e => e.tagName))])
  expect(tags).toEqual(['CODE'])
}

/** The title link opens a new tab without leaking the opener or the referrer, and shows the domain. */
export async function checkTitleLink(page: Page) {
  await openPage(page, idOf(T.M))
  const a = article(page).locator('.item-title a')
  expect(await a.getAttribute('target')).toBe('_blank')
  expect(((await a.getAttribute('rel')) ?? '').split(' ').sort()).toEqual(['noopener', 'noreferrer'])
  await expect(article(page).locator('.item-title .domain')).toHaveText('(news.example)')
}

/** The LLM marker is on an LLM summary and nowhere else. */
export async function checkLlmMarker(page: Page) {
  await openPage(page, idOf(T.M))
  await expect(article(page).locator('[data-llm]')).toHaveCount(1)
  await expect(article(page).locator('[data-llm]')).toContainText('LLM-made')
  for (const title of [T.B, T.C, T.N]) {
    await openPage(page, idOf(title))
    await expect(article(page).locator('[data-llm]')).toHaveCount(0)
  }
}

const resetMarks = (id: number) => sql(`DELETE FROM tt.item_marks WHERE item_id = ${id} AND user_id IN (SELECT id FROM tt.users WHERE username = 'e2e')`)
const marksOf = (id: number) => sql(`SELECT u.username || ':' || m.read || ':' || m.hidden FROM tt.item_marks m JOIN tt.users u ON u.id = m.user_id WHERE m.item_id = ${id} ORDER BY 1`)

/** A marks write with no CSRF token, or a wrong one, is refused and changes nothing. */
export async function checkCsrfRefused(page: Page) {
  await page.goto('/')
  await csrfToken(page)
  const id = idOf(T.B)
  resetMarks(id)
  const none = await call(page, `items/${id}/marks`, 'PUT', { read: true })
  const wrong = await call(page, `items/${id}/marks`, 'PUT', { read: true }, 'wrong-token')
  const status = [none.status, wrong.status]
  const rows = marksOf(id)
  resetMarks(id)
  expect(status).toEqual([403, 403])
  expect(rows).toBe('')
}

/** A mark is written for the signed-in user only: another user's marks, and their absence, are untouched. */
export async function checkMarksPerUser(page: Page) {
  await page.goto('/')
  const csrf = await csrfToken(page)
  const id = idOf(T.E) // e2e-other hid it before the run (the fixture)
  resetMarks(id)
  const r = await call(page, `items/${id}/marks`, 'PUT', { read: true }, csrf)
  const rows = marksOf(id)
  resetMarks(id)
  expect(r.status).toBe(200)
  expect(rows).toBe('e2e-other:false:true\ne2e:true:false')
}

/** A mark persists, is what the next read says, and a hidden item is left out of /api/items (and only for the user who hid it). */
export async function checkMarksPersist(page: Page) {
  await page.goto('/')
  const csrf = await csrfToken(page)
  const id = idOf(T.B)
  resetMarks(id)
  const listed = async () => ((await call(page, 'items?mode=none&since=7d&limit=200')).body.groups as { items: { id: number }[] }[]).flatMap(g => g.items.map(i => i.id)).includes(id)
  const before = await listed()
  const put = await call(page, `items/${id}/marks`, 'PUT', { hidden: true }, csrf)
  const again = (await call(page, `items/${id}`)).body.marks
  const rows = marksOf(id)
  const hiddenNow = await listed()
  await call(page, `items/${id}/marks`, 'PUT', { hidden: false }, csrf)
  const back = await listed()
  resetMarks(id)
  expect(put.status).toBe(200)
  expect(again).toEqual({ read: false, hidden: true })
  expect(rows).toBe('e2e:false:true')
  expect([before, hiddenNow, back]).toEqual([true, false, true])
}

/** The STIX patterns carry the raw (refanged) values, never the defanged ones. */
export async function checkStixRaw(page: Page) {
  await page.goto('/')
  const r = await fetchText(page, `items/${idOf(T.M)}/iocs.stix.json`)
  expect(r.status).toBe(200)
  const patterns = (JSON.parse(r.text).objects as { type: string; pattern?: string }[]).filter(o => o.type === 'indicator').map(o => o.pattern!)
  expect(patterns).toContain("[ipv4-addr:value = '185.220.101.5']")
  expect(patterns).toContain("[url:value = 'http://evil-c2.example.com/payload.bin']")
  expect(patterns.filter(p => /\[\.\]|hxxp/.test(p))).toEqual([])
}
