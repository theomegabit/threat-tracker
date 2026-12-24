// Helpers and the checks that have a negative twin: ioc-view.spec.ts runs them
// against the real build and ioc-view-neg.spec.ts against a deliberately broken
// front end, where each must throw. Every check sets up its own state.
import { expect } from '@playwright/test'
import type { Page } from '@playwright/test'
import { call, csrfToken, sql, until } from './ui-helpers'

export const ctl = process.env.TT_IOC_CTL!
export async function fixture(path: string, params: Record<string, string> = {}): Promise<string> {
  const r = await fetch(`${ctl}/ctl/${path}?${new URLSearchParams(params)}`)
  expect(r.status).toBe(200)
  return r.text()
}
export const answer = (q: string, body: unknown) => fixture('ioc-set', { q, body: JSON.stringify(body) })
export const feedAdd = (title: string, text: string) => fixture('ioc-feed-add', { title, text })

export const idOf = (value: string) => Number(sql(`SELECT id FROM tt.tracked_iocs WHERE value_norm = '${value}'`))
export const shareOf = (value: string) => sql(`SELECT share FROM tt.tracked_iocs WHERE value_norm = '${value}'`)
export const trackedCount = () => Number(sql('SELECT count(*) FROM tt.tracked_iocs'))
export const drop = (value: string) => sql(`DELETE FROM tt.tracked_iocs WHERE value_norm = '${value}'`)

/** A signed-in API call from the page, with the CSRF token. */
export async function post(page: Page, path: string, body: unknown, method = 'POST') {
  const r = await call(page, path, method, body, await csrfToken(page))
  expect([200, 201], `${method} ${path}`).toContain(r.status)
  return r.body
}
export async function seed(page: Page, value: string, share = false) {
  if (!page.url().startsWith('http')) await page.goto('/')
  await post(page, 'ioc-tracker/iocs', { value, share })
}

export const detail = (page: Page) => page.getByRole('article', { name: 'Indicator detail' })
export const listTable = (page: Page) => page.getByRole('table', { name: 'Tracked indicators' })
export async function openList(page: Page) {
  await page.goto('/ioc-tracker')
  await expect(page.getByRole('heading', { name: 'IOC Tracker', level: 2 })).toBeVisible()
}
export async function openDetail(page: Page, id: number) {
  await page.goto(`/ioc-tracker/${id}`)
  await expect(detail(page)).toHaveAttribute('data-ioc', String(id))
}

/** The only links the view may offer: our own item and tracker pages, and the provider's report. */
const ALLOWED = /^(\/items\/\d+|\/ioc-tracker\/\d+|https:\/\/mock\.test\/ioc\/.+)$/
/** No indicator is a link: every anchor under root goes to an allowed place and none reads as an indicator. */
export async function expectNoIndicatorLinks(page: Page, root: string, values: string[]) {
  const links = await page.locator(`${root} a, ${root} area`).evaluateAll(as => as.map(a => ({ href: a.getAttribute('href') ?? '', text: a.textContent ?? '' })))
  const plain = (s: string) => s.replaceAll('[.]', '.').replaceAll('[@]', '@').replaceAll('[:]', ':').replaceAll('hxxp', 'http').toLowerCase()
  expect(links.filter(l => !ALLOWED.test(l.href)).map(l => l.href)).toEqual([])
  expect(links.filter(l => values.some(v => plain(l.text).includes(v.toLowerCase())))).toEqual([])
}

export async function checkNoIndicatorLinks(page: Page) {
  await seed(page, 'linkcheck-host.net')
  await openList(page)
  await expect(listTable(page)).toContainText('linkcheck-host[.]net')
  await expectNoIndicatorLinks(page, 'main', ['linkcheck-host.net'])
}

/** The share toggle is off before anything is saved: single, bulk preview and import. */
export async function checkShareDefaultOff(page: Page) {
  await openList(page)
  const bulk = page.getByRole('region', { name: 'Bulk paste' })
  await bulk.getByLabel('Text to read indicators from').fill('share-default-host[.]net')
  await bulk.getByRole('button', { name: 'Preview' }).click()
  await expect(bulk.locator('[data-preview]')).toBeVisible()
  const boxes = page.getByRole('checkbox', { name: 'Share with lookup providers' })
  await expect(boxes).toHaveCount(3)
  for (const box of await boxes.all()) await expect(box).not.toBeChecked()
}

/** Track on an item's indicator saves it with the default share (off). */
export async function checkTrackKeepsShareOff(page: Page, itemId: number, value: string) {
  drop(value)
  await page.goto(`/items/${itemId}`)
  await page.locator('button#ioc-line').click()
  await page.getByRole('button', { name: `Track ${value.replaceAll('.', '[.]')}`, exact: true }).click()
  await until('the indicator is tracked', () => idOf(value) > 0)
  expect(shareOf(value)).toBe('f')
}

/** Delete asks first, in the page, and Cancel keeps the indicator. */
export async function checkDeleteConfirms(page: Page) {
  await seed(page, 'delete-me-host.net')
  const id = idOf('delete-me-host.net')
  await openDetail(page, id)
  await detail(page).getByRole('button', { name: 'Delete', exact: true }).click()
  await expect(page.getByRole('alertdialog', { name: 'Delete indicator' })).toBeVisible({ timeout: 5_000 })
  await page.getByRole('button', { name: 'Cancel' }).click()
  expect(idOf('delete-me-host.net')).toBe(id)
  await detail(page).getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete for good' }).click()
  await expect(page).toHaveURL(/\/ioc-tracker$/)
  await until('the indicator is deleted', () => idOf('delete-me-host.net') === 0)
}

const lookups = (id: number) => Number(sql(`SELECT count(*) FROM tt.ioc_lookups WHERE tracked_ioc_id = ${id} AND error IS NULL`))

/** A re-check with a different answer shows in the history, highlighted, and as a changed badge. */
export async function checkHistoryHighlights(page: Page, value: string) {
  drop(value)
  await answer(value, { verdict: 'benign', score: 1, tags: ['first'], related: [] })
  await seed(page, value, true)
  const id = idOf(value)
  await until('the first lookup', () => lookups(id) === 1, 60_000)
  await openDetail(page, id)
  await expect(detail(page).locator('[data-changed][title]')).toHaveCount(0)
  await answer(value, { verdict: 'malicious', score: 85, tags: ['first', 'botnet'], related: ['changed-related.net'] })
  await detail(page).getByRole('button', { name: 'Re-check now' }).click()
  const history = detail(page).getByRole('region', { name: 'History' })
  await expect(history.locator('li[data-lookup]')).toHaveCount(2, { timeout: 45_000 })
  const newest = history.locator('li[data-lookup]').first()
  await expect(newest).toHaveAttribute('data-changed', 'true', { timeout: 5_000 })
  await expect(newest).toContainText('verdict benign → malicious')
  await expect(newest).toContainText('score 1 → 85')
  await expect(newest).toContainText('tag added: botnet')
  await expect(newest).toContainText('related added: changed-related[.]net')
  await expect(history.locator('li[data-lookup]').last()).toHaveAttribute('data-changed', 'false')
  await expect(detail(page).locator('h2 [data-changed]')).toHaveText('changed')
}
