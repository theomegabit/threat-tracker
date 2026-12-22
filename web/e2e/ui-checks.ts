// Checks that have a negative twin: ui.spec.ts runs them against the real build
// and ui-neg.spec.ts against a deliberately broken one, where each must throw.
import { expect } from '@playwright/test'
import type { Page } from '@playwright/test'
import { call, centre, csrfToken, drag, fileDashboards, fileHash, fileTheme, openDashboard, renameTabByHand, retypeFirstWidgetByHand, sleep, until, versionCount } from './ui-helpers'
import type { FileTab } from './ui-helpers'

/** Two tabs with a few widgets, written through the API (the way the UI writes them). */
export async function seedDashboards(page: Page) {
  const got = await call(page, 'dashboards')
  const widget = (id: string, type: string, x: number, y: number, w: number, h: number) => ({ id, type, title: '', filters: {}, layout: { lg: { x, y, w, h }, md: { x, y, w: Math.min(w, 8), h }, sm: { x: 0, y, w: 4, h } } })
  const r = await call(page, 'dashboards', 'PUT', { base: got.body.hash, dashboards: [
    { id: 'seed', name: 'Seed', widgets: [widget('w1', 'count', 0, 0, 3, 2), widget('w2', 'timeline', 3, 0, 5, 4)] },
    { id: 'other', name: 'Other', widgets: [] },
  ] }, await csrfToken(page))
  expect(r.status).toBe(200)
  await until('seed written', () => fileDashboards().length === 2)
}

async function settledVersions(quietMs: number): Promise<number> {
  let last = versionCount(), since = Date.now()
  while (Date.now() - since < quietMs) { await sleep(500); const now = versionCount(); if (now !== last) { last = now; since = Date.now() } }
  return last
}

/** A write without the CSRF header, or with a wrong one, is refused and changes nothing. */
export async function checkCsrfRefused(page: Page) {
  const base = (await call(page, 'dashboards')).body.hash
  const before = fileHash()
  const dashboards = [{ id: 'csrf-probe', name: 'Probe', widgets: [] }]
  for (const csrf of [undefined, 'wrong-token']) {
    const a = await call(page, 'dashboards', 'PUT', { base, dashboards }, csrf)
    const b = await call(page, 'appearance', 'PUT', { base, theme: 'dark' }, csrf)
    expect([a.status, b.status]).toEqual([403, 403])
  }
  expect(fileHash()).toBe(before)
}

/** One drag, however many mouse moves, makes exactly one config version. */
export async function checkOneRowPerGesture(page: Page) {
  await openDashboard(page)
  await page.getByRole('tab', { name: 'Seed' }).click()
  await page.getByLabel('Edit layout').check()
  await expect(page.locator('.widget[data-widget="w1"]')).toBeVisible()
  await settledVersions(2500)
  const before = versionCount()
  const from = await centre(page, '.widget[data-widget="w1"] .widget-title')
  await drag(page, from, 260, 120, 40)
  const after = await settledVersions(6000)
  expect(after - before).toBe(1)
  await page.getByLabel('Edit layout').uncheck()
}

/** A hand edit of dashboards: shows in an open page, with no reload. */
export async function checkHandEditAppears(page: Page) {
  await openDashboard(page)
  await page.evaluate(() => { (window as unknown as { ttNoReload: number }).ttNoReload = 1 })
  await expect(page.getByRole('tab', { name: 'Seed' })).toBeVisible()
  renameTabByHand(0, 'Edited by hand')
  retypeFirstWidgetByHand('kev')
  await expect(page.getByRole('tab', { name: 'Edited by hand' })).toBeVisible({ timeout: 12_000 })
  await page.getByRole('tab', { name: 'Edited by hand' }).click()
  await expect(page.locator('.widget[data-widget="w1"]')).toHaveAttribute('data-type', 'kev')
  expect(await page.evaluate(() => (window as unknown as { ttNoReload?: number }).ttNoReload)).toBe(1)
}

/** The theme choice is written to appearance.theme, and survives a reload. */
export async function checkThemePersists(page: Page) {
  await openDashboard(page)
  const select = page.getByLabel('Theme', { exact: true })
  await select.selectOption('dark')
  await until('appearance.theme dark in the file', () => fileTheme() === 'dark')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await page.reload()
  await expect(page.getByLabel('Theme', { exact: true })).toHaveValue('dark')
  await select.selectOption('light')
  await until('appearance.theme light in the file', () => fileTheme() === 'light')
}

/** A save made on a stale copy is refused (409) and does not overwrite the newer file. */
export async function checkStaleBaseRefused(page: Page) {
  await openDashboard(page)
  const stale = (await call(page, 'dashboards')).body.hash as string
  renameTabByHand(0, 'Newer by hand')
  await until('hash moved', () => fileHash() !== stale)
  const after = fileHash()
  // Wait until the server itself has read the whole edited file: through a
  // macOS bind mount a rename is not always seen atomically, and a save that
  // read a half-replaced file would be refused for the wrong reason.
  await until('server sees the edit', async () => (await call(page, 'dashboards')).body.hash === after)
  const r = await call(page, 'dashboards', 'PUT', { base: stale, dashboards: [{ id: 'overwrite', name: 'Overwrite', widgets: [] }] }, await csrfToken(page))
  expect(r.status).toBe(409)
  expect(fileHash()).toBe(after)
  expect((fileDashboards() as FileTab[])[0].name).toBe('Newer by hand')
}
