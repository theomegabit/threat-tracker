// Helpers shared by the positive (ui.spec.ts) and negative (ui-neg.spec.ts) browser proofs.
// Nothing here prints a session token, a CSRF token or request bodies.
import { expect } from '@playwright/test'
import type { BrowserContext, Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { parse } from 'yaml'

export const baseURL = process.env.TT_UI_URL!
export const configPath = process.env.TT_UI_CONFIG!
export const session = process.env.TT_UI_SESSION!
export const shotDir = process.env.TT_UI_SHOTS || path.resolve('ui-shots')

export interface Pos { x: number; y: number; w: number; h: number }
export interface FileWidget { id: string; type: string; title?: string; filters?: Record<string, unknown>; layout?: { lg?: Pos; md?: Pos; sm?: Pos } }
export interface FileTab { id: string; name: string; widgets: FileWidget[] }

export function sql(query: string): string {
  return execFileSync('docker', ['exec', '-i', '--user', 'postgres', process.env.TT_UI_POSTGRES!, 'psql', '-X', '-q', '-w', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'threattracker', '-c', query], { encoding: 'utf8' }).trim()
}
export const versionCount = () => Number(sql('SELECT count(*) FROM tt.config_versions'))
export const auditCount = (action: string) => Number(sql(`SELECT count(*) FROM tt.audit_log WHERE action='${action}'`))

export function readFile(): string { return fs.readFileSync(configPath, 'utf8') }
export function fileHash(): string { return createHash('sha256').update(fs.readFileSync(configPath)).digest('hex') }
export function fileDashboards(): FileTab[] { return ((parse(readFile()) as { dashboards?: FileTab[] }).dashboards ?? []) }
export function fileTheme(): string | undefined { return (parse(readFile()) as { appearance?: { theme?: string } }).appearance?.theme }
/** Replace the config file as an editor would: write a temporary file beside it, then rename. */
export function handEdit(text: string) {
  const tmp = path.join(path.dirname(configPath), '.hand-edit.tmp')
  fs.writeFileSync(tmp, text, { mode: 0o644 })
  fs.renameSync(tmp, configPath)
}
/** The edits below change single lines of the file, as a person with an editor would (no re-serialising of the rest). */
export function renameTabByHand(index: number, name: string) {
  let n = -1
  handEdit(readFile().replace(/^( {4}name: ).*$/gm, (m, lead: string) => (++n === index ? `${lead}${name}` : m)))
}
export function retypeFirstWidgetByHand(type: string) { handEdit(readFile().replace(/^( +type: ).*$/m, `$1${type}`)) }
export function setThemeByHand(theme: string) { handEdit(readFile().replace(/\btheme: (light|dark|auto)\b/, `theme: ${theme}`)) }
export const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

/** until polls fn until it returns true (or throws nothing and returns truthy); fails the test on timeout. */
export async function until(label: string, fn: () => boolean | Promise<boolean>, timeoutMs = 15_000) {
  const end = Date.now() + timeoutMs
  for (;;) {
    try { if (await fn()) return } catch { /* not yet */ }
    if (Date.now() > end) throw new Error(`timed out: ${label}`)
    await sleep(150)
  }
}

export async function signIn(context: BrowserContext) {
  await context.addCookies([{ name: '__Host-tt_session', value: session, url: baseURL }])
}

/** csp installs the violation collector on a context: every securitypolicyviolation event and every console message that names the CSP. */
export function watchCsp(context: BrowserContext): string[] {
  const seen: string[] = []
  void context.exposeFunction('ttCsp', (text: string) => { seen.push(text) })
  void context.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', e => { (window as unknown as { ttCsp: (t: string) => void }).ttCsp(`${e.violatedDirective} ${e.blockedURI}`) })
  })
  context.on('page', page => {
    page.on('console', m => { const t = m.text(); if (/content security policy|violates the following/i.test(t)) seen.push(`console: ${t.slice(0, 160)}`) })
    page.on('pageerror', err => { if (/content security policy/i.test(String(err))) seen.push(`pageerror: ${String(err).slice(0, 160)}`) })
  })
  return seen
}

export async function call(page: Page, p: string, method = 'GET', body?: unknown, csrf?: string, raw?: string) {
  return page.evaluate(async ({ p, method, body, csrf, raw }) => {
    const response = await fetch(`/api/${p}`, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', ...(csrf === undefined ? {} : { 'X-TT-CSRF': csrf }) }, ...(raw !== undefined ? { body: raw } : body === undefined ? {} : { body: JSON.stringify(body) }) })
    let parsed: unknown = null
    try { parsed = await response.json() } catch { /* no body */ }
    return { status: response.status, body: parsed as Record<string, unknown> }
  }, { p, method, body, csrf, raw })
}
export async function csrfToken(page: Page): Promise<string> { return (await call(page, 'session')).body.csrf as string }

// ── Grid geometry, read from the page (independent of the app's own state) ──
const COLS = 12, MARGIN = 12, ROW = 40
export async function gridPositions(page: Page): Promise<Record<string, Pos>> {
  return page.evaluate(({ COLS, MARGIN, ROW }) => {
    const grid = document.querySelector('.react-grid-layout') as HTMLElement
    const g = grid.getBoundingClientRect()
    const colW = (g.width - MARGIN * (COLS - 1)) / COLS
    const out: Record<string, Pos> = {}
    for (const el of document.querySelectorAll<HTMLElement>('.widget[data-widget]')) {
      const r = el.getBoundingClientRect()
      out[el.dataset.widget!] = { x: Math.round((r.left - g.left) / (colW + MARGIN)), y: Math.round((r.top - g.top) / (ROW + MARGIN)), w: Math.round((r.width + MARGIN) / (colW + MARGIN)), h: Math.round((r.height + MARGIN) / (ROW + MARGIN)) }
    }
    return out
  }, { COLS, MARGIN, ROW })
}
/** settled returns the grid once two reads 400 ms apart agree (the grid animates). */
export async function settledGrid(page: Page): Promise<Record<string, Pos>> {
  let prev = JSON.stringify(await gridPositions(page))
  for (let i = 0; i < 20; i++) {
    await sleep(400)
    const cur = JSON.stringify(await gridPositions(page))
    if (cur === prev) return JSON.parse(cur)
    prev = cur
  }
  throw new Error('grid never settled')
}
export function fileLg(tab: FileTab): Record<string, Pos> {
  return Object.fromEntries(tab.widgets.map(w => [w.id, w.layout!.lg!]))
}

export async function drag(page: Page, from: { x: number; y: number }, dx: number, dy: number, steps = 25) {
  await page.mouse.move(from.x, from.y)
  await page.mouse.down()
  for (let i = 1; i <= steps; i++) await page.mouse.move(from.x + (dx * i) / steps, from.y + (dy * i) / steps)
  await page.mouse.up()
}
export async function centre(page: Page, selector: string) {
  const box = await page.locator(selector).boundingBox()
  if (!box) throw new Error(`no box for ${selector}`)
  return { x: box.x + box.width / 2, y: box.y + box.height / 2, box }
}
export async function openDashboard(page: Page) {
  await page.goto('/')
  await expect(page.getByRole('navigation', { name: 'Main views' })).toBeVisible()
}
export const tabNames = (page: Page) => page.getByRole('tab').allTextContents()
