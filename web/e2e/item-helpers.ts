// Helpers for the item detail proofs (item.spec.ts, item-neg.spec.ts, item-checks.ts).
// Nothing here prints a session token, a CSRF token or request bodies.
import type { BrowserContext, Page } from '@playwright/test'
import { baseURL, sql } from './ui-helpers'

export { baseURL, call, csrfToken, signIn, sql, until, watchCsp } from './ui-helpers'
export const session2 = process.env.TT_ITEM_SESSION2!
export const outDir = process.env.TT_ITEM_OUT!

/** The fixture items by title (scripts/item-e2e.sh). */
export const T = {
  M: 'Acme Gateway zero-day exploited by APT-E2E',
  B: 'Acme Gateway advisory repeats the same CVE',
  E: 'Acme gateway under attack cluster mate',
  F: 'APT-E2E campaign roundup',
  C: 'Plain post with no indicators',
  D: 'Big IOC dump',
  J: 'Hostile link item',
  N: 'Item without a link',
}
export const idOf = (title: string) => Number(sql(`SELECT id FROM tt.items WHERE title = '${title}'`))
export const iocCount = (id: number) => Number(sql(`SELECT count(*) FROM tt.item_iocs WHERE item_id = ${id}`))
/** The collapsed IOC line of M, in the fixed order of design §6.2. */
export const M_LINE = 'IOCs: 3 IPs · 2 domains · 1 URL · 2 hashes · 3 file names · 1 file path · 1 registry key · 1 email · 1 wallet · 1 ASN · 1 location'
export const B_LINE = 'IOCs: 1 IP · 2 domains'

export async function signInAs(context: BrowserContext, value: string) {
  await context.addCookies([{ name: '__Host-tt_session', value, url: baseURL }])
}

/** A GET of any /api path from the page, as text, with the headers the proofs read. */
export async function fetchText(page: Page, path: string) {
  return page.evaluate(async p => {
    const r = await fetch(`/api/${p}`, { credentials: 'same-origin' })
    return { status: r.status, type: r.headers.get('content-type') ?? '', disposition: r.headers.get('content-disposition') ?? '', text: await r.text() }
  }, path)
}
