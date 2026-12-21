// Negative proofs: against a build with one deliberate fault (TT_UI_NEG names it),
// the matching check from ui-checks.ts must FAIL. "LEAK <label>" is printed when
// it does, i.e. when the broken build did the forbidden thing and the check saw it.
import { test } from '@playwright/test'
import { checkCsrfRefused, checkHandEditAppears, checkOneRowPerGesture, checkStaleBaseRefused, checkThemePersists, seedDashboards } from './ui-checks'
import { call, fileDashboards, openDashboard, signIn, until, watchCsp } from './ui-helpers'

const fault = process.env.TT_UI_NEG!
// Each proof names the failure it must see (matched against the error message);
// any other error (a timeout waiting for the page, a crash) does not count.
const proofs: Record<string, [label: string, run: (page: import('@playwright/test').Page, csp: string[]) => Promise<void>, expected: RegExp]> = {
  'dash-csrf': ['without the CSRF check a dashboards or appearance write with no token is accepted', checkCsrfRefused, /toEqual[\s\S]*403/],
  'dash-doublewrite': ['with a second save after each change one drag makes two config versions', checkOneRowPerGesture, /toBe[\s\S]*Expected: 1/],
  'dash-noevent': ['without the config change notice a hand edit does not reach the open page', checkHandEditAppears, /Edited by hand/],
  'dash-theme-nowrite': ['with the theme write removed the choice never reaches the file', checkThemePersists, /timed out: appearance\.theme dark in the file/],
  'dash-noconflict': ['without the hash check a stale save overwrites the newer file', checkStaleBaseRefused, /toBe[\s\S]*409/],
  'csp-inline': ['with an inline style in the page the CSP reports a violation', async (page, csp) => {
    await openDashboard(page)
    await call(page, 'session')
    await until('violation reported', () => csp.length > 0, 3000)
    throw new Error(`LEAK-CSP violations: ${csp.length}`)
  }, /^LEAK-CSP violations: [1-9]/],
}

test('negative proof', async ({ page, context }) => {
  const [label, run, expected] = proofs[fault]
  const csp = watchCsp(context)
  await signIn(context)
  await page.goto('/')
  if (fileDashboards().length === 0) await seedDashboards(page)
  let caught = false
  try { await run(page, csp) } catch (e) {
    // eslint-disable-next-line no-control-regex -- strip terminal colour codes from Playwright's messages
    const msg = (e instanceof Error ? e.message : String(e)).replace(/\u001b\[[0-9;]*m/g, '')
    caught = expected.test(msg)
    if (!caught) console.log(`unexpected failure (does not prove the fault): ${msg.split('\n')[0]}`)
  }
  console.log(caught ? `LEAK ${label}` : `NOLEAK ${label}`)
  if (!caught) throw new Error('the broken build was not caught')
})
