// Negative proofs: against a front end with one deliberate fault (TT_IOC_NEG
// names it, switched on in localStorage "tt-break"), the matching check from
// ioc-view-checks.ts must FAIL. "LEAK <label>" is printed when it does.
import { test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { checkDeleteConfirms, checkHistoryHighlights, checkNoIndicatorLinks, checkShareDefaultOff, checkTrackKeepsShareOff } from './ioc-view-checks'
import { signIn, sql } from './ui-helpers'

const fault = process.env.TT_IOC_NEG!
// Each proof names the failure it must see; any other error does not count.
const proofs: Record<string, [label: string, run: (page: Page) => Promise<void>, expected: RegExp]> = {
  'ioc-view-link': ['with an indicator rendered as a link, the no-link check fails', checkNoIndicatorLinks, /Expected[\s\S]*#linkcheck-host/],
  'ioc-share-on': ['with the share toggle on by default, the default-off check fails', checkShareDefaultOff, /not[\s\S]*checked/i],
  'ioc-track-share': ['with Track sending share=true, the indicator is saved shared', page => checkTrackKeepsShareOff(page, Number(sql("SELECT id FROM tt.items WHERE title = 'Beacon report one'")), 'track-me-host.net'), /Expected: "f"[\s\S]*Received: "t"/],
  'ioc-delete-noconfirm': ['with the confirm removed, Delete acts at once', checkDeleteConfirms, /alertdialog/],
  'ioc-history-flat': ['with the comparison removed, a changed answer is not highlighted', page => checkHistoryHighlights(page, 'neg-history-host.net'), /data-changed[\s\S]*"false"|"true"[\s\S]*"false"/],
}

test('negative proof', async ({ page, context }) => {
  const [label, run, expected] = proofs[fault]
  await context.addInitScript(f => { try { localStorage.setItem('tt-break', f) } catch { /* nothing remembered */ } }, fault)
  await signIn(context)
  await page.goto('/')
  let caught = false
  try { await run(page) } catch (e) {
    // eslint-disable-next-line no-control-regex -- strip terminal colour codes from Playwright's messages
    const msg = (e instanceof Error ? e.message : String(e)).replace(/\u001b\[[0-9;]*m/g, '')
    caught = expected.test(msg)
    if (!caught) console.log(`unexpected failure (does not prove the fault): ${msg.split('\n').slice(0, 8).join(' | ')}`)
  }
  console.log(caught ? `LEAK ${label}` : `NOLEAK ${label}`)
  if (!caught) throw new Error('the broken build was not caught')
})
