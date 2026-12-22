// Negative proofs: against a build with one deliberate fault (TT_ITEM_NEG names it),
// the matching check from item-checks.ts must FAIL. "LEAK <label>" is printed when
// it does, i.e. when the broken build did the forbidden thing and the check saw it.
// A server fault is switched on in web (TT_E2E_BREAK); a front-end fault in the
// browser (localStorage "tt-break"), in the same broken image.
import { test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { checkCollapsedLines, checkCountsMatchLists, checkCsrfRefused, checkLlmMarker, checkMarksPerUser, checkMarksPersist, checkNoIocLinks, checkStixRaw, checkTitleLink } from './item-checks'
import { signIn } from './item-helpers'

const fault = process.env.TT_ITEM_NEG!
const webFaults = new Set(['ioc-link', 'ioc-zero-counts', 'ioc-order', 'title-rel', 'llm-marker-always'])
// Each proof names the failure it must see (matched against the error message);
// any other error (a timeout waiting for the page, a crash) does not count.
const mismatch = /Expected[\s\S]*Received/
const proofs: Record<string, [label: string, run: (page: Page) => Promise<void>, expected: RegExp]> = {
  'item-counts': ['with the counts computed apart from the lists, the collapsed line and the expanded lists disagree', checkCountsMatchLists, mismatch],
  'item-marks-user': ['with marks written for every user, another user\'s item gets a mark', checkMarksPerUser, mismatch],
  'item-marks-nowrite': ['with the marks write removed, the mark is gone on the next read', checkMarksPersist, mismatch],
  'item-csrf': ['without the CSRF check a marks write with no token is accepted', checkCsrfRefused, /Expected[\s\S]*403/],
  'item-export-defanged': ['with defanged values in the STIX patterns the export lacks the raw value', checkStixRaw, /Expected value/],
  'ioc-link': ['with an IOC rendered as a link, an anchor points at an indicator', checkNoIocLinks, mismatch],
  'ioc-zero-counts': ['with zero counts shown, the collapsed line is not the zero-free line', checkCollapsedLines, mismatch],
  'ioc-order': ['with the groups reversed, the collapsed line is not in the fixed order', checkCollapsedLines, mismatch],
  'title-rel': ['without noopener the title link is not safe', checkTitleLink, mismatch],
  'llm-marker-always': ['with the LLM marker always on, it appears on an item without an LLM summary', checkLlmMarker, /Expected: 0[\s\S]*Received: 1/],
}

test('negative proof', async ({ page, context }) => {
  const [label, run, expected] = proofs[fault]
  if (webFaults.has(fault)) await context.addInitScript(f => { try { localStorage.setItem('tt-break', f) } catch { /* nothing remembered */ } }, fault)
  await signIn(context)
  let caught = false
  try { await run(page) } catch (e) {
    // eslint-disable-next-line no-control-regex -- strip terminal colour codes from Playwright's messages
    const msg = (e instanceof Error ? e.message : String(e)).replace(/\u001b\[[0-9;]*m/g, '')
    caught = expected.test(msg)
    if (!caught) console.log(`unexpected failure (does not prove the fault): ${msg.split('\n')[0]}`)
  }
  console.log(caught ? `LEAK ${label}` : `NOLEAK ${label}`)
  if (!caught) throw new Error('the broken build was not caught')
})
