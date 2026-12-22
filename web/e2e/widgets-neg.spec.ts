// Negative proofs: against a build with one deliberate fault (TT_WIDGETS_NEG names
// it), the matching check from widgets-checks.ts must FAIL. "LEAK <label>" is
// printed when it does, i.e. when the broken build did the wrong thing and the
// check saw it. Each proof names the failure it must see; any other error (a
// timeout waiting for the page, a crash) does not count.
import { test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { checkCount, checkFilterKev, checkFilterSeverity, checkFilterSources, checkGroupingOverride, checkIocSummary, checkLiveItems, checkTimelineBarClick } from './widgets-checks'
import { openDashboard, signIn } from './ui-helpers'

const fault = process.env.TT_WIDGETS_NEG!
const proofs: Record<string, [label: string, run: (page: Page) => Promise<void>, expected: RegExp]> = {
  'wgt-nosource': ['with the sources filter ignored a source-filtered count equals the unfiltered one', checkFilterSources, /toEqual[\s\S]*Expected/],
  'wgt-nosev': ['with the severity filter ignored a severity-filtered count equals the unfiltered one', checkFilterSeverity, /toEqual[\s\S]*Expected/],
  'wgt-nokev': ['with KEV only ignored every item is counted', checkFilterKev, /toBe[\s\S]*Expected: 3/],
  'wgt-countprev': ['with the previous period one period too far back the change figure is wrong', checkCount, /toEqual[\s\S]*Expected/],
  'wgt-nomode': ['with the grouping override ignored all widgets group alike', checkGroupingOverride, /toHaveAttribute|toHaveCount|toEqual/],
  'wgt-nobar': ['with the bar range ignored a clicked bar lists the whole window', checkTimelineBarClick, /toHaveCount[\s\S]*Expected/],
  'wgt-nodefang': ['with defanging removed an indicator shows as a live URL', checkIocSummary, /not\.toMatch|toContain|Expected pattern/],
  'wgt-noitems': ['without the "items" event a stored item never reaches the open page', checkLiveItems, /timed out: the new item is counted without a reload/],
}

test('negative proof', async ({ page, context }) => {
  const [label, run, expected] = proofs[fault]
  await signIn(context)
  await openDashboard(page)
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
