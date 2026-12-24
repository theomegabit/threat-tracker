// Browser proof for the AI/LLM settings page and LLM-marked output (design §11,
// §8.5): turning a provider on shows where item text goes, needs that
// acknowledged and then runs the test; the model list fills the dropdown; the
// private-endpoint exception needs a fresh re-authentication; what a model
// wrote is marked "LLM-made" on the item; the Ops widget shows the use; zero CSP
// violations. Runs against the real Compose stack (scripts/llm-e2e.sh) with a
// seeded signed-in session. Prints PASS/FAIL lines for the shell script.
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { show, widget } from './widgets-checks'
import { baseURL, readFile, session, signIn, sql, watchCsp } from './ui-helpers'

const itemId = Number(process.env.TT_LLM_ITEM)
const endpoint = process.env.TT_LLM_PRIVATE!

async function proof(label: string, fn: () => Promise<void>) {
  try { await fn(); console.log(`PASS ${label}`) } catch (e) { console.log(`FAIL ${label}`); for (const l of String((e as Error).message).replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').split('\n').filter(Boolean).slice(0, 12)) console.log(`     ${l.slice(0, 300)}`); throw new Error(`Proof failed: ${label}`, { cause: e }) }
}

const reauth = (fresh: boolean) => sql(`UPDATE tt.sessions SET reauth_at = now() - interval '${fresh ? '0 seconds' : '1 hour'}' WHERE id_hash = sha256(convert_to('${session}', 'UTF8'))`)
const provider = (page: Page, id: string) => page.locator(`article[data-llm-provider="${id}"]`)
const feature = (page: Page, id: string) => page.locator(`article[data-llm-feature="${id}"]`)

test('llm', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: { width: 1280, height: 1000 } })
  const csp = watchCsp(ctx)
  await signIn(ctx)
  const page = await ctx.newPage()

  await proof('settings: turning a provider on shows the data-egress warning, and Save waits until it is acknowledged', async () => {
    await page.goto('/settings/llm')
    const card = provider(page, 'anthropic')
    await card.getByRole('switch').check()
    await expect(card.getByRole('alert')).toContainText('Item text from your feeds will be sent to Anthropic.')
    await expect(card.getByRole('button', { name: 'Save', exact: true })).toBeDisabled()
    expect(readFile()).toMatch(/acknowledged_data_egress: false/)
  })
  await proof('settings: acknowledging and saving turns it on, runs the test and fills the model dropdown', async () => {
    const card = provider(page, 'anthropic')
    await card.getByLabel('I understand and allow it').check()
    await card.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(card.locator('[data-test-result]')).toContainText('Passed', { timeout: 30_000 })
    await expect(card.locator('select option')).toHaveText(['Choose…', 'anthropic-fixture-a', 'anthropic-fixture-b'])
    expect(readFile()).toMatch(/acknowledged_data_egress: true/)
  })
  await proof('settings: the private-endpoint field explains the exception; saving it needs a re-authentication', async () => {
    const card = provider(page, 'compatible')
    await card.getByRole('switch').check()
    await expect(card).toContainText('blocks every private address')
    await card.getByLabel('I understand and allow it').check()
    await card.getByLabel('Allowed private endpoint').fill(endpoint)
    reauth(false)
    await card.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(card.getByRole('status')).toContainText('Re-authenticate in Account settings first')
    expect(readFile()).not.toContain(`allow_private_endpoint: "${endpoint}"`)
    expect(readFile()).not.toContain(`allow_private_endpoint: ${endpoint}`)
    reauth(true)
    await card.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(card.locator('[data-test-result]')).toContainText('Passed', { timeout: 30_000 })
    expect(readFile()).toContain(endpoint)
  })
  await proof('settings: the three features are turned on and saved', async () => {
    for (const id of ['summaries', 'extraction_review', 'tagging']) {
      const card = feature(page, id)
      await card.getByRole('switch').check()
      await card.getByLabel('Provider').selectOption('anthropic')
      await card.getByRole('button', { name: 'Save', exact: true }).click()
      await expect(card.getByRole('status')).toContainText('Saved')
    }
  })
  await proof('item page: the summary, the suggested tags and the extraction review are each marked "LLM-made" with provider and model', async () => {
    await expect.poll(() => sql(`SELECT count(*) FROM tt.llm_results WHERE item_id = ${itemId}`), { timeout: 60_000 }).toBe('3')
    await page.goto(`/items/${itemId}`)
    for (const [sel, text] of [['[data-llm]', 'Fixture summary by anthropic.test'], ['[data-llm-tags]', 'ransomware'], ['[data-llm-review]', 'medium[.]example[.]org']]) {
      const part = page.locator(`article[data-item] ${sel}`)
      await expect(part).toContainText('LLM-made')
      await expect(part).toContainText('anthropic anthropic-fixture-a')
      await expect(part).toContainText(text)
    }
    await expect(page.locator('[data-llm-review]')).toContainText('nothing was changed')
  })
  await proof('Ops widget: the LLM usage table lists the provider with its calls and spend estimate', async () => {
    await show(page, [{ id: 'lu', type: 'llm-usage' }])
    const row = widget(page, 'lu').locator('tr[data-provider="anthropic"]')
    await expect(row).toContainText('Anthropic', { timeout: 15_000 })
    await expect(row).toContainText('$0.00')
    await expect(row).toHaveAttribute('data-paused', 'false')
  })
  await proof('settings: turning a provider off also turns off the features that used it', async () => {
    await page.goto('/settings/llm')
    const card = provider(page, 'anthropic')
    await card.getByRole('switch').uncheck()
    await card.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(card.getByRole('status')).toContainText('Saved')
    for (const id of ['summaries', 'extraction_review', 'tagging']) await expect(feature(page, id).getByRole('switch')).not.toBeChecked()
  })
  await proof('zero CSP violations on the settings page, the item and the widget', async () => { expect(csp).toEqual([]) })
  await ctx.close()
})
