import { useState } from 'react'
import { api } from './api'
import SecretsProvider from './settings/SecretsProvider'
import type { SecretsWizardData } from './settings/SecretsProvider'

/**
 * SecretsWizard is the first-run step after the first account and passkey
 * (design §4.7 "Choosing where secrets live"): it shows the provider chosen at
 * make init, tests it through the worker and lets you change it. It shows once;
 * Continue records that it is done.
 */
export default function SecretsWizard({ data, reload, onDone }: { data: SecretsWizardData; reload: () => void; onDone: () => void }) {
  const [busy, setBusy] = useState(false), [error, setError] = useState('')
  async function finish() {
    setBusy(true); setError('')
    try { await api('secrets/wizard/done', 'POST', {}); onDone() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <main aria-label="Secrets setup"><h1>ThreatTracker</h1>
    <section className="settings-block" data-wizard="secrets">
      <h2>Where your secrets live</h2>
      <p>API keys and other secrets are kept by the provider chosen at <code>make init</code>. The app only ever stores references to them, and only the worker reads the values, after <code>make unlock</code>.</p>
      <SecretsProvider data={data} onChanged={reload} />
      <p><button type="button" disabled={busy} onClick={() => void finish()}>Continue</button></p>
      {error && <p role="alert">{error}</p>}
    </section>
  </main>
}
