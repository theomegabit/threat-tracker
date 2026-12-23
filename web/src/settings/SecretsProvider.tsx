import { useEffect, useRef, useState } from 'react'
import { api, ApiError } from '../api'

export interface WorkerState { state: 'ok' | 'locked' | 'unknown'; heartbeat_age_s: number | null }
export interface SecretsTestDetail { provider: string; total: number; resolved: number; unresolved: string[]; more?: number }
export interface SecretsWizardData {
  provider: string
  options: string[]
  provider_needs_restart: boolean
  hash: string
  worker: WorkerState
  last_test: { at: string | null; ok: boolean | null; detail: SecretsTestDetail | null }
  wizard_pending: boolean
}

export const PROVIDERS: Record<string, string> = {
  keychain: 'macOS Keychain',
  onepassword: '1Password',
  sealed: 'Encrypted in the config file',
  file: 'Plain files in ./secrets',
}

export const loadSecretsWizard = () => api<SecretsWizardData>('secrets/wizard')

function reauthMessage(e: unknown): string {
  if (e instanceof ApiError && e.status === 403 && e.message === 're-authentication required') {
    return 'Re-authenticate in Account settings first (it is valid for 5 minutes), then try again.'
  }
  return (e as Error).message
}

function TestResult({ d }: { d: SecretsWizardData }) {
  const t = d.last_test
  if (!t.at || !t.detail) return <p data-secrets-test="none">Not tested yet.</p>
  const when = new Date(t.at).toLocaleString()
  const det = t.detail
  if (t.ok) return <p data-secrets-test="ok">Last test ({when}): all {det.total} secret references are available to the worker.</p>
  return <div data-secrets-test="failed" role="status">
    <p>Last test ({when}): {det.resolved} of {det.total} secret references are available to the worker{d.worker.state === 'locked' ? ', and the worker is locked' : ''}.</p>
    {det.unresolved.length > 0 && <>
      <p>Not available (YAML paths):</p>
      <ul>{det.unresolved.map(p => <li key={p}><code>{p}</code></li>)}</ul>
      {det.more ? <p>and {det.more} more.</p> : null}
    </>}
    <p>Run <code>make unlock</code> on the host so the worker gets them, then test again.</p>
  </div>
}

/**
 * SecretsProvider (design §4.7): which provider holds the secret values, a
 * Test that asks the worker whether it holds every secret reference in the
 * config (web holds none), and a way to change the provider (a restart and a
 * fresh re-authentication). Nothing here shows a value or a reference.
 */
export default function SecretsProvider({ data, onChanged }: { data: SecretsWizardData; onChanged: () => void }) {
  const [busy, setBusy] = useState(false), [message, setMessage] = useState('')
  // choice is the provider picked in the select; null follows the saved one.
  const [choice, setChoice] = useState<string | null>(null)
  const selected = choice ?? data.provider
  const alive = useRef(true)
  useEffect(() => { alive.current = true; return () => { alive.current = false } }, [])

  async function test() {
    setBusy(true); setMessage('Testing…')
    try {
      const r = await api<{ baseline: string | null }>('secrets/test', 'POST', {})
      const deadline = Date.now() + 30_000
      for (;;) {
        await new Promise(res => setTimeout(res, 1000))
        if (!alive.current) return
        const now = await loadSecretsWizard()
        if (now.last_test.at && now.last_test.at !== r.baseline) { setMessage(''); onChanged(); return }
        if (Date.now() > deadline) {
          setMessage(now.worker.state === 'ok' ? 'The worker did not answer within 30 seconds. Try again.' : 'The worker is locked or not running, so it cannot answer. Run make unlock on the host, then test again.')
          onChanged(); return
        }
      }
    } catch (e) { setMessage(reauthMessage(e)) } finally { if (alive.current) setBusy(false) }
  }

  async function save() {
    setBusy(true); setMessage('')
    try {
      await api('settings/secrets-provider', 'PUT', { base: data.hash, values: { provider: selected } })
      setChoice(null)
      setMessage('Saved. The new provider takes effect after a restart (make up).')
      onChanged()
    } catch (e) { setMessage(reauthMessage(e)) } finally { setBusy(false) }
  }

  return <div className="secrets-provider" data-secrets-provider={data.provider}>
    <p>Secrets provider: <strong>{PROVIDERS[data.provider] ?? data.provider}</strong> <span className="settings-path"><code>secrets.provider</code></span></p>
    <p data-worker-state={data.worker.state}>Worker: {data.worker.state === 'ok' ? 'unlocked' : data.worker.state === 'locked' ? 'locked or not running (run make unlock on the host)' : 'has not reported yet'}</p>
    <TestResult d={data} />
    <p><button type="button" disabled={busy} onClick={() => void test()}>Test</button></p>
    <form onSubmit={e => { e.preventDefault(); void save() }}>
      <label>Change provider{' '}
        <select value={selected} onChange={e => setChoice(e.target.value)} disabled={busy}>
          {data.options.map(o => <option key={o} value={o}>{PROVIDERS[o] ?? o}</option>)}
        </select>
      </label>{' '}
      <button type="submit" disabled={busy || selected === data.provider}>Save provider</button>
      <p className="muted">Needs a re-authentication in the last 5 minutes and a restart. References already in the file keep pointing where they point; new values go to the new provider.</p>
    </form>
    {message && <p role="status">{message}</p>}
  </div>
}
