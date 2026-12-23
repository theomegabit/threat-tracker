import { useState } from 'react'
import { api, ApiError } from '../api'
import type { SecretState } from './types'

const KINDS: Record<string, string> = {
  sealed: 'encrypted in the config file',
  keychain: 'macOS Keychain reference',
  onepassword: '1Password reference',
  file: 'file reference',
  invalid: 'not a valid reference',
}

function explain(e: unknown): string {
  if (e instanceof ApiError && e.status === 403 && e.message === 're-authentication required') {
    return 'Re-authenticate in Account settings first (it is valid for 5 minutes), then try again.'
  }
  return e instanceof Error ? e.message : 'The request failed.'
}

/**
 * SecretField shows whether a secret field is set (and what kind of reference
 * holds it) and lets the user store a key, as design §4.7 describes per
 * secrets provider. The server never sends a value or a reference string; a
 * pasted key goes once to the existing seal endpoint and is cleared from the
 * form straight away. Both writes need a fresh re-authentication.
 */
export default function SecretField({ path, label, state, provider, onChanged }: { path: string; label: string; state: SecretState; provider: string; onChanged: () => void }) {
  const [open, setOpen] = useState(false)
  const [value, setValue] = useState('')
  const [command, setCommand] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function run(fn: () => Promise<void>, changed: boolean) {
    setBusy(true)
    setMessage(null)
    try {
      await fn()
      if (changed) onChanged()
    } catch (e) {
      setMessage(explain(e))
    } finally {
      setBusy(false)
    }
  }
  const seal = () => run(async () => {
    const v = value
    setValue('')
    await api('secrets/seal', 'POST', { path, value: v })
    setOpen(false)
    setMessage('Stored, encrypted in the config file.')
  }, true)
  const showCommand = () => run(async () => {
    const a = await api<{ command: string }>(`secrets/keychain?path=${encodeURIComponent(path)}`)
    setCommand(a.command)
  }, false)
  const saveReference = () => run(async () => {
    await api('secrets/keychain', 'POST', { path })
    setCommand(null)
    setOpen(false)
    setMessage('The Keychain reference is in the config. Run make unlock so the worker loads it.')
  }, true)

  const sealForm = (lead: string) => <form className="secret-seal" onSubmit={e => { e.preventDefault(); if (value.trim() !== '') void seal() }}>
    <label>{lead}<input type="password" autoComplete="off" spellCheck={false} value={value} onChange={e => setValue(e.target.value)} aria-label={`${label}: key to encrypt into the config file`} /></label>
    <button type="submit" disabled={busy || value.trim() === ''}>Encrypt and save</button>
  </form>

  return <div className="secret-field" data-secret-path={path}>
    <p className="secret-state"><span className="field-label">{label}</span>{' '}
      <span className={state.set ? 'secret-set' : 'secret-unset'}>{state.set ? `set (${KINDS[state.kind ?? ''] ?? 'reference'})` : 'not set'}</span>{' '}
      {provider !== 'file' && <button type="button" onClick={() => { setOpen(!open); setMessage(null); setCommand(null); setValue('') }} aria-expanded={open}>{state.set ? 'Replace' : 'Set'}</button>}
    </p>
    {provider === 'file' && !state.set && <p className="secret-help">With plain files, keys are not set from here: put the value in a file under <code>./secrets</code> and point this field at it in the config file.</p>}
    {open && provider === 'keychain' && <div className="secret-keychain">
      {command === null
        ? <button type="button" disabled={busy} onClick={() => void showCommand()}>Show the Keychain command</button>
        : <>
          <p className="secret-help">Run this on the host. It asks for the value, so the key never passes through ThreatTracker:</p>
          <pre className="secret-command">{command}</pre>
          <button type="button" disabled={busy} onClick={() => void saveReference()}>I have added it: save the reference</button>
        </>}
      {sealForm('Or encrypt it into the config file instead: ')}
    </div>}
    {open && (provider === 'sealed' || provider === 'onepassword') && <div>
      {provider === 'onepassword' && <p className="secret-help">Saving into 1Password from here is not available yet: add the key to 1Password and put its <code>op://</code> reference in the config file, or encrypt it here.</p>}
      {sealForm('Key: ')}
    </div>}
    {message && <p role="status" className="secret-message">{message}</p>}
  </div>
}
