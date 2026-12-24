import { useState } from 'react'
import { api, assertPasskey } from './api'
import type { Assertion, Session } from './api'
export default function SignIn({ onSession }: { onSession: (s: Session) => void }) {
  const [passkeyOnly, setPasskeyOnly] = useState(false), [error, setError] = useState(''), [busy, setBusy] = useState(false), [pending, setPending] = useState<Assertion | null>(null)
  async function start(form: HTMLFormElement) {
    setBusy(true); setError(''); const data = new FormData(form)
    try { const result = await api<Assertion | Session>(passkeyOnly ? 'signin/passkey' : 'signin', 'POST', passkeyOnly ? {} : { username: data.get('username'), password: data.get('password') || '' }); if ('publicKey' in result) setPending(result); else onSession(result) }
    catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  async function finish() {
    if (!pending) return
    setBusy(true); setError('')
    try { onSession(await assertPasskey(pending, 'signin/finish')) } catch (e) { setPending(null); setError((e as Error).message) } finally { setBusy(false) }
  }
  return <section><h2>Sign in</h2>{pending ? <button className="primary" disabled={busy} onClick={() => void finish()}>Use passkey</button> : <form className="auth-form" onSubmit={e => { e.preventDefault(); void start(e.currentTarget) }}>
    {!passkeyOnly && <label>Username <input name="username" autoComplete="username" required maxLength={64} /></label>}
    <label className="auth-check"><input type="checkbox" checked={passkeyOnly} onChange={e => setPasskeyOnly(e.target.checked)} />Passkey only</label>
    {!passkeyOnly && <label>Password <input name="password" type="password" autoComplete="current-password" required maxLength={256} /></label>}
    <button className="primary" disabled={busy}>Continue</button></form>}{error && <p role="alert" className="error">{error}</p>}
  </section>
}
