import { useState } from 'react'
import { api, registerPasskey } from './api'
import type { Session } from './api'
export default function Setup({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  const [error, setError] = useState(''), [busy, setBusy] = useState(false)
  async function submit(form: HTMLFormElement) {
    setBusy(true); setError(''); const v = new FormData(form)
    try { onSession(session.enrolment ? await registerPasskey(String(v.get('name'))) : await api<Session>('setup', 'POST', { token: v.get('token'), username: v.get('username'), password: v.get('password') || '' })) }
    catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <section>
    <h2>{session.enrolment ? 'Register your first passkey' : 'Set up ThreatTracker'}</h2>
    <p className="auth-hint">{session.enrolment
      ? 'A passkey lets you sign in with Touch ID or a security key instead of a password.'
      : 'Create the admin account. The one-time setup token is in the web service log (make logs, or docker compose logs web).'}</p>
    <form className="auth-form" onSubmit={e => { e.preventDefault(); void submit(e.currentTarget) }}>
      {session.enrolment ? <label>Passkey name <input name="name" required maxLength={100} defaultValue="My passkey" /></label> : <>
        <label>Setup token <input name="token" required autoComplete="off" /></label>
        <label>Username <input name="username" required autoComplete="username" maxLength={64} /></label>
        {session.defaultMode !== 'passkey-only' && <label>Password <input name="password" type="password" required autoComplete="new-password" maxLength={256} /></label>}
      </>}
      <button className="primary" disabled={busy}>{session.enrolment ? 'Register passkey' : 'Create admin'}</button>
    </form>{error && <p role="alert" className="error">{error}</p>}
  </section>
}
