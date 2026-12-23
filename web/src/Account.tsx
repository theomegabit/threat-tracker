import { useEffect, useState } from 'react'
import { api, assertPasskey, registerPasskey } from './api'
import type { Assertion, Session } from './api'
import SessionPolicy from './settings/SessionPolicy'
interface Passkey { id: string; name: string }
export default function Account({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  const [passkeys, setPasskeys] = useState<Passkey[]>([]), [message, setMessage] = useState(''), [busy, setBusy] = useState(false)
  useEffect(() => { let active = true; api<Passkey[]>('passkeys').then(v => { if (active) setPasskeys(v) }).catch(() => { if (active) setMessage('Account unavailable') }); return () => { active = false } }, [])
  async function run(action: () => Promise<unknown>) {
    setBusy(true); setMessage('')
    try { await action(); setPasskeys(await api<Passkey[]>('passkeys')); setMessage('Saved') } catch (e) { setMessage((e as Error).message) } finally { setBusy(false) }
  }
  const field = (f: HTMLFormElement, k: string) => String(new FormData(f).get(k) || '')
  return <section><h2>Account</h2><p>Signed in as {session.username}. Mode: {session.mode}.</p>
    <form onSubmit={e => { e.preventDefault(); const password = field(e.currentTarget, 'password'); e.currentTarget.reset(); void run(async () => { onSession(await api<Session>('reauth', 'POST', { password })) }) }}>
      {session.mode === 'password+passkey' && <label>Current password <input name="password" type="password" autoComplete="current-password" required /></label>}
      <button disabled={busy} type={session.mode === 'passkey-only' ? 'button' : 'submit'} onClick={session.mode === 'passkey-only' ? () => void run(async () => { const o = await api<Assertion>('reauth/passkey/start', 'POST', {}); onSession(await assertPasskey(o, 'reauth/passkey/finish')) }) : undefined}>Re-authenticate</button>
    </form>
    <ul>{passkeys.map(key => <li key={key.id}><form aria-label={`Passkey ${key.name}`} onSubmit={e => { e.preventDefault(); const name = field(e.currentTarget, 'name'); void run(() => api(`passkeys/${key.id}`, 'PATCH', { name })) }}>
      <label>Passkey name: {key.name} <input name="name" defaultValue={key.name} required maxLength={100} /></label><button disabled={busy}>Rename</button>
      <button disabled={busy} type="button" onClick={() => void run(() => api(`passkeys/${key.id}`, 'DELETE', {}))}>Remove</button>
    </form></li>)}</ul>
    <form onSubmit={e => { e.preventDefault(); const name = field(e.currentTarget, 'name'); void run(async () => { onSession(await registerPasskey(name)) }) }}>
      <label>New passkey name <input name="name" required maxLength={100} /></label><button disabled={busy}>Add passkey</button>
    </form>
    <form onSubmit={e => { e.preventDefault(); const password = field(e.currentTarget, 'password'); e.currentTarget.reset(); void run(async () => { onSession(await api<Session>('password', 'PUT', { password })) }) }}>
      <label>New password <input name="password" type="password" autoComplete="new-password" required maxLength={256} /></label><button disabled={busy}>Change password</button>
    </form>
    <form onSubmit={e => { e.preventDefault(); const mode = field(e.currentTarget, 'mode'); void run(async () => { onSession(await api<Session>('mode', 'PUT', { mode })) }) }}>
      <label htmlFor="sign-in-mode">Sign-in mode</label><select id="sign-in-mode" name="mode" defaultValue={session.mode}><option value="password+passkey">Password + passkey</option><option value="passkey-only">Passkey only</option></select><button disabled={busy}>Change mode</button>
    </form>
    <SessionPolicy />
    <button disabled={busy} onClick={() => { setBusy(true); api<Session>('signout', 'POST', {}).then(onSession).catch(e => { setMessage((e as Error).message); setBusy(false) }) }}>Sign out</button>
    {message && <p role="status">{message}</p>}
  </section>
}
