import { useEffect, useState } from 'react'
import { api } from './api'
import type { Session } from './api'
import Setup from './Setup'
import SignIn from './SignIn'
import Account from './Account'
export default function App() {
  const [session, setSession] = useState<Session | null>(null), [error, setError] = useState('')
  useEffect(() => { let active = true; api<Session>('session').then(s => { if (active) setSession(s) }).catch(() => { if (active) setError('Authentication unavailable. Reload to retry.') }); const expired = () => { api<Session>('session').then(s => { if (active) setSession(s) }).catch(() => { if (active) setError('Authentication unavailable. Reload to retry.') }) }; window.addEventListener('tt-session-expired', expired); return () => { active = false; window.removeEventListener('tt-session-expired', expired) } }, [])
  return <main><h1>ThreatTracker</h1>{error && <p role="alert">{error}</p>}{!session && !error && <p>Loading…</p>}
    {session && (session.setup || session.enrolment ? <Setup session={session} onSession={setSession} /> : !session.authenticated ? <SignIn onSession={setSession} /> : <><h2>Home</h2><p>The dashboard arrives in P4.</p><Account session={session} onSession={setSession} /></>)}
  </main>
}
