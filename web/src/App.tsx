import { useEffect, useState } from 'react'
import { api } from './api'
import type { Session } from './api'
import Setup from './Setup'
import SignIn from './SignIn'
import Shell from './Shell'
export default function App() {
  const [session, setSession] = useState<Session | null>(null), [error, setError] = useState('')
  useEffect(() => { let active = true; api<Session>('session').then(s => { if (active) setSession(s) }).catch(() => { if (active) setError('Authentication unavailable. Reload to retry.') }); const expired = () => { api<Session>('session').then(s => { if (active) setSession(s) }).catch(() => { if (active) setError('Authentication unavailable. Reload to retry.') }) }; window.addEventListener('tt-session-expired', expired); return () => { active = false; window.removeEventListener('tt-session-expired', expired) } }, [])
  if (session && session.authenticated && !session.setup && !session.enrolment) return <Shell session={session} onSession={setSession} />
  return <main><h1>ThreatTracker</h1>{error && <p role="alert">{error}</p>}{!session && !error && <p>Loading…</p>}
    {session && (session.setup || session.enrolment ? <Setup session={session} onSession={setSession} /> : <SignIn onSession={setSession} />)}
  </main>
}
