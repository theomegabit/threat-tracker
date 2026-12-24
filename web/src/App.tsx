import { useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { api } from './api'
import type { Session } from './api'
import Setup from './Setup'
import SignIn from './SignIn'
import Shell from './Shell'
import SecretsWizard from './SecretsWizard'
import { loadSecretsWizard } from './settings/SecretsProvider'
export default function App() {
  const [session, setSession] = useState<Session | null>(null), [error, setError] = useState('')
  useEffect(() => { let active = true; api<Session>('session').then(s => { if (active) setSession(s) }).catch(() => { if (active) setError('Authentication unavailable. Reload to retry.') }); const expired = () => { api<Session>('session').then(s => { if (active) setSession(s) }).catch(() => { if (active) setError('Authentication unavailable. Reload to retry.') }) }; window.addEventListener('tt-session-expired', expired); return () => { active = false; window.removeEventListener('tt-session-expired', expired) } }, [])
  if (session && session.authenticated && !session.setup && !session.enrolment) return <SignedIn session={session} onSession={setSession} />
  return <main className="auth-page"><div className="auth-card"><h1 className="auth-brand">ThreatTracker</h1>{error && <p role="alert" className="error">{error}</p>}{!session && !error && <p className="muted">Loading…</p>}
    {session && (session.setup || session.enrolment ? <Setup session={session} onSession={setSession} /> : <SignIn onSession={setSession} />)}
  </div></main>
}

/** SignedIn shows the first-run secrets step once (until Continue), then the app. */
function SignedIn({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  // No retries: when the step cannot be read (an invalid config file answers 409)
  // the app opens at once and the step waits for the next load.
  const wizard = useQuery({ queryKey: ['setup', 'secrets'], queryFn: loadSecretsWizard, staleTime: Infinity, retry: false })
  const [done, setDone] = useState(false)
  if (!done && wizard.isPending) return <main><h1>ThreatTracker</h1><p>Loading…</p></main>
  if (!done && wizard.data?.wizard_pending) return <SecretsWizard data={wizard.data} reload={() => void wizard.refetch()} onDone={() => setDone(true)} />
  return <Shell session={session} onSession={onSession} />
}
