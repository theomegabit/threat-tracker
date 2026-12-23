import { useQuery } from '@tanstack/react-query'
import { api } from './api'
import type { WorkerState } from './settings/SecretsProvider'

/** An answer older than this no longer counts as "unlocked" (three missed polls). */
const FRESH_MS = 35_000

/**
 * LockedBanner shows while the worker is locked (or not running): it cannot
 * read secrets or collect anything until `make unlock` runs on the host. The
 * check is a passive read every 10 seconds (it does not keep the session
 * alive). Only a fresh "ok" hides it: a failed or stale check counts as not
 * knowing, never as unlocked.
 */
export default function LockedBanner() {
  const q = useQuery({ queryKey: ['worker-status'], queryFn: () => api<WorkerState>('worker/status', 'GET', undefined, true), refetchInterval: 10_000, staleTime: FRESH_MS, retry: false })
  // isStale turns true (and re-renders) FRESH_MS after the last good answer.
  const fresh = q.data !== undefined && !q.isError && !q.isStale
  if (q.isPending) return null
  if (fresh && q.data.state === 'ok') return null
  const state = fresh ? q.data.state : 'unknown'
  return <p role="alert" className="notice locked-banner" data-banner="worker-locked" data-worker-state={state}>
    {state === 'locked'
      ? <>The worker is locked or not running, so nothing is collected and no secret can be read. Run <code>make unlock</code> on the host.</>
      : <>The worker's state is not known right now. If this stays, it is locked or not running: run <code>make unlock</code> on the host.</>}
  </p>
}
