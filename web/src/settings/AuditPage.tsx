import { useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { api } from '../api'
import { SETTINGS_KEY } from './types'

interface Entry { id: number; at: string; actor: string; action: string; target: string; origin: string; summary: string }
interface Page { entries: Entry[]; next: number | null; actions: string[] }
const PAGE = 25

/** toISO turns a datetime-local value (the browser's local time) into the RFC 3339 time the API takes. */
const toISO = (local: string) => (local ? new Date(local).toISOString() : '')

/**
 * AuditPage is the read-only audit log (design §4.8): newest first, a page at a
 * time, filtered by action and time. It shows who, what, to what, from where and
 * when, plus a short fixed summary the server builds per action; it never shows
 * the stored detail.
 */
export default function AuditPage() {
  const [action, setAction] = useState(''), [since, setSince] = useState(''), [until, setUntil] = useState('')
  const [applied, setApplied] = useState({ action: '', since: '', until: '' })
  const query = useInfiniteQuery({
    queryKey: [...SETTINGS_KEY, 'audit', applied],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => {
      const q = new URLSearchParams({ limit: String(PAGE) })
      if (applied.action) q.set('action', applied.action)
      if (applied.since) q.set('since', toISO(applied.since))
      if (applied.until) q.set('until', toISO(applied.until))
      if (pageParam !== null) q.set('before', String(pageParam))
      return api<Page>(`settings/audit?${q.toString()}`, 'GET', undefined, true)
    },
    getNextPageParam: last => last.next,
  })
  const pages = query.data?.pages ?? []
  const entries = pages.flatMap(p => p.entries)
  const actions = pages[0]?.actions ?? []
  const busy = query.isFetching
  const error = query.isError ? (query.error as Error).message : ''
  const loaded = query.data !== undefined
  const next = query.hasNextPage ? 1 : null

  return <section className="settings-block audit-page" aria-label="Audit log">
    <h2>Audit log</h2>
    <p className="muted">Sign-ins, account and passkey changes, secret changes (the field, never the value), and every settings change by the key that changed. Read-only; kept for the time set in <code>retention.audit_log</code>.</p>
    <form className="audit-filters" onSubmit={e => { e.preventDefault(); setApplied({ action, since, until }) }}>
      <div className="field"><label htmlFor="audit-action">Action</label><input id="audit-action" list="audit-actions" value={action} maxLength={64} onChange={e => setAction(e.target.value)} /><datalist id="audit-actions">{actions.map(a => <option key={a} value={a} />)}</datalist></div>
      <div className="field"><label htmlFor="audit-since">From</label><input id="audit-since" type="datetime-local" value={since} onChange={e => setSince(e.target.value)} /></div>
      <div className="field"><label htmlFor="audit-until">Until</label><input id="audit-until" type="datetime-local" value={until} onChange={e => setUntil(e.target.value)} /></div>
      <div className="actions"><button type="submit" disabled={busy}>Apply filters</button>{' '}<button type="button" disabled={busy} onClick={() => { setAction(''); setSince(''); setUntil(''); setApplied({ action: '', since: '', until: '' }) }}>Reset</button></div>
    </form>
    {error && <p role="alert" className="error">The audit log could not be loaded: {error}</p>}
    {loaded && entries.length === 0 && <p>No entries match.</p>}
    {entries.length > 0 && <div className="table-wrap"><table className="settings-table" data-audit-table><caption className="visually-hidden">Audit log, newest first</caption>
      <thead><tr><th scope="col">Time</th><th scope="col">Actor</th><th scope="col">Action</th><th scope="col">Target</th><th scope="col">Origin</th><th scope="col">Summary</th></tr></thead>
      <tbody>{entries.map(e => <tr key={e.id} data-audit-id={e.id}>
        <td><time dateTime={e.at}>{new Date(e.at).toLocaleString()}</time></td><td>{e.actor}</td><td><code>{e.action}</code></td><td>{e.target}</td><td>{e.origin}</td><td>{e.summary}</td>
      </tr>)}</tbody>
    </table></div>}
    {next !== null && <p><button type="button" disabled={busy} onClick={() => void query.fetchNextPage()}>Load older entries</button></p>}
  </section>
}
