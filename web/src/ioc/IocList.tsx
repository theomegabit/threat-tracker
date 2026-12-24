import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { api } from '../api'
import { fmtTime } from '../widgets/data'
import { downloadExport, IOC_KEY, useIocRead } from './data'
import { inApp, iocHref, openIoc } from './route'
import type { Ioc, IocList as List, Summary } from './types'
import Value from './Value'

const PAGE = 50
const SORTS: [string, string][] = [['added', 'Added'], ['checked', 'Last checked'], ['changed', 'Last change'], ['value', 'Indicator'], ['type', 'Type'], ['seen_in', 'Seen in feed items'], ['flagged', 'Flagged by']]
type Filters = { q: string; type: string; status: string; share: string; tag: string; case: string; sort: string; order: string }
const NONE: Filters = { q: '', type: '', status: 'active', share: '', tag: '', case: '', sort: 'added', order: 'desc' }

function params(f: Filters, offset?: number): string {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(f)) if (v !== '') p.set(k, v)
  if (offset !== undefined) { p.set('limit', String(PAGE)); p.set('offset', String(offset)) }
  return p.toString()
}

export function Flags({ ioc }: { ioc: Ioc }) {
  return <>
    {ioc.changed_at && <span className="chip changed" data-changed title={`A re-check found a change at ${fmtTime(ioc.changed_at)}`}>changed</span>}
    {ioc.unseen_hits > 0 && <span className="chip">{ioc.unseen_hits} unseen {ioc.unseen_hits === 1 ? 'hit' : 'hits'}</span>}
  </>
}

/** IocList is the table of tracked indicators with its filters, paging, bulk actions and exports. */
export default function IocList({ summary }: { summary: Summary }) {
  const [filters, setFilters] = useState<Filters>(NONE), [offset, setOffset] = useState(0), [selected, setSelected] = useState<Set<number>>(new Set()), [message, setMessage] = useState(''), [archiving, setArchiving] = useState(false)
  const client = useQueryClient()
  const query = useIocRead<List>(`iocs?${params(filters, offset)}`, 10_000)
  const rows = query.data?.iocs ?? []
  const chosen = rows.filter(r => selected.has(r.id)).map(r => r.id)
  const total = query.data?.total
  // A page emptied by an archive or delete moves back to the last page that still has rows.
  useEffect(() => { if (total !== undefined && offset > 0 && offset >= total) { setOffset(Math.max(0, Math.floor((total - 1) / PAGE) * PAGE)); setSelected(new Set()) } }, [total, offset])
  const act = useMutation({
    mutationFn: (action: 'recheck' | 'archive' | 'unarchive') => api<{ changed: number; queued?: number; not_shared?: number }>('ioc-tracker/iocs/bulk-action', 'POST', { ids: chosen, action }),
    onSuccess: (out, action) => {
      setArchiving(false)
      setMessage(action === 'recheck' ? `Re-check queued for ${out.queued}; ${out.not_shared} not shared (nothing is sent for them).` : `${action === 'archive' ? 'Archived' : 'Unarchived'} ${out.changed}.`)
      setSelected(new Set())
      void client.invalidateQueries({ queryKey: IOC_KEY })
    },
    onError: e => setMessage(e.message),
  })
  function set(patch: Partial<Filters>) { setFilters({ ...filters, ...patch }); setOffset(0); setSelected(new Set()) }
  function page(to: number) { setOffset(to); setSelected(new Set()) }
  function toggle(id: number) { const next = new Set(selected); if (!next.delete(id)) next.add(id); setSelected(next) }
  async function exportAs(ext: 'csv' | 'stix.json') { setMessage((await downloadExport(ext, params(filters))) ? `Exported ${ext === 'csv' ? 'CSV' : 'STIX'}.` : 'Export failed.') }
  const select = (label: string, key: keyof Filters, options: [string, string][]) =>
    <label>{label} <select aria-label={label} value={filters[key]} onChange={e => set({ [key]: e.target.value })}>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
  const text = (label: string, key: keyof Filters) => <label>{label} <input value={filters[key]} maxLength={200} onChange={e => set({ [key]: e.target.value })} /></label>

  return <section className="panel" aria-label="Tracked indicators">
    <h3>Tracked indicators</h3>
    <div className="row" role="group" aria-label="Filters">
      {text('Search', 'q')}
      {select('Type', 'type', [['', 'Any'], ...summary.types.map((t): [string, string] => [t, t])])}
      {text('Tag', 'tag')}
      {text('Case', 'case')}
      {select('Share', 'share', [['', 'Any'], ['true', 'Shared'], ['false', 'Not shared']])}
      {select('Status', 'status', [['active', 'Active'], ['archived', 'Archived'], ['all', 'All']])}
      {select('Sort by', 'sort', SORTS)}
      {select('Order', 'order', [['desc', 'Descending'], ['asc', 'Ascending']])}
    </div>
    <div className="row ioc-bulk" role="group" aria-label="Selected indicators">
      <span>{chosen.length} selected</span>
      <button disabled={chosen.length === 0 || act.isPending} onClick={() => act.mutate('recheck')}>Re-check</button>
      <button disabled={chosen.length === 0 || act.isPending} onClick={() => setArchiving(true)}>Archive</button>
      <button disabled={chosen.length === 0 || act.isPending} onClick={() => act.mutate('unarchive')}>Unarchive</button>
      <span className="spacer" />
      <button onClick={() => void exportAs('csv')}>Export CSV</button>
      <button onClick={() => void exportAs('stix.json')}>Export STIX 2.1</button>
    </div>
    {archiving && chosen.length > 0 && <div role="alertdialog" aria-label="Archive indicators" className="panel row">
      <span>Archive {chosen.length} selected {chosen.length === 1 ? 'indicator' : 'indicators'}? Re-checks stop until you unarchive.</span>
      <button className="danger" autoFocus disabled={act.isPending} onClick={() => act.mutate('archive')}>Archive now</button>
      <button onClick={() => setArchiving(false)}>Cancel</button>
    </div>}
    <p role="status" className="muted">{message}</p>
    {query.isError ? <p role="alert" className="error">The list could not be loaded: {query.error.message}. <button onClick={() => void query.refetch()}>Retry</button></p>
      : !query.data ? <p>Loading…</p>
      : rows.length === 0 ? <p className="muted">No tracked indicators match.</p>
      : <div className="ioc-scroll"><table className="grid-table" aria-label="Tracked indicators">
        <thead><tr>
          <th><input type="checkbox" aria-label="Select all on this page" checked={chosen.length === rows.length} onChange={e => setSelected(new Set(e.target.checked ? rows.map(r => r.id) : []))} /></th>
          <th>Indicator</th><th>Type</th><th>Tags</th><th>Feeds</th><th>Sources</th><th>Added</th><th>Last checked</th><th>Share</th><th>Status</th>
        </tr></thead>
        <tbody>{rows.map(r => <tr key={r.id} data-ioc={r.id}>
          <td><input type="checkbox" aria-label={`Select ${r.display}`} checked={selected.has(r.id)} onChange={() => toggle(r.id)} /></td>
          <td><Value text={r.display} /> <Flags ioc={r} /> <a href={iocHref(r.id)} aria-label={`Details of ${r.display}`} onClick={e => inApp(e, () => openIoc(r.id))}>Details</a></td>
          <td>{r.type}</td>
          <td>{r.tags.map(t => <span key={t} className="chip">{t}</span>)}</td>
          <td data-seen={r.seen_in_feed_items}>seen in {r.seen_in_feed_items} feed {r.seen_in_feed_items === 1 ? 'item' : 'items'}</td>
          <td data-flagged={r.sources_flagged} data-checked={r.sources_checked}>flagged by {r.sources_flagged} of {r.sources_checked} sources checked</td>
          <td>{fmtTime(r.added_at)}</td><td>{fmtTime(r.last_checked_at)}</td>
          <td>{r.share ? 'Shared' : 'Not shared'}</td><td>{r.status}</td>
        </tr>)}</tbody>
      </table></div>}
    {query.data && <div className="row">
      <button disabled={offset === 0} onClick={() => page(Math.max(0, offset - PAGE))}>Previous page</button>
      <span data-total={query.data.total}>{query.data.total === 0 ? 0 : offset + 1}–{offset + rows.length} of {query.data.total}</span>
      <button disabled={offset + PAGE >= query.data.total} onClick={() => page(offset + PAGE)}>Next page</button>
    </div>}
  </section>
}
