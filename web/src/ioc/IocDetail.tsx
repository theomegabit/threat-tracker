import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../api'
import { broken } from '../item/broken'
import { inApp, openIoc } from './route'
import { openItem } from '../item/route'
import { fmtTime } from '../widgets/data'
import { defang, IOC_KEY, useIocRead } from './data'
import { Flags } from './IocList'
import TrackButton from './TrackButton'
import type { Detail, Ioc, Lookup, Summary } from './types'
import Value from './Value'

const verdictText = (l: { verdict: string | null; score: number | null }) => `${l.verdict ?? 'no verdict'}${l.score === null ? '' : ` · score ${l.score}`}`
const list = (v: string[]) => (v.length === 0 ? 'none' : v.join(', '))

/** changes says what differs from the previous successful answer of the same provider. */
function changes(now: Lookup, before: Lookup | undefined): string[] {
  if (!before || now.error !== null || broken('ioc-history-flat')) return []
  const out: string[] = []
  if (now.verdict !== before.verdict) out.push(`verdict ${before.verdict ?? 'none'} → ${now.verdict ?? 'none'}`)
  if (now.score !== before.score) out.push(`score ${before.score ?? 'none'} → ${now.score ?? 'none'}`)
  for (const [name, a, b] of [['tag', now.tags, before.tags], ['related', now.related.map(defang), before.related.map(defang)]] as const) {
    for (const v of a.filter(x => !b.includes(x))) out.push(`${name} added: ${v}`)
    for (const v of b.filter(x => !a.includes(x))) out.push(`${name} removed: ${v}`)
  }
  return out
}

interface Change { tags: string[]; notes: string; case_name: string; recheck_interval: string; share: boolean; status: Ioc['status'] }

/** Edit holds the save, so its answer outlives the fields: they start again from the server's values whenever those change. */
function Edit({ ioc }: { ioc: Ioc }) {
  const client = useQueryClient()
  const save = useMutation({
    mutationFn: (change: Change) => api(`ioc-tracker/iocs/${ioc.id}`, 'PATCH', change),
    onSuccess: () => client.invalidateQueries({ queryKey: IOC_KEY }),
  })
  return <EditForm key={JSON.stringify([ioc.tags, ioc.notes, ioc.case_name, ioc.recheck_interval, ioc.share, ioc.status])} ioc={ioc} busy={save.isPending}
    saved={save.isSuccess} error={save.error?.message} onSave={change => save.mutate(change)} />
}

function EditForm({ ioc, busy, saved, error, onSave }: { ioc: Ioc; busy: boolean; saved: boolean; error?: string; onSave: (c: Change) => void }) {
  const [tags, setTags] = useState(ioc.tags.join('\n')), [ask, setAsk] = useState<Change | null>(null), [notes, setNotes] = useState(ioc.notes ?? ''), [caseName, setCase] = useState(ioc.case_name ?? '')
  const [interval, setInterval] = useState(ioc.recheck_interval), [share, setShare] = useState(ioc.share), [status, setStatus] = useState(ioc.status)
  return <form className="panel ioc-fields" aria-label="Edit indicator" onSubmit={e => {
    e.preventDefault()
    // One tag per line: a tag may hold a comma but never a line break (the server refuses control characters in tags).
    const change: Change = { tags: tags.split('\n').map(t => t.trim()).filter(t => t !== ''), notes, case_name: caseName, recheck_interval: interval.trim(), share, status }
    if (status === 'archived' && ioc.status !== 'archived') setAsk(change)
    else onSave(change)
  }}>
    <label>Tags (one per line) <textarea value={tags} rows={3} onChange={e => setTags(e.target.value)} /></label>
    <label>Case <input value={caseName} maxLength={200} onChange={e => setCase(e.target.value)} /></label>
    <label className="ioc-block">Notes <textarea value={notes} rows={3} maxLength={4000} onChange={e => setNotes(e.target.value)} /></label>
    <label>Re-check every <input value={interval} size={6} required onChange={e => setInterval(e.target.value)} /></label>
    <label className="check"><input type="checkbox" checked={share} onChange={e => setShare(e.target.checked)} />Share with lookup providers</label>
    <label>Status <select aria-label="Status" value={status} onChange={e => setStatus(e.target.value as Ioc['status'])}><option value="active">active</option><option value="archived">archived</option></select></label>
    <button className="primary" disabled={busy}>Save changes</button>
    {ask && <div role="alertdialog" aria-label="Archive indicator" className="panel row">
      <span>Archive this indicator? Re-checks stop until you set it active again.</span>
      <button type="button" className="danger" autoFocus disabled={busy} onClick={() => { onSave(ask); setAsk(null) }}>Archive and save</button>
      <button type="button" onClick={() => setAsk(null)}>Cancel</button>
    </div>}
    <span role="status" className="muted">{saved ? 'Saved.' : ''}</span>
    {error && <span role="alert" className="error">{error}</span>}
  </form>
}

function Actions({ ioc }: { ioc: Ioc }) {
  const client = useQueryClient()
  const [confirming, setConfirming] = useState(false), [message, setMessage] = useState('')
  const recheck = useMutation({
    mutationFn: () => api<{ queued: number }>('ioc-tracker/iocs/bulk-action', 'POST', { ids: [ioc.id], action: 'recheck' }),
    onSuccess: out => { setMessage(out.queued === 1 ? 'Re-check queued.' : 'Not queued: only an active, shared indicator is looked up.'); void client.invalidateQueries({ queryKey: IOC_KEY }) },
    onError: e => setMessage(e.message),
  })
  const remove = useMutation({
    mutationFn: () => api(`ioc-tracker/iocs/${ioc.id}`, 'DELETE', {}),
    onSuccess: () => { openIoc(); client.removeQueries({ queryKey: [...IOC_KEY, `iocs/${ioc.id}`] }); void client.invalidateQueries({ queryKey: IOC_KEY }) },
    onError: e => setMessage(e.message),
  })
  const off = !ioc.share ? 'not shared: nothing about it is sent' : ioc.status !== 'active' ? 'archived' : undefined
  return <>
    <div className="row" role="group" aria-label="Indicator actions">
      <button disabled={off !== undefined || recheck.isPending} title={off} onClick={() => recheck.mutate()}>Re-check now</button>
      <button className="danger" onClick={() => (broken('ioc-delete-noconfirm') ? remove.mutate() : setConfirming(true))}>Delete</button>
      {off && <span className="muted">Re-check is off: {off}.</span>}
      <span role="status" className="muted">{message}</span>
    </div>
    {confirming && <div role="alertdialog" aria-label="Delete indicator" className="panel row">
      <span>Delete <Value text={ioc.display} /> with its history and hits?</span>
      <button className="danger" autoFocus disabled={remove.isPending} onClick={() => remove.mutate()}>Delete for good</button>
      <button onClick={() => setConfirming(false)}>Cancel</button>
    </div>}
  </>
}

function ItemLink({ id, title }: { id: number; title: string }) {
  return <a href={`/items/${id}`} onClick={e => inApp(e, () => openItem(id))}>{title}</a>
}

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return <section className="panel" aria-label={title}><h3>{title}</h3>{children}</section>
}
const Later = ({ title, text }: { title: string; text: string }) => <Panel title={title}><p className="muted" data-placeholder>Not available yet. {text}</p></Panel>

function Reputation({ l }: { l: Lookup }) {
  const link = l.link !== null && /^https:\/\//i.test(l.link) ? l.link : null // a provider's page is https only
  return <div className="ioc-provider" data-provider={l.provider}>
    <h4>{l.provider} <span className="muted">checked {fmtTime(l.checked_at)}</span></h4>
    {l.error !== null ? <p className="error">The last lookup failed: {l.error}</p> : <>
      <p data-verdict={l.verdict ?? ''}>Verdict: {verdictText(l)}</p>
      <p>Tags: {list(l.tags)}</p>
      <p>Related: {list(l.related.map(defang))}</p>
      <p className="muted">First seen {l.first_seen ? fmtTime(l.first_seen) : 'unknown'} · last seen {l.last_seen ? fmtTime(l.last_seen) : 'unknown'}</p>
      {link && <p><a href={link} target="_blank" rel="noopener noreferrer">Open the {l.provider} report</a></p>}
    </>}
  </div>
}

/** IocDetail is one tracked indicator with the panels of design §8.6, in their order. */
export default function IocDetail({ id, summary }: { id: number; summary: Summary }) {
  const client = useQueryClient()
  const query = useIocRead<Detail>(`iocs/${id}`, 5_000)
  const seen = useMutation({
    mutationFn: (ids: number[]) => api('ioc-tracker/hits/seen', 'POST', { ids }),
    onSuccess: () => { void client.invalidateQueries({ queryKey: IOC_KEY }); void client.invalidateQueries({ queryKey: ['widget', 'ioc-hits'] }) },
  })
  const back = <p><button onClick={() => openIoc()}>Back to the list</button></p>
  if (query.isError && !query.data) return <>{back}<p role="alert" className="error">This indicator could not be loaded: {query.error.message}.</p></>
  const d = query.data
  if (!d) return <p>Loading…</p>
  const { ioc } = d
  const unseen = d.hits.filter(h => !h.seen).map(h => h.id)
  const latest = Object.values(d.latest).sort((a, b) => a.provider.localeCompare(b.provider))
  const related = [...new Set(latest.flatMap(l => l.related))]
  const off = !summary.enabled ? 'the IOC Tracker is switched off' : undefined
  return <article aria-label="Indicator detail" data-ioc={ioc.id}>
    {back}
    <h2><Value text={ioc.display} /> <Flags ioc={ioc} /></h2>
    <p className="muted">{ioc.type} · {ioc.share ? 'shared' : 'not shared'} · {ioc.status} · added {fmtTime(ioc.added_at)} · last checked {fmtTime(ioc.last_checked_at)}</p>
    <Edit ioc={ioc} />
    <Actions ioc={ioc} />

    <Panel title="Hits">
      {d.hits.length === 0 ? <p className="muted">No hits yet.</p> : <>
        {unseen.length > 0 && <button disabled={seen.isPending} onClick={() => seen.mutate(unseen)}>Mark {unseen.length} seen</button>}
        <ul className="rows">{d.hits.map(h => <li key={h.id} data-hit={h.kind} data-seen={h.seen}>
          <span>{h.seen ? '' : <span className="chip changed">new</span>} {h.kind === 'feed-mention' ? 'Seen in a feed item' : 'Lookup result changed'}
            {h.item && <>: <ItemLink id={h.item.id} title={h.item.title} /></>}
            {h.lookup && <>: {h.lookup.provider} now says {verdictText(h.lookup)}</>}</span>
          <span className="meta">{fmtTime(h.at)}</span>
        </li>)}</ul>
      </>}
    </Panel>

    <Panel title="In your feeds">
      {d.feed_items.length === 0 ? <p className="muted">No collected item mentions it.</p>
        : <ul className="rows">{d.feed_items.map(i => <li key={i.id}><ItemLink id={i.id} title={i.title} /><span className="meta">{i.source}</span></li>)}</ul>}
    </Panel>
    <Panel title="Reputation">
      {latest.length === 0 ? <p className="muted">{ioc.share ? 'No lookup has been made yet. Only enabled lookup providers are asked.' : 'Not shared: nothing about it is sent to any provider.'}</p>
        : latest.map(l => <Reputation key={l.provider} l={l} />)}
    </Panel>
    <Panel title="Infrastructure"><p className="muted">Registration data, certificates and open ports are shown per provider under Reputation.</p></Panel>
    {ioc.type === 'email' && <Panel title="Breaches"><p className="muted">Breach results are shown under Reputation (Have I Been Pwned).</p></Panel>}
    <Later title="Web mentions" text="Web mentions come with the web-search integration (#29)." />
    <Later title="Discussion" text="Searching discussion sites for indicators is not built yet." />
    <Panel title="History">
      {d.lookups.length === 0 ? <p className="muted">No lookups yet.</p> : <ol className="rows">{d.lookups.map((l, i) => {
        const diff = changes(l, d.lookups.slice(i + 1).find(x => x.provider === l.provider && x.error === null))
        return <li key={l.id} data-lookup={l.id} data-changed={diff.length > 0} className={diff.length > 0 ? 'ioc-changed' : undefined}>
          <span>{fmtTime(l.checked_at)} · {l.provider} · {l.error !== null ? `failed: ${l.error}` : verdictText(l)}</span>
          {diff.length > 0 && <span className="ioc-diff">Changed: {diff.join('; ')}</span>}
        </li>
      })}</ol>}
    </Panel>
    <Panel title="Related indicators">
      {related.length === 0 ? <p className="muted">None in the latest results.</p> : <>
        <p className="muted">Nothing is tracked until you choose it.</p>
        <ul className="rows">{related.map(r => <li key={r} data-related><span><Value text={defang(r)} /> <TrackButton value={r} display={defang(r)} off={off} /></span></li>)}</ul>
      </>}
    </Panel>
  </article>
}
