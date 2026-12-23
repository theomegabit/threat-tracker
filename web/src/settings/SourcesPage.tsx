import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, ApiError } from '../api'
import { queryClient } from '../sync'
import SecretField from '../integrations/SecretField'
import { SETTINGS_KEY } from './types'

interface SourceState {
  health: string; consecutive_failures: number; next_run_at: string | null; last_success_at: string | null
  last_run_status: string | null; last_run_error: string | null; last_run_items_new: number | null; last_run_items_dup: number | null
}
interface Mapping { items: string; title: string; link: string; published: string; body: string }
interface Source {
  id: string; name: string; type: string; url: string; enabled: boolean; interval: string; tags: string[]; trust: number
  auth?: { header: string; value?: string; secret: { set: boolean; kind?: string } }; mapping?: Mapping; notes?: string; state?: SourceState
}
interface SourcesData { sources: Source[]; secrets_provider: string }
const KEY = [...SETTINGS_KEY, 'sources'] as const
const TYPES = ['feed', 'cisa-kev', 'nvd-cve', 'github-advisories', 'json-api']
const EMPTY_MAPPING: Mapping = { items: '', title: '', link: '', published: '', body: '' }

const when = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : 'never')

interface Draft { id: string; name: string; type: string; url: string; enabled: boolean; interval: string; trust: string; tags: string; notes: string; mapping: Mapping; header: string; value: string }
const blank = (): Draft => ({ id: '', name: '', type: 'feed', url: '', enabled: false, interval: '1h', trust: '3', tags: '', notes: '', mapping: { ...EMPTY_MAPPING }, header: '', value: '' })
const draftOf = (s: Source): Draft => ({ id: s.id, name: s.name, type: s.type, url: s.url, enabled: s.enabled, interval: s.interval, trust: String(s.trust), tags: s.tags.join(', '), notes: s.notes ?? '', mapping: { ...EMPTY_MAPPING, ...s.mapping }, header: s.auth?.header ?? '', value: s.auth?.value ?? '' })

function body(d: Draft, existing?: Source) {
  return {
    id: d.id, name: d.name, type: d.type, url: d.url, enabled: d.enabled, interval: d.interval, trust: Number(d.trust),
    tags: d.tags.split(',').map(t => t.trim()).filter(Boolean), notes: d.notes,
    // The credential keeps the reference it has; the page never shows it and never takes a secret.
    ...(existing?.auth ? { auth: { header: d.header, value: d.value, secret: '' /* empty keeps the stored credential */ } } : {}),
    ...(d.type === 'json-api' ? { mapping: d.mapping } : {}),
  }
}

function SourceForm({ initial, existing, index, provider, onDone }: { initial: Draft; existing?: Source; index?: number; provider: string; onDone: () => void }) {
  const [d, setD] = useState(initial), [busy, setBusy] = useState(false), [error, setError] = useState('')
  const set = (patch: Partial<Draft>) => setD(x => ({ ...x, ...patch }))
  async function submit() {
    setBusy(true); setError('')
    try {
      if (existing) await api(`sources/${existing.id}`, 'PUT', body(d, existing))
      else await api('sources', 'POST', body(d))
      await queryClient.invalidateQueries({ queryKey: KEY })
      onDone()
    } catch (e) {
      const issues = e instanceof ApiError && Array.isArray(e.body.issues) ? (e.body.issues as { path: string; message: string }[]).map(i => `${i.path}: ${i.message}`).join('; ') : ''
      setError(issues || (e as Error).message)
    } finally { setBusy(false) }
  }
  return <form className="source-form" aria-label={existing ? `Edit ${existing.name}` : 'Add a source'} onSubmit={e => { e.preventDefault(); void submit() }}>
    <div className="field"><label htmlFor="src-id">Id</label><input id="src-id" value={d.id} readOnly={!!existing} required pattern="[a-z0-9][a-z0-9-]{0,62}" onChange={e => set({ id: e.target.value })} /><small>Lower-case letters, digits and dashes. <code>sources[].id</code></small></div>
    <div className="field"><label htmlFor="src-name">Name</label><input id="src-name" value={d.name} required onChange={e => set({ name: e.target.value })} /></div>
    <div className="field"><label htmlFor="src-type">Type</label><select id="src-type" value={d.type} onChange={e => set({ type: e.target.value })}>{TYPES.map(t => <option key={t} value={t}>{t}</option>)}</select></div>
    <div className="field"><label htmlFor="src-url">URL</label><input id="src-url" type="text" inputMode="url" value={d.url} required onChange={e => set({ url: e.target.value })} /></div>
    <div className="field"><label htmlFor="src-interval">Poll every</label><input id="src-interval" value={d.interval} required onChange={e => set({ interval: e.target.value })} /><small>From 1m to 7d, like 30m or 6h.</small></div>
    <div className="field"><label htmlFor="src-trust">Trust (1 to 5)</label><input id="src-trust" type="number" min={1} max={5} value={d.trust} onChange={e => set({ trust: e.target.value })} /></div>
    <div className="field"><label htmlFor="src-tags">Tags</label><input id="src-tags" value={d.tags} onChange={e => set({ tags: e.target.value })} /><small>Separated by commas.</small></div>
    <div className="field"><label htmlFor="src-notes">Notes</label><input id="src-notes" value={d.notes} onChange={e => set({ notes: e.target.value })} /></div>
    <div className="field"><label htmlFor="src-enabled"><input id="src-enabled" type="checkbox" checked={d.enabled} onChange={e => set({ enabled: e.target.checked })} /> Enabled</label></div>
    {d.type === 'json-api' && <fieldset className="mapping"><legend>Field mapping (JSON paths)</legend>
      {(['items', 'title', 'link', 'published', 'body'] as const).map(k => <div className="field" key={k}><label htmlFor={`src-map-${k}`}>{k}</label><input id={`src-map-${k}`} value={d.mapping[k]} onChange={e => set({ mapping: { ...d.mapping, [k]: e.target.value } })} /></div>)}
    </fieldset>}
    {existing?.auth && index !== undefined && <fieldset className="credential"><legend>Credential</legend>
      <div className="field"><label htmlFor="src-auth-header">Header name</label><input id="src-auth-header" value={d.header} onChange={e => set({ header: e.target.value })} /></div>
      <div className="field"><label htmlFor="src-auth-value">Header value template</label><input id="src-auth-value" value={d.value} onChange={e => set({ value: e.target.value })} /><small>Where the secret goes in the header value, written as the placeholder the config uses.</small></div>
      <SecretField path={`sources[${index}].auth.secret`} label="Credential" state={existing.auth.secret} provider={provider} onChanged={() => void queryClient.invalidateQueries({ queryKey: KEY })} />
    </fieldset>}
    {!existing && <p className="muted">A credential is added by putting its reference in the config file (<code>sources[].auth.secret</code>); once it is there, edit the source to store or replace its key here.</p>}
    <p className="path-note">Config file: <code>sources[{index ?? 'n'}]</code></p>
    <div className="actions"><button type="submit" disabled={busy}>{existing ? 'Save source' : 'Add source'}</button>{' '}<button type="button" onClick={onDone}>Cancel</button>
      {error && <span role="alert" className="error"> {error}</span>}</div>
  </form>
}

function Row({ s, index, onEdit }: { s: Source; index: number; onEdit: (i: number) => void }) {
  const [busy, setBusy] = useState(false), [message, setMessage] = useState(''), [confirm, setConfirm] = useState(false)
  async function act(label: string, fn: () => Promise<unknown>) {
    setBusy(true); setMessage('')
    try { await fn(); setMessage(label); await queryClient.invalidateQueries({ queryKey: KEY }) } catch (e) { setMessage((e as Error).message) } finally { setBusy(false); setConfirm(false) }
  }
  const st = s.state
  return <tr data-source={s.id}>
    <td><strong>{s.name}</strong> <span className={`badge ${s.enabled ? 'on' : 'off'}`} data-enabled>{s.enabled ? 'On' : 'Off'}</span><br /><code>{s.id}</code></td>
    <td>{s.type}<br /><span className="muted">every {s.interval}</span></td>
    <td><span className={`badge health-${st?.health ?? 'unknown'}`} data-health>{st?.health ?? 'not run yet'}</span>
      {st && st.consecutive_failures > 0 && <span className="muted"> {st.consecutive_failures} failed in a row</span>}
      <br /><span className="muted">Last run: {st?.last_run_status ?? 'never'}{st?.last_run_items_new != null ? `, ${st.last_run_items_new} new, ${st.last_run_items_dup} seen before` : ''}</span>
      {st?.last_run_error && <><br /><span className="error">{st.last_run_error}</span></>}
      <br /><span className="muted">Last success: {when(st?.last_success_at)}</span></td>
    <td className="row-actions">
      <button type="button" disabled={busy} onClick={() => void act(s.enabled ? 'Disabled' : 'Enabled', () => api(`sources/${s.id}/${s.enabled ? 'disable' : 'enable'}`, 'POST', {}))}>{s.enabled ? 'Disable' : 'Enable'}</button>{' '}
      <button type="button" disabled={busy || !s.enabled} title={s.enabled ? undefined : 'Enable the source first'} onClick={() => void act('Queued: the worker starts it within a second', () => api(`sources/${s.id}/poll`, 'POST', {}))}>Poll now</button>{' '}
      <button type="button" disabled={busy} onClick={() => onEdit(index)}>Edit</button>{' '}
      {confirm
        ? <><button type="button" disabled={busy} onClick={() => void act('Deleted', () => api(`sources/${s.id}`, 'DELETE', {}))}>Confirm delete</button> <button type="button" onClick={() => setConfirm(false)}>Keep</button></>
        : <button type="button" disabled={busy} onClick={() => setConfirm(true)}>Delete</button>}
      {message && <span role="status" className="message"> {message}</span>}
    </td>
  </tr>
}

/** SourcesPage lists the sources with their health and edits them through /api/sources (design §5.1, §8.5). */
export default function SourcesPage() {
  const query = useQuery({ queryKey: KEY, queryFn: () => api<SourcesData>('sources', 'GET', undefined, true), refetchInterval: 5000 })
  const [editing, setEditing] = useState<number | 'new' | null>(null)
  if (query.isError) return <section className="settings-block"><h2>Sources</h2><p role="alert">The sources could not be loaded: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p></section>
  if (!query.data) return <section className="settings-block"><h2>Sources</h2><p>Loading…</p></section>
  const { sources, secrets_provider: provider } = query.data
  const editingSource = typeof editing === 'number' ? sources[editing] : undefined
  return <section className="settings-block sources-page" aria-label="Sources">
    <h2>Sources</h2>
    <p className="muted">The feeds and APIs the worker polls. A source is off until you turn it on. These settings are <code>sources</code> in the config file; editing the file by hand works too.</p>
    <p className="path-note">Config file: <code>sources</code></p>
    {editing === null && <p><button type="button" onClick={() => setEditing('new')}>Add a source</button></p>}
    {editing === 'new' && <SourceForm initial={blank()} provider={provider} onDone={() => setEditing(null)} />}
    {editingSource && <SourceForm key={editingSource.id} initial={draftOf(editingSource)} existing={editingSource} index={editing as number} provider={provider} onDone={() => setEditing(null)} />}
    {sources.length === 0 ? <p>No sources are configured.</p> : <div className="table-wrap"><table className="settings-table"><caption className="visually-hidden">Sources</caption>
      <thead><tr><th scope="col">Source</th><th scope="col">Type</th><th scope="col">Health</th><th scope="col">Actions</th></tr></thead>
      <tbody>{sources.map((s, i) => <Row key={s.id} s={s} index={i} onEdit={setEditing} />)}</tbody>
    </table></div>}
  </section>
}
