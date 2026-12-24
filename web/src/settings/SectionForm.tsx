import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, ApiError } from '../api'
import { queryClient } from '../sync'
import { SETTINGS_KEY } from './types'
import type { SettingField, SettingsData } from './types'

/** A draft holds every field as text (a checkbox as true/false), so "unsaved" is a plain comparison. */
type Draft = Record<string, string | boolean>
const UNITS = ['s', 'm', 'h', 'd', 'w', 'y'] as const

function toDraft(data: SettingsData): Draft {
  const d: Draft = {}
  for (const f of data.fields) {
    const v = data.values[f.key]
    d[f.key] = f.kind === 'bool' ? v === true : f.kind === 'list' ? ((v as string[] | undefined) ?? []).join('\n') : v == null ? '' : String(v)
  }
  return d
}
const same = (a: Draft, b: Draft) => JSON.stringify(a) === JSON.stringify(b)

/** valueOf is the JSON value a save sends for one field. */
function valueOf(f: SettingField, v: string | boolean): unknown {
  if (f.kind === 'bool') return v === true
  if (f.kind === 'list') return String(v).split('\n').map(s => s.trim()).filter(Boolean)
  if (f.kind === 'number' || f.kind === 'int') { const n = Number(v); return String(v).trim() !== '' && Number.isFinite(n) ? n : String(v) }
  return String(v)
}
function show(v: string | boolean | undefined): string {
  return typeof v === 'boolean' ? (v ? 'on' : 'off') : (v ?? '').replace(/\n/g, ', ') || '(empty)'
}

function DurationInput({ id, label, value, onChange }: { id: string; label: string; value: string; onChange: (v: string) => void }) {
  const m = /^(\d*)([a-z]?)$/.exec(value)
  const amount = m ? m[1] : ''
  const unit = m && (UNITS as readonly string[]).includes(m[2]) ? m[2] : 'd'
  return <span className="duration">
    <input id={id} type="number" min={0} step={1} value={amount} onChange={e => onChange(e.target.value + unit)} />
    <select aria-label={`${label}: unit`} value={unit} onChange={e => onChange(amount + e.target.value)}>
      {UNITS.map(u => <option key={u} value={u}>{{ s: 'seconds', m: 'minutes', h: 'hours', d: 'days', w: 'weeks', y: 'years' }[u]}</option>)}
    </select>
  </span>
}

/**
 * SectionForm is one settings section edited through GET/PUT /api/settings/{section}:
 * the fields come from the server (with their bounds), a save sends only what
 * changed with the file version the form is based on, and a hand edit of the
 * file replaces the form unless it holds unsaved edits. A save made against a
 * file that changed meanwhile is refused (409); the form keeps its edits and
 * says so.
 */
export default function SectionForm({ section, title, intro, restartNote, onSaved, endpoint }: { section: string; title: string; intro?: string; restartNote?: string; onSaved?: () => void; endpoint?: string }) {
  const url = endpoint ?? `settings/${section}`
  const query = useQuery({ queryKey: [...SETTINGS_KEY, section], queryFn: () => api<SettingsData>(url, 'GET', undefined, true) })
  const data = query.data
  const [draft, setDraft] = useState<Draft | null>(null)
  const [message, setMessage] = useState(''), [busy, setBusy] = useState(false), [conflict, setConflict] = useState(false)
  const [problems, setProblems] = useState<Record<string, string>>({})
  const saved = data ? toDraft(data) : null
  const base = useRef<Draft | null>(null)
  const draftHash = useRef('')
  // A change that came from outside (a hand edit, another tab) replaces the form unless it has unsaved edits.
  useEffect(() => {
    if (!data) return
    const next = toDraft(data), prev = base.current // read now: the updater below may run after base.current has moved on
    setDraft(d => (d === null || (prev !== null && same(d, prev)) ? next : d))
    base.current = next
  }, [data])
  const dirty = !!draft && !!saved && !same(draft, saved)
  // The file version the draft is based on follows the latest file only while there are no unsaved edits, so saving a stale draft is refused (409) rather than overwriting a hand edit.
  useEffect(() => { if (data && !dirty) draftHash.current = data.hash }, [data, dirty])

  if (query.isError) return <section className="settings-block"><h2>{title}</h2><p role="alert">The settings could not be loaded: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p></section>
  if (!data || !draft || !saved) return <section className="settings-block"><h2>{title}</h2><p>Loading…</p></section>

  const set = (key: string, v: string | boolean) => { setDraft(d => ({ ...(d as Draft), [key]: v })); setMessage('') }
  async function save(baseHash: string) {
    const d = draft as Draft
    const values: Record<string, unknown> = {}
    for (const f of (data as SettingsData).fields) if (d[f.key] !== (saved as Draft)[f.key]) values[f.key] = valueOf(f, d[f.key])
    setBusy(true); setMessage(''); setProblems({}); setConflict(false)
    try {
      const r = await api<{ status: string }>(url, 'PUT', { base: baseHash, values })
      setMessage(r.status === 'unchanged' ? 'Nothing to change.' : 'Saved')
      await queryClient.invalidateQueries({ queryKey: [...SETTINGS_KEY, section] })
      onSaved?.()
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        // Keep the edits; show what the file holds now beside them.
        setConflict(true)
        await queryClient.invalidateQueries({ queryKey: [...SETTINGS_KEY, section] })
      } else if (e instanceof ApiError && Array.isArray(e.body.issues)) {
        const by: Record<string, string> = {}
        for (const i of e.body.issues as { path: string; message: string }[]) by[i.path] = i.message
        setProblems(by)
        setMessage('Not saved: fix the marked fields.')
      } else setMessage((e as Error).message)
    } finally { setBusy(false) }
  }
  const latest = data.hash

  return <section className="settings-block" aria-label={title} data-section={section}>
    <h2>{title}</h2>
    {intro && <p className="muted">{intro}</p>}
    <p className="path-note">Config file: {data.fields.map((f, i) => <span key={f.path}>{i > 0 && ', '}<code>{f.path}</code></span>)}</p>
    {restartNote && <p className="muted">{restartNote}</p>}
    {conflict && <div role="alert" className="conflict" data-conflict>
      <p>The config file changed after you opened this page, so nothing was saved. Your edits are kept below; each changed field shows what the file holds now.</p>
      <button type="button" disabled={busy} onClick={() => void save(latest)}>Save my edits over the file</button>{' '}
      <button type="button" disabled={busy} onClick={() => { setDraft(toDraft(data)); setConflict(false); setMessage('') }}>Discard my edits</button>
    </div>}
    <form className="settings-form" noValidate onSubmit={e => { e.preventDefault(); void save(draftHash.current) }}>
      {data.fields.map(f => {
        const id = `set-${section}-${f.key.replace(/\./g, '-')}`
        const v = draft[f.key]
        const range = f.min && f.max ? `${f.min} to ${f.max}` : f.max_items ? `up to ${f.max_items} entries of ${f.max_len} characters` : ''
        const problem = problems[f.path]
        return <div className="field" key={f.key} data-field={f.path}>
          {f.kind === 'bool'
            ? <label htmlFor={id}><input id={id} type="checkbox" checked={v === true} onChange={e => set(f.key, e.target.checked)} /> {f.label}</label>
            : <label htmlFor={id}>{f.label}</label>}
          {f.kind === 'duration' && <DurationInput id={id} label={f.label} value={String(v)} onChange={x => set(f.key, x)} />}
          {f.kind === 'number' && <input id={id} type="number" step="0.05" min={f.min} max={f.max} value={String(v)} onChange={e => set(f.key, e.target.value)} />}
          {f.kind === 'int' && <input id={id} type="number" step="1" min={f.min} max={f.max} value={String(v)} onChange={e => set(f.key, e.target.value)} />}
          {f.kind === 'enum' && <select id={id} value={String(v)} onChange={e => set(f.key, e.target.value)}>{(f.options ?? []).map(o => <option key={o} value={o}>{o}</option>)}</select>}
          {f.kind === 'list' && <textarea id={id} rows={6} spellCheck={false} value={String(v)} onChange={e => set(f.key, e.target.value)} />}
          <small>{[f.help, range && `Allowed: ${range}.`].filter(Boolean).join(' ')} <code>{f.path}</code></small>
          {problem && <small role="alert" className="error">{problem}</small>}
          {conflict && v !== saved[f.key] && <small className="file-now" data-file-now>The file now has: {show(saved[f.key])}</small>}
        </div>
      })}
      <div className="actions">
        <button type="submit" disabled={busy || !dirty}>Save</button>{' '}
        <button type="button" disabled={busy || !dirty} onClick={() => { setDraft(saved); setProblems({}); setConflict(false); setMessage('') }}>Discard changes</button>
        {message && <span role="status" className="message"> {message}</span>}
      </div>
    </form>
  </section>
}
