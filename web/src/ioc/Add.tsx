import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../api'
import { broken } from '../item/broken'
import { IOC_KEY } from './data'
import type { DryRun, Meta, Preview, Saved, Summary } from './types'
import Value from './Value'

interface Settings { share: boolean; tags: string; case_name: string; notes: string; recheck_interval: string }
export const splitTags = (s: string) => s.split(',').map(t => t.trim()).filter(t => t !== '')

const initial = (summary: Summary): Settings => ({ share: broken('ioc-share-on') || summary.default_share, tags: '', case_name: '', notes: '', recheck_interval: '' })
function meta(s: Settings): Meta {
  return { share: s.share, ...(s.tags.trim() ? { tags: splitTags(s.tags) } : {}), ...(s.case_name.trim() ? { case_name: s.case_name } : {}), ...(s.notes.trim() ? { notes: s.notes } : {}), ...(s.recheck_interval.trim() ? { recheck_interval: s.recheck_interval.trim() } : {}) }
}

function ShareBox({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return <label className="check"><input type="checkbox" checked={checked} onChange={e => onChange(e.target.checked)} />Share with lookup providers</label>
}

/** The settings of what is about to be saved; the share toggle is always shown before saving. */
function Fields({ value, onChange, recheck }: { value: Settings; onChange: (s: Settings) => void; recheck: string }) {
  const set = (patch: Partial<Settings>) => onChange({ ...value, ...patch })
  return <div className="ioc-fields">
    <ShareBox checked={value.share} onChange={share => set({ share })} />
    <label>Tags (comma separated) <input value={value.tags} onChange={e => set({ tags: e.target.value })} /></label>
    <label>Case <input value={value.case_name} maxLength={200} onChange={e => set({ case_name: e.target.value })} /></label>
    <label>Notes <input value={value.notes} maxLength={4000} onChange={e => set({ notes: e.target.value })} /></label>
    <label>Re-check every <input value={value.recheck_interval} placeholder={recheck} size={6} onChange={e => set({ recheck_interval: e.target.value })} /></label>
  </div>
}

const savedText = (s: Saved) => `Added ${s.added}, already tracked ${s.existing}, rejected ${s.rejected.length}${s.skipped ? `, skipped ${s.skipped}` : ''}.`
function Rejected({ rows }: { rows: { index: number; reason: string }[] }) {
  return rows.length === 0 ? null : <ul className="plain" aria-label="Rejected rows">{rows.map(r => <li key={r.index}>Row {r.index + 1}: {r.reason}</li>)}</ul>
}
function useSaved() {
  const client = useQueryClient()
  return () => void client.invalidateQueries({ queryKey: IOC_KEY })
}

function Single({ summary }: { summary: Summary }) {
  const [value, setValue] = useState(''), [type, setType] = useState(''), [settings, setSettings] = useState(() => initial(summary))
  const done = useSaved()
  const save = useMutation({
    mutationFn: () => api<{ status: 'added' | 'exists' }>('ioc-tracker/iocs', 'POST', { value, ...(type ? { type } : {}), ...meta(settings) }),
    onSuccess: () => { setValue(''); done() },
  })
  return <form className="panel" aria-label="Track one indicator" onSubmit={e => { e.preventDefault(); save.mutate() }}>
    <h3>Track one indicator</h3>
    <div className="row">
      <label>Indicator <input value={value} required size={40} autoComplete="off" spellCheck={false} onChange={e => setValue(e.target.value)} /></label>
      <label>Type <select aria-label="Type" value={type} onChange={e => setType(e.target.value)}><option value="">Detect</option>{summary.types.map(t => <option key={t} value={t}>{t}</option>)}</select></label>
      <button className="primary" disabled={!summary.enabled || save.isPending}>Track</button>
    </div>
    <Fields value={settings} onChange={setSettings} recheck={summary.default_recheck} />
    <p role="status" className="muted">{save.data ? (save.data.status === 'added' ? 'Added.' : 'Already tracked.') : ''}</p>
    {save.isError && <p role="alert" className="error">{save.error.message}</p>}
  </form>
}

function Bulk({ summary }: { summary: Summary }) {
  const [text, setText] = useState(''), [chosen, setChosen] = useState<Set<number>>(new Set()), [settings, setSettings] = useState(() => initial(summary))
  const done = useSaved()
  const preview = useMutation({
    mutationFn: () => api<Preview>('ioc-tracker/preview', 'POST', { text }),
    onSuccess: p => { setChosen(new Set(p.rows.flatMap((r, i) => (r.tracked ? [] : [i])))); save.reset() },
  })
  const save = useMutation({
    mutationFn: () => api<Saved>('ioc-tracker/iocs/bulk', 'POST', { rows: preview.data!.rows.filter((_, i) => chosen.has(i)).map(r => ({ type: r.type, value: r.value })), ...meta(settings) }),
    onSuccess: () => { preview.reset(); setText(''); done() },
  })
  const rows = preview.data?.rows
  function toggle(i: number) { const next = new Set(chosen); if (!next.delete(i)) next.add(i); setChosen(next) }
  return <section className="panel" aria-label="Bulk paste">
    <h3>Bulk paste</h3>
    <form onSubmit={e => { e.preventDefault(); preview.mutate() }}>
      <label className="ioc-block">Text to read indicators from <textarea value={text} rows={4} spellCheck={false} onChange={e => { setText(e.target.value); preview.reset() }} /></label>
      <button disabled={text.trim() === '' || preview.isPending}>Preview</button>
    </form>
    {preview.isError && <p role="alert" className="error">{preview.error.message}</p>}
    {rows && <div data-preview>
      {rows.length === 0 ? <p className="muted">No supported indicators were found.</p> : <table className="grid-table">
        <thead><tr><th>Choose</th><th>Type</th><th>Indicator</th><th>State</th></tr></thead>
        <tbody>{rows.map((r, i) => <tr key={`${r.type} ${r.value}`} data-type={r.type}>
          <td><input type="checkbox" aria-label={`Choose ${r.display}`} checked={chosen.has(i)} onChange={() => toggle(i)} /></td>
          <td>{r.type}</td><td><Value text={r.display} /></td><td>{r.tracked ? 'already tracked' : 'new'}</td>
        </tr>)}</tbody>
      </table>}
      {preview.data!.unsupported > 0 && <p className="muted">{preview.data!.unsupported} values of unsupported kinds were left out.</p>}
      {preview.data!.truncated && <p className="muted">Only the first {rows.length} are listed.</p>}
      <Fields value={settings} onChange={setSettings} recheck={summary.default_recheck} />
      <button className="primary" disabled={!summary.enabled || chosen.size === 0 || save.isPending} onClick={() => save.mutate()}>Save {chosen.size} indicators</button>
    </div>}
    {save.data && <><p role="status" className="muted">{savedText(save.data)}</p><Rejected rows={save.data.rejected} /></>}
    {save.isError && <p role="alert" className="error">{save.error.message}</p>}
  </section>
}

function Import({ summary }: { summary: Summary }) {
  const [format, setFormat] = useState<'csv' | 'stix'>('csv'), [data, setData] = useState(''), [share, setShare] = useState(() => broken('ioc-share-on') || summary.default_share)
  const done = useSaved()
  type Input = { format: 'csv' | 'stix'; data: string; share: boolean }
  const dry = useMutation({ mutationFn: (input: Input) => api<DryRun>('ioc-tracker/import', 'POST', { ...input, dry_run: true }), onSuccess: () => run.reset() })
  const run = useMutation({ mutationFn: (input: Input) => api<Saved>('ioc-tracker/import', 'POST', { ...input, dry_run: false }), onSuccess: () => { dry.reset(); done() } })
  // Import sends exactly what the dry run previewed, and only while that is still what the form holds: a late dry-run answer for older inputs enables nothing.
  const previewed = dry.data && dry.variables && dry.variables.format === format && dry.variables.data === data && dry.variables.share === share ? { result: dry.data, input: dry.variables } : undefined
  function changed() { dry.reset(); run.reset() }
  async function choose(file: File | undefined) {
    if (!file) return
    changed()
    setFormat(file.name.toLowerCase().endsWith('.json') ? 'stix' : 'csv')
    setData(await file.text())
  }
  return <section className="panel" aria-label="Import">
    <h3>Import CSV or STIX 2.1</h3>
    <div className="row">
      <label>File <input type="file" accept=".csv,.json,text/csv,application/json" onChange={e => void choose(e.target.files?.[0])} /></label>
      <label>Format <select aria-label="Format" value={format} onChange={e => { changed(); setFormat(e.target.value as 'csv' | 'stix') }}><option value="csv">CSV</option><option value="stix">STIX 2.1</option></select></label>
      <ShareBox checked={share} onChange={v => { changed(); setShare(v) }} />
    </div>
    <div className="row">
      <button disabled={!summary.enabled || data === '' || dry.isPending} onClick={() => dry.mutate({ format, data, share })}>Dry run</button>
      <button className="primary" disabled={!summary.enabled || !previewed || previewed.result.valid === 0 || run.isPending} onClick={() => previewed && run.mutate(previewed.input)}>Import</button>
    </div>
    {previewed && <><p role="status" className="muted">Dry run, nothing saved: would add up to {previewed.result.valid}, rejected {previewed.result.rejected.length}, skipped {previewed.result.skipped}.</p><Rejected rows={previewed.result.rejected} /></>}
    {run.data && <><p role="status" className="muted">{savedText(run.data)}</p><Rejected rows={run.data.rejected} /></>}
    {(dry.isError || run.isError) && <p role="alert" className="error">{(dry.error ?? run.error)!.message}</p>}
  </section>
}

export default function Add({ summary }: { summary: Summary }) {
  return <>
    <Single summary={summary} />
    <Bulk summary={summary} />
    <Import summary={summary} />
  </>
}
