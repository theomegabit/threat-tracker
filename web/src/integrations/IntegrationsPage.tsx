import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, ApiError } from '../api'
import { queryClient } from '../sync'
import SecretField from './SecretField'
import { QUERY_KEY } from './types'
import type { FieldDef, Integration, IntegrationsData, Offer } from './types'
import './integrations.css'

const COST_LABEL = { free: 'Free', limited: 'Free with limits', limited_then_paid: 'Free with limits, then Paid', paid: 'Paid' } as const

/** Draft is what a card edits before Save: the non-secret settings only. */
interface Draft { enabled: boolean; interval: string; daily_cap: string; lookback: string; provider: string; fields: Record<string, string> }

function fieldText(f: FieldDef): string {
  if (f.kind === 'list') return Array.isArray(f.value) ? (f.value as string[]).join('\n') : ''
  return f.value == null ? '' : String(f.value)
}
function draftOf(i: Integration): Draft {
  const fields: Record<string, string> = {}
  for (const f of i.fields) if (f.kind !== 'secret') fields[f.name] = fieldText(f)
  return { enabled: i.settings.enabled, interval: i.settings.interval ?? '', daily_cap: String(i.settings.daily_cap), lookback: i.settings.lookback ?? '', provider: i.settings.provider ?? '', fields }
}
function sameDraft(a: Draft, b: Draft) { return JSON.stringify(a) === JSON.stringify(b) }

/** body is the PUT body for a draft: only what the card shows, and never a secret. */
function bodyOf(i: Integration, d: Draft, base: string) {
  const fields: Record<string, unknown> = {}
  for (const f of i.fields) {
    if (f.kind === 'secret' || f.name === 'provider') continue
    const v = d.fields[f.name] ?? ''
    fields[f.name] = f.kind === 'list' ? v.split('\n').map(s => s.trim()).filter(Boolean) : f.kind === 'number' ? Number(v) : v
  }
  return {
    base, enabled: d.enabled, fields,
    ...(i.has_interval ? { interval: d.interval } : {}),
    ...(i.has_daily_cap ? { daily_cap: Number(d.daily_cap) } : {}),
    ...(i.has_lookback ? { lookback: d.lookback } : {}),
    ...(i.fields.some(f => f.name === 'provider') ? { provider: d.provider } : {}),
  }
}

function Claims({ items }: { items: Offer['allowance'] }) {
  return <>{items.map(c => <span key={c.text} className="claim">{c.text} <span role="img" aria-label={c.verified ? 'confirmed' : 'unconfirmed'} title={c.verified ? 'Confirmed against the provider' : 'From secondary sources; unconfirmed'}>{c.verified ? '✅' : '⚠️'}</span>. </span>)}</>
}

function CostLine({ offer }: { offer: Offer }) {
  return <p className="cost-line">
    <span className={`badge cost-${offer.cost}`}>{COST_LABEL[offer.cost]}{offer.cost_verified ? '' : ' ⚠️'}</span>{' '}
    {offer.allowance.length > 0 && <><strong>Allowance:</strong> <Claims items={offer.allowance} /></>}
    {offer.rate.length > 0 && <><strong>Paid rate:</strong> <Claims items={offer.rate} /></>}
    <a href={offer.pricing_url} target="_blank" rel="noopener noreferrer">Pricing</a> <span className="checked">(checked {offer.checked})</span>
  </p>
}

function when(iso: string | null) { return iso ? new Date(iso).toLocaleString() : 'never' }

/** IntegrationCard is one integration (design §10): toggle, cost, fields, schedule, Test and usage. */
function IntegrationCard({ item, hash, secretsProvider }: { item: Integration; hash: string; secretsProvider: string }) {
  const saved = draftOf(item)
  const [draft, setDraft] = useState<Draft>(saved), [message, setMessage] = useState(''), [busy, setBusy] = useState(false), [testing, setTesting] = useState(false)
  const base = useRef(saved)
  // A change that came from outside (a hand edit, another tab) replaces the form unless it has unsaved edits.
  useEffect(() => {
    const next = draftOf(item)
    setDraft(d => (sameDraft(d, base.current) ? next : d))
    base.current = next
  }, [item])
  const dirty = !sameDraft(draft, saved)
  // The file version the draft is based on: it follows the latest file only
  // while there are no unsaved edits, so saving a stale draft after a hand edit
  // is refused (409) instead of overwriting that edit.
  const draftHash = useRef(hash)
  useEffect(() => { if (!dirty) draftHash.current = hash }, [hash, dirty])
  const offer = (item.providers && draft.provider && item.providers.find(p => p.id === draft.provider)?.offer) || item.offer
  const set = (patch: Partial<Draft>) => setDraft(d => ({ ...d, ...patch }))
  const setField = (name: string, value: string) => setDraft(d => ({ ...d, fields: { ...d.fields, [name]: value } }))
  const visible = (f: FieldDef) => !f.provider || f.provider === draft.provider
  const refresh = () => queryClient.invalidateQueries({ queryKey: QUERY_KEY })

  async function save() {
    setBusy(true); setMessage('')
    try {
      await api(`integrations/${item.id}`, 'PUT', bodyOf(item, draft, draftHash.current))
      setMessage('Saved')
      await refresh()
    } catch (e) {
      setMessage((e as Error).message)
      if (e instanceof ApiError && e.status === 409) { setDraft(saved); await refresh() }
    } finally { setBusy(false) }
  }

  async function test() {
    setTesting(true); setMessage('')
    try {
      const queued = await api<{ baseline: string | null }>(`integrations/${item.id}/test`, 'POST', {})
      for (let n = 0; n < 40; n++) {
        await new Promise(r => setTimeout(r, 750))
        const now = await api<IntegrationsData>('integrations', 'GET', undefined, true)
        const st = now.integrations.find(x => x.id === item.id)?.state
        if (st?.last_test_at && st.last_test_at !== queued.baseline) { await refresh(); return }
      }
      setMessage('The test has not finished yet. It will show here when the worker has run it.')
    } catch (e) { setMessage((e as Error).message) } finally { setTesting(false) }
  }

  const st = item.state
  const missing = item.settings.missing
  const canTest = item.available && item.settings.enabled && !dirty && missing.length === 0
  return <article className="integration" data-integration={item.id} aria-label={item.label}>
    <header className="integration-head">
      <h3>{item.label}</h3>
      <label className="toggle"><input type="checkbox" role="switch" checked={draft.enabled} onChange={e => set({ enabled: e.target.checked })} aria-label={`Turn on ${item.label}`} /> {draft.enabled ? 'On' : 'Off'}</label>
    </header>
    <p className="purpose">{item.purpose}</p>
    <CostLine offer={offer} />
    {draft.enabled && <div className="integration-body" role="group" aria-label={`${item.label} settings`}>
      {item.fields.filter(visible).map(f => {
        const id = `int-${item.id}-${f.name}`
        if (f.kind === 'secret') return <SecretField key={f.name} path={`integrations.${item.id}.${f.path}`} label={f.label + (f.required ? ' (required)' : '')} state={f.secret ?? { set: false }} provider={secretsProvider} onChanged={() => void refresh()} />
        const value = draft.fields[f.name] ?? ''
        return <div className="field" key={f.name}>
          <label htmlFor={id}>{f.label}{f.required ? ' (required)' : ''}</label>
          {f.kind === 'select' ? <select id={id} value={f.name === 'provider' ? draft.provider : value} onChange={e => (f.name === 'provider' ? set({ provider: e.target.value }) : setField(f.name, e.target.value))}>{f.name !== 'provider' || !draft.provider ? <option value="">Choose…</option> : null}{(f.options ?? []).map(o => <option key={o} value={o}>{o}</option>)}</select>
            : f.kind === 'list' ? <textarea id={id} rows={3} value={value} onChange={e => setField(f.name, e.target.value)} />
            : <input id={id} type={f.kind === 'number' ? 'number' : 'text'} inputMode={f.kind === 'url' ? 'url' : undefined} autoComplete="off" value={value} onChange={e => setField(f.name, e.target.value)} />}
          {f.help && <small>{f.help}</small>}
        </div>
      })}
      {(item.has_interval || item.has_daily_cap || item.has_lookback) && <div className="schedule">
        {item.has_interval && <div className="field"><label htmlFor={`int-${item.id}-interval`}>Run every</label><input id={`int-${item.id}-interval`} type="text" value={draft.interval} onChange={e => set({ interval: e.target.value })} /><small>From 1m to 30d, like 30m or 6h.</small></div>}
        {item.has_daily_cap && <div className="field"><label htmlFor={`int-${item.id}-cap`}>Daily call cap</label><input id={`int-${item.id}-cap`} type="number" min={0} value={draft.daily_cap} onChange={e => set({ daily_cap: e.target.value })} /><small>No calls once reached; 0 makes none.</small></div>}
        {item.has_lookback && <div className="field"><label htmlFor={`int-${item.id}-lookback`}>Lookback</label><input id={`int-${item.id}-lookback`} type="text" value={draft.lookback} onChange={e => set({ lookback: e.target.value })} /><small>Only items newer than this are looked up (1h to 90d).</small></div>}
      </div>}
      <p className="path-note">Config file: <code>integrations.{item.id}</code>{item.egress.length > 0 && <> · calls {item.egress.join(', ')}</>}</p>
    </div>}
    <footer className="integration-foot">
      <button type="button" onClick={() => void save()} disabled={busy || !dirty}>Save</button>{' '}
      {draft.enabled && <button type="button" onClick={() => void test()} disabled={!canTest || testing} title={!item.available ? 'The client for this integration arrives in a later release.' : dirty ? 'Save your changes first.' : missing.length ? 'Fill in the required fields first.' : item.test}>{testing ? 'Testing…' : 'Test'}</button>}
      {message && <span role="status" className="message"> {message}</span>}
      <p className="usage" data-usage>
        {item.has_daily_cap ? `Calls today: ${st.calls_today} of ${st.daily_cap ?? 0}` : `Calls today: ${st.calls_today}`}
        {' · '}Last run: {when(st.last_run_at)}
        {st.last_error && <> · <span className="error">Last error: {st.last_error}</span></>}
      </p>
      {st.last_test_at && <p className="test-result" data-test-result>Last test: <strong className={st.last_test_result === 'ok' ? 'ok' : 'error'}>{st.last_test_result === 'ok' ? 'Passed' : `Failed (${st.last_test_result})`}</strong> {when(st.last_test_at)}</p>}
      {!item.available && <p className="muted">The client for this integration arrives in a later release; its settings are saved but nothing is called.</p>}
    </footer>
  </article>
}

/** IntegrationsPage is the settings page for the integrations (design §8.5, §10). */
export default function IntegrationsPage() {
  const query = useQuery({ queryKey: QUERY_KEY, queryFn: () => api<IntegrationsData>('integrations', 'GET', undefined, true) })
  if (query.isError) return <section><h2>Integrations</h2><p role="alert">The integrations could not be loaded: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p></section>
  if (!query.data) return <section><h2>Integrations</h2><p>Loading…</p></section>
  return <section className="integrations-page">
    <h2>Integrations</h2>
    <p className="muted">Each integration is off until you turn it on and fill in what it needs. These settings are <code>integrations.*</code> in the config file; editing the file by hand works too. Nothing calls out while an integration is off.</p>
    <div className="integration-list">{query.data.integrations.map(i => <IntegrationCard key={i.id} item={i} hash={query.data.hash} secretsProvider={query.data.secrets_provider} />)}</div>
  </section>
}
