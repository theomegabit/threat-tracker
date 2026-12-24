import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, ApiError } from '../api'
import { queryClient } from '../sync'
import SecretField from '../integrations/SecretField'
import { LLM_KEY } from './types'
import type { LLMData, LLMFeature, LLMProvider } from './types'
import '../integrations/integrations.css'

// The AI/LLM settings page (design §11, §8.5). Turning a provider on shows what
// leaves the machine and needs it acknowledged, then runs its test. Keys are
// stored through the secrets endpoints (SecretField), never through this form.

const FEATURES: Record<string, { label: string; does: string }> = {
  summaries: { label: 'Summaries', does: 'A 2–3 sentence summary per group of reports.' },
  extraction_review: { label: 'Extraction review', does: 'Keep or drop suggestions for medium-confidence IOCs and actors. Suggestions only: extraction is never changed.' },
  tagging: { label: 'Tagging', does: 'Suggested tags per item.' },
}

const refresh = () => queryClient.invalidateQueries({ queryKey: LLM_KEY })
const latest = () => queryClient.fetchQuery({ queryKey: LLM_KEY, queryFn: () => api<LLMData>('llm'), staleTime: 0 })
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : 'never')

function explain(e: unknown): string {
  if (e instanceof ApiError && e.status === 403 && e.message === 're-authentication required') {
    return 'Re-authenticate in Account settings first (it is valid for 5 minutes), then save again.'
  }
  return e instanceof Error ? e.message : 'The request failed.'
}

const TEXT = ['model', 'timeout', 'organization', 'project', 'base_url', 'display_name', 'allow_private_endpoint'] as const
const NUMBERS = ['max_output_tokens', 'monthly_token_budget', 'price_input', 'price_output'] as const
type Draft = { enabled: boolean } & Record<(typeof TEXT)[number] | (typeof NUMBERS)[number], string>

function draftOf(p: LLMProvider): Draft {
  return {
    enabled: p.enabled, model: p.model, timeout: p.timeout, organization: p.organization, project: p.project,
    base_url: p.base_url, display_name: p.display_name, allow_private_endpoint: p.allow_private_endpoint,
    max_output_tokens: String(p.max_output_tokens), monthly_token_budget: String(p.monthly_token_budget),
    price_input: String(p.price_input), price_output: String(p.price_output),
  }
}
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

/** changes is only what differs, so a save touches no other key of the file. */
function changes(saved: Draft, draft: Draft) {
  const out: Record<string, unknown> = {}
  if (saved.enabled !== draft.enabled) out.enabled = draft.enabled
  for (const k of TEXT) if (saved[k] !== draft[k]) out[k] = draft[k]
  for (const k of NUMBERS) if (saved[k] !== draft[k]) out[k] = Number(draft[k])
  return out
}

/** useDraft is a form over server data: outside changes replace it unless it has unsaved edits, and the file version it is based on follows the same rule. */
function useDraft<T>(saved: T, hash: string) {
  const [draft, setDraft] = useState<T>(saved)
  const base = useRef(saved)
  useEffect(() => {
    if (same(base.current, saved)) return
    const old = base.current
    base.current = saved
    setDraft(d => (same(d, old) ? saved : d))
  }, [saved])
  const dirty = !same(draft, saved)
  const draftHashRef = useRef(hash)
  useEffect(() => { if (!dirty) draftHashRef.current = hash }, [hash, dirty])
  return { draft, setDraft, dirty, draftHashRef }
}

function ProviderCard({ p, data }: { p: LLMProvider; data: LLMData }) {
  const saved = draftOf(p)
  const { draft, setDraft, dirty, draftHashRef } = useDraft(saved, data.hash)
  const [ack, setAck] = useState(false), [message, setMessage] = useState(''), [busy, setBusy] = useState(false), [testing, setTesting] = useState(false)
  const set = (patch: Partial<Draft>) => setDraft(d => ({ ...d, ...patch }))
  const needsAck = draft.enabled && (!p.enabled || !data.acknowledged_data_egress)
  const label = p.id === 'compatible' && draft.display_name ? draft.display_name : p.label

  async function test() {
    setTesting(true)
    try {
      const queued = await api<{ baseline: string | null }>(`llm/${p.id}/test`, 'POST', {})
      for (let n = 0; n < 60; n++) {
        await new Promise(r => setTimeout(r, 750))
        const now = await api<LLMData>('llm', 'GET', undefined, true)
        const st = now.providers.find(x => x.id === p.id)
        if (st?.last_test_at && st.last_test_at !== queued.baseline) { await refresh(); return }
      }
      setMessage('The test has not finished yet. It will show here when the worker has run it.')
    } catch (e) { setMessage(explain(e)) } finally { setTesting(false) }
  }

  async function save() {
    setBusy(true); setMessage('')
    const turnedOn = needsAck
    // A feature cannot stay on without its provider, so both go in one save.
    const features = p.enabled && !draft.enabled
      ? Object.fromEntries(data.features.filter(f => f.enabled && f.provider === p.id).map(f => [f.id, { enabled: false }]))
      : {}
    try {
      await api('llm', 'PUT', { base: draftHashRef.current, acknowledge_egress: needsAck && ack, providers: { [p.id]: changes(saved, draft) }, features })
      setMessage('Saved')
      setAck(false)
      const now = await latest()
      const next = now.providers.find(x => x.id === p.id)
      if (next) { setDraft(draftOf(next)); draftHashRef.current = now.hash }
      setBusy(false)
      if (turnedOn) await test()
    } catch (e) {
      setMessage(explain(e))
      if (e instanceof ApiError && e.status === 409) { setDraft(saved); await refresh() }
    } finally { setBusy(false) }
  }

  const text = (name: (typeof TEXT)[number] | (typeof NUMBERS)[number], title: string, help?: string, type = 'text') => <div className="field">
    <label htmlFor={`llm-${p.id}-${name}`}>{title}</label>
    <input id={`llm-${p.id}-${name}`} type={type} autoComplete="off" spellCheck={false} min={type === 'number' ? 0 : undefined} step={type === 'number' ? 'any' : undefined} value={draft[name]} onChange={e => set({ [name]: e.target.value })} />
    {help && <small>{help}</small>}
  </div>

  const models = draft.model && !p.models.includes(draft.model) ? [draft.model, ...p.models] : p.models
  const u = p.usage
  return <article className="integration" data-llm-provider={p.id} aria-label={p.label}>
    <header className="integration-head">
      <h3>{p.label}</h3>
      <label className="toggle"><input type="checkbox" role="switch" checked={draft.enabled} onChange={e => { set({ enabled: e.target.checked }); setAck(false) }} aria-label={`Turn on ${p.label}`} /> {draft.enabled ? 'On' : 'Off'}</label>
    </header>
    {draft.enabled && <div className="integration-body" role="group" aria-label={`${p.label} settings`}>
      {p.id === 'compatible' && <>
        {text('base_url', 'Base URL', 'The server’s OpenAI-compatible API, like https://llm.example.com/v1. Plain http works only for the private endpoint below.')}
        {text('display_name', 'Display name')}
        {text('allow_private_endpoint', 'Allowed private endpoint', 'host:port, or empty.')}
        <p className="secret-help">ThreatTracker blocks every private address. This is the one exception: the single host:port written here may be reached, so a model server on your own network can be used (over plain http too). Changing it needs a re-authentication in the last 5 minutes.</p>
      </>}
      <SecretField path={p.key_path} label={p.id === 'compatible' ? 'API key (if the server needs one)' : 'API key (required)'} state={p.key} provider={data.secrets_provider}
        onChanged={() => void latest().then(now => { draftHashRef.current = now.hash })} />
      <div className="field">
        <label htmlFor={`llm-${p.id}-model`}>Model</label>
        {p.models.length > 0
          ? <select id={`llm-${p.id}-model`} value={draft.model} onChange={e => set({ model: e.target.value })}><option value="">Choose…</option>{models.map(m => <option key={m} value={m}>{m}</option>)}</select>
          : <input id={`llm-${p.id}-model`} type="text" autoComplete="off" spellCheck={false} value={draft.model} onChange={e => set({ model: e.target.value })} />}
        <small>Test lists the models your key can use.</small>
      </div>
      {p.id === 'openai' && <>{text('organization', 'Organization (optional)')}{text('project', 'Project (optional)')}</>}
      <div className="schedule">
        {text('max_output_tokens', 'Max output tokens', undefined, 'number')}
        {text('timeout', 'Request timeout', '1s to 5m, like 60s.')}
        {text('monthly_token_budget', 'Monthly token budget', 'Input and output tokens per month; 0 is no budget.', 'number')}
        {text('price_input', 'Input price per million tokens', 'For the spend estimate.', 'number')}
        {text('price_output', 'Output price per million tokens', undefined, 'number')}
      </div>
      {needsAck && <div className="llm-warning" role="alert">
        <p><strong>Item text from your feeds will be sent to {label}.</strong></p>
        <label><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} /> I understand and allow it</label>
      </div>}
      <p className="path-note">Config file: <code>llm.providers.{p.id}</code></p>
    </div>}
    <footer className="integration-foot">
      <button type="button" onClick={() => void save()} disabled={busy || !(dirty || (needsAck && ack)) || (needsAck && !ack)}>Save</button>{' '}
      {draft.enabled && <button type="button" onClick={() => { setMessage(''); void test() }} disabled={testing || busy || dirty || !p.enabled || !data.acknowledged_data_egress} title={dirty ? 'Save your changes first.' : 'Lists the models; nothing is billed.'}>{testing ? 'Testing…' : 'Test'}</button>}
      {message && <span role="status" className="message"> {message}</span>}
      {(p.enabled || u.calls > 0) && <p className="usage" data-usage>
        {u.month}: {u.calls} calls · {u.input_tokens} input and {u.output_tokens} output tokens{p.monthly_token_budget > 0 ? ` of ${p.monthly_token_budget}` : ''} · about ${u.spend_estimate.toFixed(2)}
        {u.paused && <> · <span className="error" data-paused>Budget used up: paused until next month</span></>}
        {p.last_error && <> · <span className="error">Last error: {p.last_error}</span></>}
      </p>}
      {p.last_test_at && <p className="test-result" data-test-result>Last test: <strong className={p.last_test_result === 'ok' ? 'ok' : 'error'}>{p.last_test_result === 'ok' ? 'Passed' : `Failed (${p.last_test_result})`}</strong> {when(p.last_test_at)}</p>}
    </footer>
  </article>
}

interface FeatureDraft { enabled: boolean; provider: string; daily_cap: string; groups: string; min_sources: string }
const featureDraft = (f: LLMFeature): FeatureDraft => ({ enabled: f.enabled, provider: f.provider, daily_cap: String(f.daily_cap), groups: f.groups ?? '', min_sources: String(f.min_sources ?? '') })

function FeatureCard({ f, data }: { f: LLMFeature; data: LLMData }) {
  const saved = featureDraft(f)
  const { draft, setDraft, dirty, draftHashRef } = useDraft(saved, data.hash)
  const [message, setMessage] = useState(''), [busy, setBusy] = useState(false)
  const set = (patch: Partial<FeatureDraft>) => setDraft(d => ({ ...d, ...patch }))
  const info = FEATURES[f.id] ?? { label: f.id, does: '' }
  const usable = data.acknowledged_data_egress ? data.providers.filter(p => p.enabled) : []

  async function save() {
    setBusy(true); setMessage('')
    const out: Record<string, unknown> = {}
    if (draft.enabled !== saved.enabled) out.enabled = draft.enabled
    if (draft.provider !== saved.provider) out.provider = draft.provider
    if (draft.daily_cap !== saved.daily_cap) out.daily_cap = Number(draft.daily_cap)
    if (draft.groups !== saved.groups) out.groups = draft.groups
    if (draft.min_sources !== saved.min_sources) out.min_sources = Number(draft.min_sources)
    try {
      await api('llm', 'PUT', { base: draftHashRef.current, features: { [f.id]: out } })
      setMessage('Saved')
      await refresh()
    } catch (e) {
      setMessage(explain(e))
      if (e instanceof ApiError && e.status === 409) { setDraft(saved); await refresh() }
    } finally { setBusy(false) }
  }

  return <article className="integration" data-llm-feature={f.id} aria-label={info.label}>
    <header className="integration-head">
      <h3>{info.label}</h3>
      <label className="toggle"><input type="checkbox" role="switch" checked={draft.enabled} onChange={e => set({ enabled: e.target.checked })} aria-label={`Turn on ${info.label}`} /> {draft.enabled ? 'On' : 'Off'}</label>
    </header>
    <p className="purpose">{info.does}</p>
    <div className="integration-body" role="group" aria-label={`${info.label} settings`}>
      <div className="field">
        <label htmlFor={`llm-${f.id}-provider`}>Provider</label>
        <select id={`llm-${f.id}-provider`} value={draft.provider} onChange={e => set({ provider: e.target.value })}>
          <option value="">Choose…</option>
          {data.providers.filter(p => usable.includes(p) || p.id === draft.provider).map(p => <option key={p.id} value={p.id}>{p.label}</option>)}
        </select>
        {usable.length === 0 && <small>Turn a provider on first.</small>}
      </div>
      <div className="field">
        <label htmlFor={`llm-${f.id}-cap`}>Daily call cap</label>
        <input id={`llm-${f.id}-cap`} type="number" min={0} value={draft.daily_cap} onChange={e => set({ daily_cap: e.target.value })} />
        <small>No calls once reached; 0 makes none.</small>
      </div>
      {f.id === 'summaries' && <>
        <div className="field">
          <label htmlFor="llm-summaries-groups">Summarize</label>
          <select id="llm-summaries-groups" value={draft.groups} onChange={e => set({ groups: e.target.value })}>
            <option value="all">All groups</option><option value="min-sources">Groups with enough sources</option><option value="watchlist">Watchlist hits only</option>
          </select>
        </div>
        {draft.groups === 'min-sources' && <div className="field">
          <label htmlFor="llm-summaries-min">Sources needed</label>
          <input id="llm-summaries-min" type="number" min={1} value={draft.min_sources} onChange={e => set({ min_sources: e.target.value })} />
        </div>}
      </>}
    </div>
    <footer className="integration-foot">
      <button type="button" onClick={() => void save()} disabled={busy || !dirty}>Save</button>
      {message && <span role="status" className="message"> {message}</span>}
      <p className="usage" data-usage>Calls today: {f.calls_today} of {f.daily_cap}</p>
    </footer>
  </article>
}

export default function LLMPage() {
  const q = useQuery({ queryKey: LLM_KEY, queryFn: () => api<LLMData>('llm'), refetchOnWindowFocus: false })
  if (q.isError) return <p role="alert">The AI/LLM settings could not be loaded: {(q.error as Error).message}</p>
  if (!q.data) return <p>Loading…</p>
  const data = q.data
  return <section className="integrations-page" aria-label="AI/LLM">
    <h2>AI/LLM</h2>
    <p className="path-note">Config file: <code>llm</code></p>
    <p>Everything here is off until you turn it on, and nothing is sent anywhere until then. What a model writes is marked “LLM-made”.</p>
    <h3>Providers</h3>
    <div className="integration-list">{data.providers.map(p => <ProviderCard key={p.id} p={p} data={data} />)}</div>
    <h3>Features</h3>
    <div className="integration-list">{data.features.map(f => <FeatureCard key={f.id} f={f} data={data} />)}</div>
  </section>
}
