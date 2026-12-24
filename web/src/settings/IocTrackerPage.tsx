import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, ApiError } from '../api'
import SecretField from '../integrations/SecretField'
import '../integrations/integrations.css'
import { queryClient } from '../sync'
import { IOC_KEY } from '../ioc/data'
import SectionForm from './SectionForm'
import { SETTINGS_KEY } from './types'
import type { SecretState } from '../integrations/types'

/** One lookup provider as GET /api/ioc-tracker/providers describes it. It never holds a key or a reference. */
interface Provider {
  id: string; label: string; gives: string; cost: 'free' | 'limited' | 'limited_then_paid' | 'paid'
  pricing_url: string; terms: string; hosts: string[]; key_field: '' | 'auth_key' | 'api_key'; key_required: boolean
  has_per_minute: boolean; types: string[]; enabled: boolean; daily_cap: number; per_minute: number
  secret?: SecretState; calls_today: number; last_test_at: string | null; last_test_result: string | null
}
interface ProvidersData { providers: Provider[]; hash: string; secrets_provider: string }

const KEY = [...IOC_KEY, 'providers'] as const
const HOSTS_SHOWN = 6
const COST = { free: 'Free', limited: 'Free with limits', limited_then_paid: 'Free with limits, then Paid', paid: 'Paid' } as const

interface Draft { enabled: boolean; daily_cap: string; per_minute: string }
const draftOf = (p: Provider): Draft => ({ enabled: p.enabled, daily_cap: String(p.daily_cap), per_minute: String(p.per_minute) })
const same = (a: Draft, b: Draft) => JSON.stringify(a) === JSON.stringify(b)
const shown = (d: Draft, perMinute: boolean) => `${d.enabled ? 'on' : 'off'}, daily cap ${d.daily_cap}${perMinute ? `, per minute ${d.per_minute}` : ''}`
const load = () => api<ProvidersData>('ioc-tracker/providers', 'GET', undefined, true)

function ProviderCard({ item, hash, secretsProvider }: { item: Provider; hash: string; secretsProvider: string }) {
  const saved = draftOf(item)
  const [draft, setDraft] = useState<Draft>(saved), [message, setMessage] = useState(''), [busy, setBusy] = useState(false), [testing, setTesting] = useState(false)
  const draftNow = useRef(draft)
  useEffect(() => { draftNow.current = draft }, [draft]) // declared before the effect that reads it
  const seen = useRef(saved) // this card's values in the file as last read
  // edits counts the user's changes. savedAt is that count when the last save began, until the user changes the card
  // with no save pending: while the two differ, the user typed during a save, and no outside value replaces the draft.
  const edits = useRef(0), savedAt = useRef<number | null>(null), pending = useRef(false)
  // What the draft is based on: the file version and this card's values in it. A newer version of the file is taken up
  // unless it changed this card's own values under unsaved edits; then the old version stays, so the save is refused (409).
  const from = useRef({ hash, values: saved })
  useEffect(() => {
    const next = draftOf(item), typed = savedAt.current !== null && edits.current !== savedAt.current
    const clean = same(draftNow.current, next) || (!typed && same(draftNow.current, seen.current))
    if (clean) setDraft(next)
    if (clean || same(next, from.current.values)) from.current = { hash, values: next }
    seen.current = next
  }, [item, hash])
  const dirty = !same(draft, saved)
  const set = (patch: Partial<Draft>) => {
    edits.current++
    if (!pending.current) savedAt.current = null
    setDraft(d => ({ ...d, ...patch }))
  }
  // The tracker settings above are the same file.
  const refresh = () => Promise.all([queryClient.invalidateQueries({ queryKey: KEY }), queryClient.invalidateQueries({ queryKey: [...SETTINGS_KEY, 'ioc_tracker'] })])

  /** reread takes the file as it is now, so the next save is not stale, and returns this card in it. */
  async function reread() {
    const data = await load()
    queryClient.setQueryData(KEY, data)
    const now = data.providers.find(p => p.id === item.id)
    return now && { hash: data.hash, values: draftOf(now) }
  }

  async function save() {
    setBusy(true); setMessage('')
    // What this save is based on, fixed now: background reads move from.current while the save is pending.
    const sent = draft, started = edits.current, base = from.current
    savedAt.current = started
    pending.current = true
    const put = (base: string) => api(`ioc-tracker/providers/${item.id}`, 'PUT', {
      base, enabled: sent.enabled, daily_cap: Number(sent.daily_cap),
      ...(item.has_per_minute ? { per_minute: Number(sent.per_minute) } : {}),
    })
    try {
      try {
        await put(base.hash)
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409)) throw e
        const now = await reread()
        if (!now) throw e
        if (!same(now.values, base.values)) {
          // This provider was changed elsewhere: keep what was typed and say what the file holds. Saving again writes it over.
          from.current = now
          const kept = same(draftNow.current, now.values) ? '' : ' Your edit is kept; Save again to write it over, or reload the page to drop it.'
          setMessage(`Not saved: the config file changed. It now has: ${shown(now.values, item.has_per_minute)}.${kept}`)
          await refresh() // a read that started before this one may have landed after it
          return
        }
        await put(now.hash) // only something else in the file changed: nothing of this card is overwritten
      }
      // Written. Until the file read back shows these values, the base stays the old version, so the next save is checked.
      const wrote: Draft = { enabled: sent.enabled, daily_cap: String(Number(sent.daily_cap)), per_minute: item.has_per_minute ? String(Number(sent.per_minute)) : base.values.per_minute }
      const unread = { hash: base.hash, values: wrote }
      from.current = unread
      const now = await reread()
      if (now && !same(now.values, wrote)) {
        // Another writer changed this provider after the save: keep what is in the card and say what the file holds.
        from.current = unread
        seen.current = now.values
        setMessage(`Your save was written, but this provider was changed again right after. It now has: ${shown(now.values, item.has_per_minute)}. The card may not match the file.`)
      } else {
        const untouched = edits.current === started
        if (now) {
          from.current = now
          seen.current = now.values
          if (untouched) setDraft(now.values)
        }
        setMessage(untouched ? 'Saved' : 'Saved. What you changed after pressing Save is not saved yet.')
      }
      await refresh()
    } catch (e) {
      setMessage((e as Error).message)
      await refresh()
    } finally {
      pending.current = false
      setBusy(false)
    }
  }

  async function test() {
    setTesting(true); setMessage('')
    try {
      const queued = await api<{ baseline: string | null }>(`ioc-tracker/providers/${item.id}/test`, 'POST', {})
      for (let n = 0; n < 40; n++) {
        await new Promise(r => setTimeout(r, 750))
        const now = (await load()).providers.find(p => p.id === item.id)
        if (now?.last_test_at && now.last_test_at !== queued.baseline) { await refresh(); return }
      }
      setMessage('The test has not finished yet. It will show here when the worker has run it.')
    } catch (e) { setMessage((e as Error).message) } finally { setTesting(false) }
  }

  const unkeyed = item.key_required && !item.secret?.set
  const ok = item.last_test_result?.startsWith('ok')
  return <article className="integration" data-provider={item.id} aria-label={item.label}>
    <header className="integration-head">
      <h3>{item.label}</h3>
      <label className="toggle"><input type="checkbox" role="switch" checked={draft.enabled} onChange={e => set({ enabled: e.target.checked })} aria-label={`Turn on ${item.label}`} /> {draft.enabled ? 'On' : 'Off'}</label>
    </header>
    <p className="purpose">{item.gives}</p>
    <p className="cost-line"><span className={`badge cost-${item.cost}`}>{COST[item.cost]}</span> {item.terms} <a href={item.pricing_url} target="_blank" rel="noopener noreferrer">Pricing</a></p>
    <p className="path-note">Looks up: {item.types.join(', ')} · calls {item.hosts.length <= HOSTS_SHOWN ? item.hosts.join(', ') : `${item.hosts.length} hosts, listed below`}</p>
    {item.hosts.length > HOSTS_SHOWN && <details className="path-note"><summary>Show the {item.hosts.length} hosts</summary>
      <p>Every https server in the IANA bootstrap files of this release; a lookup calls the one for its indicator.</p>
      <p data-hosts>{item.hosts.join(', ')}</p>
    </details>}
    <div className="integration-body" role="group" aria-label={`${item.label} settings`}>
      {item.key_field !== '' && <SecretField path={`ioc_tracker.providers.${item.id}.${item.key_field}`} label={(item.key_field === 'auth_key' ? 'Auth-Key' : 'API key') + (item.key_required ? ' (required)' : ' (optional)')}
        state={item.secret ?? { set: false }} provider={secretsProvider} onChanged={() => void refresh()} />}
      <div className="schedule">
        <div className="field"><label htmlFor={`ioc-${item.id}-cap`}>Daily cap</label><input id={`ioc-${item.id}-cap`} type="number" min={0} value={draft.daily_cap} onChange={e => set({ daily_cap: e.target.value })} /><small>No lookups once reached (UTC day); 0 makes none.</small></div>
        {item.has_per_minute && <div className="field"><label htmlFor={`ioc-${item.id}-minute`}>Per minute</label><input id={`ioc-${item.id}-minute`} type="number" min={0} value={draft.per_minute} onChange={e => set({ per_minute: e.target.value })} /><small>Most lookups in any 60 seconds; 0 sets no limit.</small></div>}
      </div>
      <p className="path-note">Config file: <code>ioc_tracker.providers.{item.id}</code></p>
    </div>
    <footer className="integration-foot">
      <button type="button" onClick={() => void save()} disabled={busy || !dirty}>Save</button>{' '}
      <button type="button" onClick={() => void test()} disabled={testing || dirty || !item.enabled || unkeyed} title={dirty ? 'Save your changes first.' : unkeyed ? 'Set the key first.' : !item.enabled ? 'Turn the provider on first.' : 'Looks up one fixed public indicator; counts against the daily cap.'}>{testing ? 'Testing…' : 'Test'}</button>
      {message && <span role="status" className="message"> {message}</span>}
      <p className="usage" data-usage>Calls today: {item.calls_today} of {item.daily_cap}</p>
      {item.last_test_at && <p className="test-result" data-test-result>Last test: <strong className={ok ? 'ok' : 'error'}>{ok ? item.last_test_result : `Failed (${item.last_test_result})`}</strong> {new Date(item.last_test_at).toLocaleString()}</p>}
    </footer>
  </article>
}

/** IocTrackerPage is the settings page of the IOC Tracker (design §8.5, §10.1). */
export default function IocTrackerPage() {
  const query = useQuery({ queryKey: KEY, queryFn: load })
  return <>
    <SectionForm section="ioc_tracker" endpoint="ioc-tracker/settings" onSaved={() => void queryClient.invalidateQueries({ queryKey: KEY })} title="IOC Tracker" intro="Defaults of the tracker and the lookup providers that may be asked about shared indicators." />
    <section className="integrations-page" aria-label="Lookup providers">
      <h2>Lookup providers</h2>
      <p className="path-note">Config file: <code>ioc_tracker</code></p>
      <p className="muted">Every provider is off until you turn it on. Only indicators whose share flag is on are sent to them.</p>
      {query.isError && <p role="alert">The providers could not be loaded: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p>}
      {!query.data && !query.isError && <p>Loading…</p>}
      {query.data && <div className="integration-list">{query.data.providers.map(p => <ProviderCard key={p.id} item={p} hash={query.data.hash} secretsProvider={query.data.secrets_provider} />)}</div>}
    </section>
  </>
}
